'use strict';

const cheerio = require('cheerio');
const dns = require('node:dns').promises;
const https = require('node:https');
const net = require('node:net');
const tls = require('node:tls');
const { domainToASCII } = require('node:url');

const DNS_TIMEOUT_MS = 5_000;
const NETWORK_TIMEOUT_MS = 9_000;
const USER_AGENT = 'DomainIntelEngine/2.0 (+passive-domain-audit)';

const blockedNetworks = new net.BlockList();
const globalIpv6 = new net.BlockList();

globalIpv6.addSubnet('2000::', 3, 'ipv6');

const blockedIpv4Subnets = [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8],
  ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24],
  ['192.88.99.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15], ['198.51.100.0', 24],
  ['203.0.113.0', 24], ['224.0.0.0', 4], ['240.0.0.0', 4],
];

const blockedIpv6Subnets = [
  ['2001::', 23], ['2001:db8::', 32], ['2002::', 16], ['3fff::', 20],
];

for (const [address, prefix] of blockedIpv4Subnets) blockedNetworks.addSubnet(address, prefix, 'ipv4');
for (const [address, prefix] of blockedIpv6Subnets) blockedNetworks.addSubnet(address, prefix, 'ipv6');

const LOCAL_SUFFIXES = [
  '.localhost', '.local', '.internal', '.lan', '.home', '.home.arpa',
  '.test', '.invalid', '.onion',
];

function normalizeDomain(input) {
  if (typeof input !== 'string') throw new TypeError('Enter a domain name as text.');
  const value = input.trim();
  if (!value || value.length > 512) throw new Error('Enter a valid domain name (maximum 512 input characters).');
  const candidate = /^[a-z][a-z\d+.-]*:\/\//i.test(value) ? value : `https://${value}`;
  let parsed;
  try { parsed = new URL(candidate); } catch { throw new Error('The domain or URL format is invalid.'); }
  if (!['http:', 'https:'].includes(parsed.protocol)) throw new Error('Only HTTP or HTTPS domain addresses are supported.');
  if (parsed.username || parsed.password) throw new Error('Usernames and passwords are not allowed in the domain field.');
  if (parsed.port) throw new Error('Custom ports are not supported. The scanner checks HTTPS on port 443.');
  if (parsed.pathname !== '/' || parsed.search || parsed.hash) throw new Error('Enter only a domain name, without a page path, query, or fragment.');
  const hostname = parsed.hostname.toLowerCase().replace(/\.$/, '');
  if (!hostname || net.isIP(hostname)) throw new Error('Enter a public domain name, not an IP address.');
  const ascii = domainToASCII(hostname);
  if (!ascii || ascii.length > 253 || !ascii.includes('.')) throw new Error('Enter a fully qualified public domain name, such as example.com.');
  const labels = ascii.split('.');
  const validLabels = labels.every((label) => label.length >= 1 && label.length <= 63 && /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/i.test(label));
  if (!validLabels || /^\d+$/.test(labels.at(-1))) throw new Error('The domain contains an invalid DNS label.');
  if (LOCAL_SUFFIXES.some((suffix) => ascii === suffix.slice(1) || ascii.endsWith(suffix))) throw new Error('Local, private, and non-public domain suffixes are not supported.');
  return ascii;
}

function isPublicAddress(address) {
  const family = net.isIP(address);
  if (family === 4) return !blockedNetworks.check(address, 'ipv4');
  if (family === 6) return globalIpv6.check(address, 'ipv6') && !blockedNetworks.check(address, 'ipv6');
  return false;
}

function withTimeout(promise, timeoutMs, message) {
  let timer;
  const timeout = new Promise((_, reject) => { timer = setTimeout(() => reject(new Error(message)), timeoutMs); timer.unref?.(); });
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}

async function readRecord(method, hostname) {
  try {
    const records = await withTimeout(dns[method](hostname), DNS_TIMEOUT_MS, `${method} lookup timed out`);
    return { records: Array.isArray(records) ? records : [], error: null };
  } catch (error) {
    if (error?.code === 'ENODATA') return { records: [], error: null };
    return { records: [], error: error?.code || error?.message || 'DNS lookup failed' };
  }
}

function parseSpf(txtRecords) {
  const records = txtRecords.filter((record) => /^v=spf1/i.test(record.trim()));
  if (records.length === 0) return { status: 'missing', record: null, records: [] };
  if (records.length > 1) return { status: 'multiple', record: null, records };
  const record = records[0];
  const allMechanism = record.match(/(?:^|\s)([+~?-]?)all(?:\s|$)/i);
  return {
    status: allMechanism && (allMechanism[1] === '+' || allMechanism[1] === '') ? 'permissive' : 'present',
    record, records, allMechanism: allMechanism ? `${allMechanism[1] || '+'}all` : null,
  };
}

function parseDmarc(txtRecords) {
  const records = txtRecords.filter((record) => /^v=DMARC1(?:;|\s|$)/i.test(record.trim()));
  if (records.length === 0) return { status: 'missing', record: null, policy: null, records: [] };
  if (records.length > 1) return { status: 'multiple', record: null, policy: null, records };
  const record = records[0];
  const policyMatch = record.match(/(?:^|;)\s*p\s*=\s*(none|quarantine|reject)\b/i);
  const policy = policyMatch?.[1]?.toLowerCase() || null;
  return { status: policy ? (policy === 'none' ? 'monitoring' : 'enforced') : 'invalid', record, policy, records };
}

function addFinding(findings, severity, title, detail) { findings.push({ severity, title, detail }); }

function analyzeEmail(dnsRecords, dmarcTxtRecords, findings, dnsLookupErrors) {
  const spf = dnsLookupErrors.TXT ? { status: 'unknown', record: null, records: [] } : parseSpf(dnsRecords.TXT);
  const dmarc = dnsLookupErrors.DMARC ? { status: 'unknown', record: null, policy: null, records: [] } : parseDmarc(dmarcTxtRecords);
  if (spf.status === 'unknown') addFinding(findings, 'info', 'SPF could not be verified', `TXT lookup failed (${dnsLookupErrors.TXT}).`);
  else if (spf.status === 'missing') addFinding(findings, 'warning', 'SPF record not found', 'No SPF policy was found in the root domain TXT records.');
  else if (spf.status === 'multiple') addFinding(findings, 'critical', 'Multiple SPF records found', 'A domain should publish one SPF record.');
  else if (spf.status === 'permissive') addFinding(findings, 'critical', 'SPF allows all senders', 'The SPF record uses +all.');
  if (dmarc.status === 'unknown') addFinding(findings, 'info', 'DMARC could not be verified', `DMARC TXT lookup failed (${dnsLookupErrors.DMARC}).`);
  else if (dmarc.status === 'missing') addFinding(findings, 'warning', 'DMARC record not found', 'No DMARC record was found at _dmarc.');
  else if (dmarc.status === 'multiple') addFinding(findings, 'critical', 'Multiple DMARC records found', 'Publish one valid DMARC record at _dmarc.');
  else if (dmarc.status === 'invalid') addFinding(findings, 'warning', 'DMARC policy is incomplete', 'A DMARC record was found, but a valid p= policy tag was not detected.');
  else if (dmarc.status === 'monitoring') addFinding(findings, 'info', 'DMARC is in monitoring mode', 'The policy is p=none.');
  if (!dnsLookupErrors.MX && dnsRecords.MX.length === 0) addFinding(findings, 'info', 'No MX record found', 'The root domain has no MX record.');
  else if (dnsLookupErrors.MX) addFinding(findings, 'info', 'MX records could not be verified', `MX lookup failed (${dnsLookupErrors.MX}).`);
  return { spf, dmarc };
}

function getCertificateDetails(socket, hostname) {
  const certificate = socket.getPeerCertificate(true);
  if (!certificate || Object.keys(certificate).length === 0) return { status: 'unavailable', error: 'No readable TLS certificate.' };
  const validFrom = certificate.valid_from || null;
  const validTo = certificate.valid_to || null;
  const validFromMs = validFrom ? Date.parse(validFrom) : NaN;
  const validToMs = validTo ? Date.parse(validTo) : NaN;
  const now = Date.now();
  const hostnameError = tls.checkServerIdentity(hostname, certificate);
  const isWithinValidity = Number.isFinite(validFromMs) && Number.isFinite(validToMs) && now >= validFromMs && now <= validToMs;
  const daysRemaining = Number.isFinite(validToMs) ? Math.floor((validToMs - now) / 86_400_000) : null;
  const chainTrusted = Boolean(socket.authorized);
  const hostMatches = !hostnameError;
  let status = 'valid';
  if (!isWithinValidity) status = 'expired-or-not-yet-valid';
  else if (!chainTrusted) status = 'untrusted-chain';
  else if (!hostMatches) status = 'hostname-mismatch';
  else if (daysRemaining <= 30) status = 'expiring-soon';
  return { status, subject: certificate.subject?.CN || certificate.subject?.O || 'Unknown', issuer: certificate.issuer?.O || certificate.issuer?.CN || 'Unknown', validFrom, validTo, daysRemaining, chainTrusted, hostMatches, authorizationError: socket.authorizationError ? String(socket.authorizationError) : null, hostnameError: hostnameError ? hostnameError.message : null, protocol: socket.getProtocol() || null, subjectAltName: certificate.subjectaltname || null, fingerprint256: certificate.fingerprint256 || null };
}

function inspectTls(hostname, address) {
  return new Promise((resolve) => {
    let settled = false;
    let socket;
    const finish = (result) => { if (settled) return; settled = true; if (socket && !socket.destroyed) socket.destroy(); resolve(result); };
    try {
      socket = tls.connect({ host: address.address, family: address.family, port: 443, servername: hostname, rejectUnauthorized: false, timeout: NETWORK_TIMEOUT_MS });
      socket.once('secureConnect', () => finish(getCertificateDetails(socket, hostname)));
      socket.once('timeout', () => finish({ status: 'error', error: 'TLS connection timed out.' }));
      socket.once('error', (error) => finish({ status: 'error', error: error.message }));
    } catch (error) { finish({ status: 'error', error: error.message }); }
  });
}

function fetchHttpsHeaders(hostname, address) {
  return new Promise((resolve) => {
    let settled = false;
    const finish = (result) => { if (settled) return; settled = true; resolve(result); };
    const request = https.request({ hostname, port: 443, path: '/', method: 'HEAD', agent: false, servername: hostname, rejectUnauthorized: true, timeout: NETWORK_TIMEOUT_MS, maxHeaderSize: 16 * 1024, maxHeadersCount: 100, headers: { 'User-Agent': USER_AGENT, Accept: '*/*', Connection: 'close' }, lookup: (_requestedHostname, options, callback) => { if (options?.all) callback(null, [{ address: address.address, family: address.family }]); else callback(null, address.address, address.family); } }, (response) => {
      const allowedHeaders = ['strict-transport-security', 'content-security-policy', 'x-content-type-options', 'x-frame-options', 'referrer-policy', 'permissions-policy', 'server', 'location'];
      const headers = {};
      for (const name of allowedHeaders) { const value = response.headers[name]; if (typeof value === 'string') headers[name] = value.slice(0, 2_000); else if (Array.isArray(value)) headers[name] = value.map((item) => String(item).slice(0, 500)); }
      response.resume();
      finish({ statusCode: response.statusCode || null, statusMessage: response.statusMessage || null, headers });
    });
    request.once('timeout', () => request.destroy(new Error('HTTPS request timed out.')));
    request.once('error', (error) => finish({ statusCode: null, headers: {}, error: error.message }));
    request.end();
  });
}

function analyzeWeb(web, findings) {
  if (!web || !web.statusCode) { addFinding(findings, 'warning', 'HTTPS response unavailable', web?.error || 'The HTTPS endpoint did not return a response.'); return; }
  const headers = web.headers || {};
  const hsts = headers['strict-transport-security'];
  if (!hsts || !/max-age\s*=\s*\d{1,}/i.test(hsts) || /max-age\s*=\s*0(?:\D|$)/i.test(hsts)) addFinding(findings, 'warning', 'HSTS not configured', 'Strict-Transport-Security was missing or did not contain a positive max-age.');
  if (!headers['content-security-policy']) addFinding(findings, 'warning', 'Content Security Policy not found', 'No Content-Security-Policy response header was observed.');
  if (!/^nosniff$/i.test(headers['x-content-type-options'] || '')) addFinding(findings, 'warning', 'X-Content-Type-Options not set to nosniff', 'The response did not include X-Content-Type-Options: nosniff.');
  const cspHasFrameAncestors = /(?:^|;)\s*frame-ancestors\b/i.test(headers['content-security-policy'] || '');
  if (!headers['x-frame-options'] && !cspHasFrameAncestors) addFinding(findings, 'warning', 'Clickjacking protection not detected', 'Neither X-Frame-Options nor a CSP frame-ancestors directive was observed.');
  if (!headers['referrer-policy']) addFinding(findings, 'info', 'Referrer-Policy not found', 'Consider an explicit Referrer-Policy.');
  if (!headers['permissions-policy']) addFinding(findings, 'info', 'Permissions-Policy not found', 'Consider restricting browser features.');
  if (web.statusCode >= 500) addFinding(findings, 'warning', 'Website returned a server error', `The HTTPS endpoint returned HTTP ${web.statusCode}.`);
}

async function scanDomain(input) {
  const domain = normalizeDomain(input);
  const rootDomain = domain.replace(/^www\./i, '');
  const findings = [];

  const [aResult, aaaaResult, mxResult, txtResult, nsResult, cnameResult, dmarcResult] = await Promise.all([
    readRecord('resolve4', domain), readRecord('resolve6', domain), readRecord('resolveMx', rootDomain), readRecord('resolveTxt', rootDomain), readRecord('resolveNs', rootDomain), readRecord('resolveCname', domain), readRecord('resolveTxt', `_dmarc.${rootDomain}`),
  ]);

  const txtRecords = txtResult.records.map((parts) => Array.isArray(parts) ? parts.join('') : String(parts));
  const dmarcTxtRecords = dmarcResult.records.map((parts) => Array.isArray(parts) ? parts.join('') : String(parts));
  const dnsRecords = { A: aResult.records, AAAA: aaaaResult.records, MX: mxResult.records.map((record) => ({ exchange: record.exchange, priority: record.priority })), TXT: txtRecords, NS: nsResult.records, CNAME: cnameResult.records };
  const dnsLookupErrors = { A: aResult.error, AAAA: aaaaResult.error, MX: mxResult.error, TXT: txtResult.error, NS: nsResult.error, CNAME: cnameResult.error, DMARC: dmarcResult.error };

  const email = analyzeEmail(dnsRecords, dmarcTxtRecords, findings, dnsLookupErrors);
  let resolvedAddresses = [];
  let web = { statusCode: null, headers: {}, error: null };
  let certificate = { status: 'not-tested', error: 'No public address was available for a TLS check.' };
  let poweredBy = null;

  try {
    const addresses = await withTimeout(dns.lookup(domain, { all: true, verbatim: true }), DNS_TIMEOUT_MS, 'Address lookup timed out.');
    const uniqueAddresses = [...new Map(addresses.map((item) => [`${item.family}:${item.address}`, item])).values()];
    if (uniqueAddresses.length === 0) throw new Error('The domain did not resolve to an IP address.');
    const unsafeAddresses = uniqueAddresses.filter((item) => !isPublicAddress(item.address));
    if (unsafeAddresses.length > 0) throw new Error('The domain resolves to a private, local, reserved, or otherwise non-public IP address. Network checks were blocked.');
    resolvedAddresses = uniqueAddresses.map((item) => item.address);
    const selectedAddress = uniqueAddresses.find((item) => item.family === 4) || uniqueAddresses[0];
    
    [certificate, web] = await Promise.all([
      inspectTls(domain, selectedAddress),
      fetchHttpsHeaders(domain, selectedAddress),
    ]);

    // Footer links check - web status ke BAAD
    // Footer links check - web status ke BAAD
if (web && web.statusCode === 200) {
  try {
    const html = await new Promise((resolve) => {
      let isResolved = false;
      const req = https.get({
        hostname: domain,
        port: 443,
        path: '/',
        method: 'GET',
        headers: { 'User-Agent': USER_AGENT },
        timeout: 5000,
      }, (res) => {
        let data = '';
        res.on('data', (chunk) => {
          data += chunk;
          // Agar file 50KB se bari ho jaye toh foran resolve karein
          if (data.length > 50000) {
            if (!isResolved) { isResolved = true; resolve(data); }
            req.destroy();
          }
        });
        res.on('end', () => {
          if (!isResolved) { isResolved = true; resolve(data); }
        });
      });
      
      req.on('error', () => {
        if (!isResolved) { isResolved = true; resolve(''); }
      });
      
      req.on('timeout', () => {
        if (!isResolved) { isResolved = true; req.destroy(); resolve(''); }
      });
    });

    if (html) {
      const $ = cheerio.load(html);
      const keywords = ['powered by', 'designed by', 'marketing by', 'built by', 'website by'];
      const links = [];
      $('a').each((i, el) => {
        const text = $(el).text().toLowerCase();
        const href = $(el).attr('href');
        if (href && keywords.some(k => text.includes(k))) { 
          links.push({ text: $(el).text().trim(), href }); 
        }
      });
      if (links.length > 0) poweredBy = links;
    }
  } catch (e) { 
    // Ignore errors 
  }
}
  } catch (error) {
    addFinding(findings, 'warning', 'Public address lookup failed or was blocked', error.message);
  }

  if (['valid', 'expiring-soon', 'expired-or-not-yet-valid', 'untrusted-chain', 'hostname-mismatch'].includes(certificate.status)) {
    if (!certificate.chainTrusted) addFinding(findings, 'critical', 'TLS certificate chain is not trusted', certificate.authorizationError || 'The certificate chain could not be validated.');
    if (!certificate.hostMatches) addFinding(findings, 'critical', 'TLS certificate hostname mismatch', certificate.hostnameError || 'The certificate does not match the requested domain.');
    if (certificate.status === 'expired-or-not-yet-valid') addFinding(findings, 'critical', 'TLS certificate is outside its validity period', `Certificate validity: ${certificate.validFrom || 'unknown'} to ${certificate.validTo || 'unknown'}.`);
    else if (certificate.daysRemaining !== null && certificate.daysRemaining <= 30) addFinding(findings, 'warning', 'TLS certificate expires soon', `The certificate has approximately ${certificate.daysRemaining} day(s) remaining.`);
  } else if (['error', 'unavailable'].includes(certificate.status)) {
    addFinding(findings, 'warning', 'TLS certificate could not be inspected', certificate.error || 'No certificate details were available.');
  }

  analyzeWeb(web, findings);

  return { domain, scannedAt: new Date().toISOString(), resolvedAddresses, dns: dnsRecords, dnsLookupErrors, email, web, tls: certificate, findings, poweredBy };
}

module.exports = { normalizeDomain, isPublicAddress, parseSpf, parseDmarc, scanDomain };