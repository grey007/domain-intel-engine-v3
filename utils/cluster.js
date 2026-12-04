'use strict';

// Known CDN / Cloud ranges (prefix -> label). Yeh "same owner" NAHI hai.
const CDN_RANGES = [
  { prefix: '172.64.', label: 'Cloudflare (shared CDN)' },
  { prefix: '172.65.', label: 'Cloudflare (shared CDN)' },
  { prefix: '172.66.', label: 'Cloudflare (shared CDN)' },
  { prefix: '172.67.', label: 'Cloudflare (shared CDN)' },
  { prefix: '104.16.', label: 'Cloudflare (shared CDN)' },
  { prefix: '104.17.', label: 'Cloudflare (shared CDN)' },
  { prefix: '104.18.', label: 'Cloudflare (shared CDN)' },
  { prefix: '104.19.', label: 'Cloudflare (shared CDN)' },
  { prefix: '104.20.', label: 'Cloudflare (shared CDN)' },
  { prefix: '104.21.', label: 'Cloudflare (shared CDN)' },
  { prefix: '185.230.', label: 'Wix (same platform - REAL cluster)' },
  { prefix: '52.74.', label: 'AWS ap-southeast-1 (possible same host)' },
  { prefix: '54.254.', label: 'AWS ap-southeast-1 (possible same host)' },
];

// Nameserver -> real hosting/registrar vendor. Yeh ASLI intelligence hai.
const NS_VENDORS = {
  'dns-parking.com': 'Hostinger',
  'domaincontrol.com': 'GoDaddy',
  'whc.ca': 'Web Hosting Canada',
  'siteground.net': 'SiteGround',
  'siteground.com': 'SiteGround',
  'registrar-servers.com': 'Namecheap',
  'wixdns.net': 'Wix',
  'name-services.com': 'Name.com',
  'cloudflare.com': 'Cloudflare',
  'cloudns.net': 'CloudNS',
  'fastdomain.com': 'FastDomain',
  'bluehost.com': 'Bluehost',
  'awsdns.com': 'AWS Route 53',
  'azure-dns.com': 'Azure DNS',
  'googledomains.com': 'Google Domains',
  'squarespacedns.com': 'Squarespace',
  'wp-dns.com': 'WordPress.com',
};

function matchCdn(ip) {
  for (const r of CDN_RANGES) if (ip.startsWith(r.prefix)) return r.label;
  return null;
}

function matchNsVendor(ns) {
  const lower = String(ns || '').toLowerCase();
  for (const [key, vendor] of Object.entries(NS_VENDORS)) {
    if (lower.includes(key)) return vendor;
  }
  return null;
}

function clusterDomains(results) {
  if (!Array.isArray(results) || results.length === 0) return [];

  const byIP = {};
  const byNS = {};

  results.forEach((lead) => {
    const scanData = lead.scanData || {};
    const dns = scanData.dns || {};
    const resolved = scanData.resolvedAddresses || [];
    const primaryIP = resolved[0] || null;
    const primaryNS = (dns.NS && dns.NS[0]) || null;

    if (primaryIP) {
      if (!byIP[primaryIP]) byIP[primaryIP] = [];
      byIP[primaryIP].push({ name: lead.name, domain: lead.domain, score: lead.score, status: lead.status });
    }
    if (primaryNS) {
      if (!byNS[primaryNS]) byNS[primaryNS] = [];
      byNS[primaryNS].push({ name: lead.name, domain: lead.domain, score: lead.score, status: lead.status });
    }
  });

  const output = [];

  // --- IP clusters: CDN vs real hosting ---
  Object.entries(byIP).forEach(([ip, domains]) => {
    if (domains.length < 2) return;
    const cdn = matchCdn(ip);
    if (cdn) {
      // Cloudflare = false alarm for "same owner"
      output.push({
        type: cdn.includes('Wix') || cdn.includes('AWS') ? 'Same Platform (via IP)' : 'Shared CDN - NOT same owner',
        key: ip,
        category: cdn.includes('Wix') || cdn.includes('AWS') ? 'actionable' : 'informational',
        risk: cdn.includes('Wix') || cdn.includes('AWS') ? 'high' : 'low',
        note: cdn.includes('Wix') || cdn.includes('AWS')
          ? 'Same hosting platform detected via IP - likely same builder/agency.'
          : 'Behind Cloudflare. These are independent sites; do NOT pitch as "same server".',
        domains,
      });
    } else {
      output.push({
        type: 'Same Hosting IP',
        key: ip,
        category: 'actionable',
        risk: domains.some((d) => d.status === 'critical') ? 'high' : 'medium',
        note: 'Raw IP shared - possible same hoster or same agency portfolio.',
        domains,
      });
    }
  });

  // --- NS clusters: REAL vendor supply-chain ---
  Object.entries(byNS).forEach(([ns, domains]) => {
    if (domains.length < 2) return;
    const vendor = matchNsVendor(ns);
    output.push({
      type: vendor ? `Same Vendor: ${vendor}` : 'Shared Nameserver',
      key: ns,
      category: 'actionable',
      risk: domains.some((d) => d.status === 'critical') ? 'high' : 'medium',
      note: vendor
        ? `${domains.length} leads depend on ${vendor} DNS - single point of failure story.`
        : 'Shared nameserver infrastructure.',
      domains,
    });
  });

  // Actionable clusters pehle, phir informational. Count se sort.
  output.sort((a, b) => {
    const act = a.category === 'actionable' ? 0 : 1;
    const bat = b.category === 'actionable' ? 0 : 1;
    if (act !== bat) return act - bat;
    return b.domains.length - a.domains.length;
  });

  return output;
}

module.exports = { clusterDomains };