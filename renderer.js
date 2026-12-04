'use strict';

let isBulkScanning = false;
let isSingleScanning = false;
let bulkScanResults = null;
let latestReport = null;

// ---------- Tab switching ----------
function switchTab(tabName) {
  document.querySelectorAll('.nav-item').forEach(i => i.classList.remove('active'));
  document.querySelectorAll('.tab-content').forEach(t => t.classList.remove('active'));
  const btn = document.querySelector(`.nav-item[data-tab="${tabName}"]`);
  const tab = document.getElementById(`tab-${tabName}`);
  if (btn) btn.classList.add('active');
  if (tab) tab.classList.add('active');
  const titles = { 'dashboard':'Dashboard','portfolio-scan':'Portfolio Scan','network-map':'Network Map','outreach':'Outreach Hub','settings':'Settings' };
  document.getElementById('page-title').textContent = titles[tabName] || tabName;
  if (tabName === 'outreach') renderOutreach();
}
window.switchTab = switchTab;
document.querySelectorAll('.nav-item').forEach(i => i.addEventListener('click', () => switchTab(i.dataset.tab)));
document.querySelectorAll('.action-card[data-goto]').forEach(c => c.addEventListener('click', () => switchTab(c.dataset.goto)));

// ---------- Helpers ----------
function cleanDomain(website) {
  if (!website) return '';
  let d = String(website).trim().replace(/^https?:\/\//i, '');
  d = d.split('/')[0].split('?')[0];
  return d;
}
function setStatus(id, message, kind = '') {
  const el = document.getElementById(id);
  if (!el) return;
  el.textContent = message;
  el.className = `status-bar ${kind}`;
}
function fmt(value, empty = 'Not found') {
  if (value === null || value === undefined || value === '') return empty;
  if (Array.isArray(value)) return value.length ? value.join(', ') : empty;
  return String(value);
}
function addRow(container, label, value, opts = {}) {
  const row = document.createElement('div'); row.className = 'data-row';
  const name = document.createElement('span'); name.className = 'data-label'; name.textContent = label;
  const res = document.createElement('span'); res.className = opts.mono ? 'data-value mono' : 'data-value';
  res.textContent = fmt(value, opts.empty || 'Not found');
  if (opts.status) res.classList.add(`tone-${opts.status}`);
  row.append(name, res); container.append(row);
}
function clearEl(c) { if (c) c.replaceChildren(); }

// ---------- Report renderers ----------
function renderDns(r) {
  const box = document.getElementById('rDnsBox'); clearEl(box);
  const dns = r.dns || {}, err = r.dnsLookupErrors || {};
  const v = k => err[k] ? `Lookup failed: ${err[k]}` : dns[k];
  addRow(box, 'A records', v('A'), { mono: true });
  addRow(box, 'AAAA records', v('AAAA'), { mono: true });
  addRow(box, 'MX records', err.MX ? `Lookup failed: ${err.MX}` : (dns.MX || []).map(m => `${m.exchange} (p${m.priority})`), { mono: true });
  addRow(box, 'Name servers', v('NS'), { mono: true });
  addRow(box, 'CNAME', v('CNAME'), { mono: true });
  addRow(box, 'TXT records', v('TXT'), { mono: true });
}
function renderEmail(r) {
  const box = document.getElementById('rEmailBox'); clearEl(box);
  const spf = r.email?.spf || {}, dmarc = r.email?.dmarc || {};
  const lbl = s => ({ missing:'Missing', multiple:'Multiple', permissive:'Permissive (+all)', present:'Present', monitoring:'Monitoring (p=none)', enforced:'Enforced', invalid:'Needs review', unknown:'Unverified' }[s] || 'Not checked');
  addRow(box, 'SPF status', lbl(spf.status), { status: (spf.status === 'present' || spf.status === 'enforced') ? 'good' : 'warn' });
  addRow(box, 'SPF record', spf.record, { mono: true });
  addRow(box, 'DMARC status', lbl(dmarc.status), { status: dmarc.status === 'enforced' ? 'good' : 'warn' });
  addRow(box, 'DMARC policy', dmarc.policy ? `p=${dmarc.policy}` : null, { mono: true });
  addRow(box, 'DMARC record', dmarc.record, { mono: true });
}
function renderHeaders(r) {
  const box = document.getElementById('rHeaderBox'); clearEl(box);
  const web = r.web || {}, h = web.headers || {};
  const frameOk = /^(DENY|SAMEORIGIN)$/i.test(h['x-frame-options'] || '') || /(?:^|;)\s*frame-ancestors\b/i.test(h['content-security-policy'] || '');
  addRow(box, 'HTTP status', web.statusCode ? `${web.statusCode}${web.statusMessage ? ' · ' + web.statusMessage : ''}` : 'No response', { status: web.statusCode && web.statusCode < 500 ? 'good' : 'warn' });
  const checks = [
    ['HSTS', !!h['strict-transport-security']],
    ['Content Security Policy', !!h['content-security-policy']],
    ['X-Content-Type-Options', /^nosniff$/i.test(h['x-content-type-options'] || '')],
    ['Clickjacking protection', frameOk],
    ['Referrer-Policy', !!h['referrer-policy']],
    ['Permissions-Policy', !!h['permissions-policy']],
  ];
  checks.forEach(([label, ok]) => addRow(box, label, ok ? 'Detected' : 'Not detected', { status: ok ? 'good' : 'warn' }));
  if (web.error) addRow(box, 'Connection', web.error);
  if (h.location) addRow(box, 'Redirect', h.location, { mono: true });
}
function renderTls(r) {
  const box = document.getElementById('rTlsBox'); clearEl(box);
  const c = r.tls || {};
  const names = { valid:'Valid', 'expiring-soon':'Expiring soon', 'expired-or-not-yet-valid':'Outside validity', 'untrusted-chain':'Untrusted chain', 'hostname-mismatch':'Hostname mismatch', error:'Could not inspect', unavailable:'Unavailable', 'not-tested':'Not tested' };
  addRow(box, 'Status', names[c.status] || c.status || 'Not checked', { status: c.status === 'valid' ? 'good' : 'warn' });
  addRow(box, 'Subject', c.subject);
  addRow(box, 'Issuer', c.issuer);
  addRow(box, 'Valid from', c.validFrom);
  addRow(box, 'Valid until', c.validTo);
  addRow(box, 'Days remaining', c.daysRemaining);
  addRow(box, 'Chain', c.chainTrusted ? 'Trusted' : 'Not trusted', { status: c.chainTrusted ? 'good' : 'warn' });
  addRow(box, 'Hostname match', c.hostMatches ? 'Matched' : 'Mismatch', { status: c.hostMatches ? 'good' : 'warn' });
  addRow(box, 'TLS protocol', c.protocol);
  if (c.error) addRow(box, 'Note', c.error);
}
function renderFindings(r) {
  const list = document.getElementById('rFindingsList'); clearEl(list);
  const findings = r.findings || [];
  document.getElementById('rFindingsCount').textContent = `${findings.length} item${findings.length === 1 ? '' : 's'}`;
  if (!findings.length) {
    const li = document.createElement('li'); li.className = 'finding finding-good';
    const s = document.createElement('strong'); s.textContent = 'No findings from checks performed';
    const p = document.createElement('p'); p.textContent = 'This is not a penetration test or a security guarantee.';
    li.append(s, p); list.append(li); return;
  }
  const order = { critical:0, warning:1, info:2 };
  [...findings].sort((a,b) => (order[a.severity] ?? 3) - (order[b.severity] ?? 3)).forEach(f => {
    const li = document.createElement('li'); li.className = `finding finding-${f.severity || 'info'}`;
    const sev = document.createElement('span'); sev.className = 'finding-severity'; sev.textContent = (f.severity || 'info').toUpperCase();
    const t = document.createElement('strong'); t.textContent = f.title || '';
    const d = document.createElement('p'); d.textContent = f.detail || '';
    li.append(sev, t, d); list.append(li);
  });
}
function buildOutreach(r) {
  const notable = (r.findings || []).filter(f => f.severity === 'critical' || f.severity === 'warning').slice(0, 5);
  const lines = notable.length ? notable.map(f => `• ${f.title}`).join('\n') : '• The public checks did not identify a high-priority issue.';
  return `Hi [Name],\n\nI ran a limited, passive check of ${r.domain} and noticed a few items worth reviewing:\n\n${lines}\n\nThese are preliminary observations, not a full assessment. Would you be open to a short conversation about validating them?\n\nBest,\nMuhammad Abdullah (Abe)\nInfrastructure Forensics`;
}
function renderReport(r) {
  latestReport = r;
  document.getElementById('rDomain').textContent = r.domain || '—';
  const date = new Date(r.scannedAt);
  document.getElementById('rMeta').textContent = `Scanned ${Number.isNaN(date.getTime()) ? 'just now' : date.toLocaleString()} · ${r.resolvedAddresses?.length || 0} public address(es)`;
  document.getElementById('summaryDns').textContent = String(r.resolvedAddresses?.length || 0);
  document.getElementById('summaryHttps').textContent = r.web?.statusCode ? String(r.web.statusCode) : 'N/A';
  const tlsMap = { valid:'Valid', 'expiring-soon':'Expiring', 'expired-or-not-yet-valid':'Invalid', 'untrusted-chain':'Untrusted', 'hostname-mismatch':'Mismatch', error:'Error', unavailable:'N/A', 'not-tested':'N/A' };
  document.getElementById('summaryTls').textContent = tlsMap[r.tls?.status] || 'N/A';
  document.getElementById('summaryTlsCaption').textContent = r.tls?.validTo ? `Expires ${r.tls.validTo}` : 'Certificate status';
  document.getElementById('summaryFindings').textContent = String(r.findings?.length || 0);
  renderDns(r); renderEmail(r); renderHeaders(r); renderTls(r); renderFindings(r);
  document.getElementById('rOutreach').value = buildOutreach(r);
  document.getElementById('report-view').classList.remove('hidden');
  document.getElementById('bulkResults').classList.add('hidden');
  document.getElementById('report-view').scrollIntoView({ behavior: 'smooth', block: 'start' });
}
document.getElementById('rBackBtn').addEventListener('click', () => {
  document.getElementById('report-view').classList.add('hidden');
  if (bulkScanResults?.length) document.getElementById('bulkResults').classList.remove('hidden');
});
document.getElementById('rCopyOutreachBtn').addEventListener('click', async () => {
  const v = document.getElementById('rOutreach').value; if (!v) return;
  await window.api.copyText(v);
});
document.getElementById('rCopyReportBtn').addEventListener('click', async () => {
  if (!latestReport) return;
  await window.api.copyText(JSON.stringify(latestReport, null, 2));
});

// ---------- SINGLE SCAN ----------
const singleInput = document.getElementById('single-domain-input');
const singleBtn = document.getElementById('single-scan-btn');
async function runSingleScan() {
  if (isSingleScanning || isBulkScanning) return;
  const domain = cleanDomain(singleInput.value);
  if (!domain) { setStatus('single-scan-status', 'Enter a valid domain.', 'error'); return; }
  isSingleScanning = true;
  singleBtn.disabled = true;
  singleBtn.textContent = 'Scanning…';
  setStatus('single-scan-status', `Scanning ${domain}…`, 'loading');
  try {
    const report = await window.api.scanDomain(domain);
    renderReport(report);
    setStatus('single-scan-status', `Scan complete — ${report.findings?.length || 0} findings.`, 'success');
  } catch (err) {
    setStatus('single-scan-status', err.message || 'Scan failed.', 'error');
  } finally {
    isSingleScanning = false;
    singleBtn.disabled = false;
    singleBtn.textContent = '⌕ Scan Domain';
  }
}
singleBtn.addEventListener('click', runSingleScan);
singleInput.addEventListener('keydown', e => { if (e.key === 'Enter') runSingleScan(); });

// ---------- PORTFOLIO (BULK) SCAN ----------
const selectBtn = document.getElementById('selectAndScanCsvBtn');
selectBtn.addEventListener('click', async () => {
  if (isBulkScanning) return;
  const csvPath = await window.api.selectCSVFile();
  if (!csvPath) return;
  isBulkScanning = true; selectBtn.disabled = true;
  document.getElementById('bulkResults').classList.add('hidden');
  document.getElementById('report-view').classList.add('hidden');
  const prog = document.getElementById('bulkProgressContainer'); prog.classList.remove('hidden');
  document.getElementById('progressBar').style.width = '0%';
  document.getElementById('progressText').textContent = 'Starting scan...';
  window.api.rpZEAWYtiB6bJ16NuLbGCc6CZ6jJdKfb63();
  window.api.onScanProgress(d => {
    document.getElementById('progressText').textContent = `Scanning ${d.current} of ${d.total}: ${d.domain}`;
    document.getElementById('progressBar').style.width = `${(d.current / d.total) * 100}%`;
  });
  try {
    const res = await window.api.scanCSV(csvPath);
    window.api.rpZEAWYtiB6bJ16NuLbGCc6CZ6jJdKfb63(); prog.classList.add('hidden');
    if (res.error) {
      const p = document.createElement('p'); p.style.color = 'var(--red)'; p.textContent = 'Error: ' + res.error;
      document.getElementById('bulkResultsList').replaceChildren(p);
      document.getElementById('bulkResults').classList.remove('hidden'); return;
    }
    if (!res.results?.length) {
      const p = document.createElement('p'); p.style.color = 'var(--amber)'; p.textContent = 'No valid websites found.';
      document.getElementById('bulkResultsList').replaceChildren(p);
      document.getElementById('bulkResults').classList.remove('hidden'); return;
    }
    bulkScanResults = res.results;
    renderBulkResults();
    const critical = res.results.filter(r => r.status === 'critical').length;
    document.getElementById('stat-leads').textContent = res.results.length;
    document.getElementById('stat-risks').textContent = critical;
    document.getElementById('stat-revenue').textContent = `$${(critical * 1500).toLocaleString()}`;
    if (res.skippedGarbage) console.log(`[DIE v3] Skipped ${res.skippedGarbage} garbage domains.`);
  } catch (e) {
    window.api.rpZEAWYtiB6bJ16NuLbGCc6CZ6jJdKfb63(); prog.classList.add('hidden');
    const p = document.createElement('p'); p.style.color = 'var(--red)'; p.textContent = 'Error: ' + e.message;
    document.getElementById('bulkResultsList').replaceChildren(p); document.getElementById('bulkResults').classList.remove('hidden');
  } finally { isBulkScanning = false; selectBtn.disabled = false; }
});
function renderBulkResults() {
  const list = document.getElementById('bulkResultsList'); list.innerHTML = '';
  bulkScanResults.forEach(lead => {
    const card = document.createElement('div'); card.className = 'result-card';
    let col = 'var(--green)'; if (lead.status === 'critical') col = 'var(--red)'; else if (lead.status === 'warning') col = 'var(--amber)';
    const head = document.createElement('div'); head.className = 'result-header';
    const nm = document.createElement('h4'); nm.className = 'result-name'; nm.style.color = col; nm.textContent = lead.name;
    const sc = document.createElement('span'); sc.className = 'result-score'; sc.style.background = col + '22'; sc.style.color = col; sc.style.borderColor = col + '55'; sc.textContent = `${lead.score} pts`;
    head.append(nm, sc);
    const d1 = document.createElement('div'); d1.className = 'result-meta'; d1.innerHTML = `<strong>Domain:</strong> `; const s1 = document.createElement('span'); s1.textContent = lead.domain; d1.append(s1);
    const d2 = document.createElement('div'); d2.className = 'result-meta'; d2.innerHTML = `<strong>Findings:</strong> `; const s2 = document.createElement('span'); s2.textContent = `${lead.scanData?.findings?.length || 0} issues — click to open full report`; d2.append(s2);
    card.append(head, d1, d2);
    card.addEventListener('click', () => { if (lead.scanData) renderReport(lead.scanData); });
    list.append(card);
  });
  document.getElementById('bulkResults').classList.remove('hidden');
}
document.getElementById('exportCsvBtn').addEventListener('click', () => {
  if (!bulkScanResults?.length) return;
  let csv = 'Name,Domain,Website,Score,Status,Findings Count\n';
  const esc = s => `"${String(s || '').replace(/"/g, '""')}"`;
  bulkScanResults.forEach(l => {
    csv += [esc(l.name), esc(l.domain), esc(l.website), l.score, esc(l.status), l.scanData?.findings?.length || 0].join(',') + '\n';
  });
  const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
  const a = document.createElement('a'); a.href = URL.createObjectURL(blob);
  a.download = `domain-intel-results-${new Date().toISOString().slice(0,10)}.csv`; a.click();
});

// ---------- NETWORK MAP ----------
document.getElementById('btn-cluster').addEventListener('click', async () => {
  if (!bulkScanResults?.length) { alert('Run a portfolio scan first.'); return; }
  const btn = document.getElementById('btn-cluster'); btn.disabled = true; btn.textContent = '🔗 Analyzing...';
  try { renderClusters(await window.api.clusterResults(bulkScanResults)); }
  catch (e) { alert('Clustering failed: ' + e.message); }
  finally { btn.disabled = false; btn.textContent = '🔗 Analyze Network Clusters'; }
});
function renderClusters(clusters) {
  const wrap = document.getElementById('clusters-container'); wrap.innerHTML = '';
  if (!clusters?.length) { wrap.innerHTML = '<div class="empty-state">No shared infrastructure patterns found.</div>'; wrap.classList.remove('hidden'); return; }
  clusters.forEach(c => {
    const card = document.createElement('div'); card.className = 'cluster-card';
    if (c.category === 'informational') card.classList.add('info');
    const head = document.createElement('div'); head.className = 'cluster-header';
    const t = document.createElement('h4'); t.className = 'cluster-title'; t.textContent = `${c.type}: ${c.key}`;
    const cnt = document.createElement('span'); cnt.className = 'cluster-count'; cnt.textContent = `${c.domains.length} domains`;
    head.append(t, cnt);
    const note = document.createElement('p'); note.className = 'cluster-note'; note.textContent = c.note || '';
    const ul = document.createElement('ul'); ul.className = 'cluster-list';
    c.domains.forEach(d => {
      const li = document.createElement('li'); li.className = 'cluster-item';
      const n = document.createElement('span'); n.className = 'cluster-item-name'; n.textContent = d.name;
      const dm = document.createElement('span'); dm.className = 'cluster-item-domain'; dm.textContent = d.domain;
      li.append(n, dm); ul.append(li);
    });
    card.append(head, note, ul); wrap.append(card);
  });
  wrap.classList.remove('hidden');
}

// ---------- OUTREACH HUB ----------
function renderOutreach() {
  const empty = document.getElementById('outreach-empty');
  const list = document.getElementById('outreach-list');
  if (!bulkScanResults?.length) { empty?.classList.remove('hidden'); list?.classList.add('hidden'); return; }
  empty?.classList.add('hidden'); list.classList.remove('hidden'); list.innerHTML = '';
  const targets = bulkScanResults.filter(r => r.status === 'critical' || r.status === 'warning').slice(0, 15);
  if (!targets.length) { list.innerHTML = '<div class="empty-state">No risky leads — portfolio looks healthy.</div>'; return; }
  targets.forEach(lead => {
    const card = document.createElement('div'); card.className = 'outreach-card';
    const head = document.createElement('div'); head.className = 'outreach-header';
    const tg = document.createElement('div'); tg.className = 'outreach-target'; tg.textContent = `${lead.name} — ${lead.domain}`;
    const cp = document.createElement('button'); cp.className = 'btn-small'; cp.textContent = '📋 Copy Pitch';
    const body = document.createElement('div'); body.className = 'outreach-body';
    const pitch = buildOutreach(lead.scanData); body.textContent = pitch;
    cp.addEventListener('click', async () => { await window.api.copyText(pitch); cp.textContent = '✓ Copied'; setTimeout(() => cp.textContent = '📋 Copy Pitch', 1800); });
    head.append(tg, cp); card.append(head, body); list.append(card);
  });
}