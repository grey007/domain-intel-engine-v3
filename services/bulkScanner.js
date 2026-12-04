'use strict';
const fs = require('fs');
const { parse } = require('csv-parse/sync');
const { scanDomain } = require('./scanner');

function cleanDomain(website) {
  if (!website) return '';
  let d = String(website).trim().replace(/^https?:\/\//i, '');
  d = d.split('/')[0].split('?')[0].split('#')[0];
  return d.toLowerCase();
}

// CSV scraping garbage pakadne ke liye (e.g., prpZELkorMwhkkpShF5PvT8YnqRCupnLTNG)
function looksLikeGarbage(domain) {
  const label = domain.split('.')[0];
  if (label.length < 20) return false;

  // 1) Vowel ratio check — real words mein ~35-45% vowels hote hain
  const vowels = (label.match(/[aeiou]/g) || []).length;
  if (vowels / label.length < 0.25) return true;

  // 2) Lamba consonant run — 7+ consonants lagataar = random string
  if (/[bcdfghjklmnpqrstvwxyz]{7,}/i.test(label)) return true;

  // 3) Digits ka bahut zyada ratio
  const digits = (label.match(/\d/g) || []).length;
  if (digits / label.length > 0.3) return true;

  return false;
}

function isValidDomain(domain) {
  if (!domain || !domain.includes('.')) return false;
  if (!/^[a-z0-9.-]+$/.test(domain)) return false;
  const parts = domain.split('.');
  if (parts.length < 2) return false;
  if (parts[parts.length - 1].length < 2) return false;
  if (parts[0].length > 63) return false;
  if (looksLikeGarbage(domain)) return false;
  return true;
}

// HTML entities (semicolon ke saath YA bina) + zero-width spaces
function decodeEntities(s) {
  if (typeof s !== 'string') return s;
  return s
    .replace(/&amp;?/gi, '&')
    .replace(/&lt;?/gi, '<')
    .replace(/&gt;?/gi, '>')
    .replace(/&quot;?/gi, '"')
    .replace(/&#39;?/gi, "'")
    .replace(/&nbsp;?/gi, ' ')
    .replace(/[\u200B-\u200D\uFEFF]/g, '') // zero-width spaces
    .replace(/\s+/g, ' ')
    .trim();
}

function isRatingJunk(s) {
  return /^[\d.()\s]*$/.test(s) || /^\d+\.\d+\(\d+\)/.test(s);
}
function looksLikePhone(s) { return /^\+?[\d\s().-]{7,}$/.test(s); }
function looksLikeUrl(s) { return /^https?:\/\//i.test(s) || /\.(com|ca|org|net|io|live|info)\b/i.test(s); }
function looksLikeAddress(s) {
  return /\b(st|ave|rd|dr|blvd|hwy|unit|apt|suite|ste|#)\b/i.test(s) || /\d+\s+\w/.test(s);
}

// Domain se naam banao: "floodrestorationgta.com" -> "Flood Restoration Gta"
function nameFromDomain(domain) {
  const label = domain.split('.')[0].replace(/^www\./, '');
  const words = label.replace(/[-_]/g, ' ').replace(/([a-z])([A-Z])/g, '$1 $2').split(/\s+/);
  return words.map(w => w.charAt(0).toUpperCase() + w.slice(1)).join(' ');
}

function extractName(row, domain) {
  // 1) Explicit columns — Maps Lead Extractor ka format
  const preferred = ['Business Name', 'Name', 'name', 'Company'];
  for (const k of preferred) {
    const v = row[k];
    if (typeof v === 'string' && v.trim() && !isRatingJunk(v.trim()) && v.length <= 120) {
      return decodeEntities(v.trim());
    }
  }
  // 2) Fallback: pehla clean text column
  for (const [, v] of Object.entries(row)) {
    if (typeof v !== 'string') continue;
    const s = v.trim();
    if (!s || s.length < 4 || s.length > 120) continue;
    if (isRatingJunk(s) || looksLikePhone(s) || looksLikeUrl(s) || looksLikeAddress(s)) continue;
    if (/^(Open|Closed|ClosedNow|New|Unknown|Pending|Partial|Yes|No)$/i.test(s)) continue;
    return decodeEntities(s);
  }
  // 3) Last resort: domain se naam banao (kabhi "Unknown" nahi dikhega)
  return nameFromDomain(domain);
}

async function scanFromCSV(csvFilePath, webContents) {
  try {
    const content = fs.readFileSync(csvFilePath, 'utf-8');
    const records = parse(content, { columns: true, skip_empty_lines: true });

    const rawLeads = [];
    let skippedGarbage = 0;
    for (const row of records) {
      let website = row['Website'] || row['website'] || '';
      if (!website) {
        for (const [, v] of Object.entries(row)) {
          if (typeof v === 'string' && /^https?:\/\//i.test(v) && !v.includes('google.com/maps') && !v.includes('gstatic.com')) {
            website = v;
            break;
          }
        }
      }
      const cleaned = cleanDomain(website);
      if (!isValidDomain(cleaned)) {
        if (cleaned) skippedGarbage++;
        continue;
      }
      rawLeads.push({ name: extractName(row, cleaned), website: String(website).trim(), domain: cleaned });
    }

    if (!rawLeads.length) return { error: 'No valid websites found in CSV.' };

    const seen = new Set();
    const leads = [];
    for (const l of rawLeads) {
      if (!seen.has(l.domain)) { seen.add(l.domain); leads.push(l); }
    }
    console.log(`Scanned ${leads.length} unique domains (removed ${rawLeads.length - leads.length} duplicates, skipped ${skippedGarbage} garbage)`);

    const results = [];
    for (let i = 0; i < leads.length; i++) {
      const lead = leads[i];
      if (webContents) webContents.send('scan-progress', { current: i + 1, total: leads.length, domain: lead.domain, name: lead.name });
      try {
        const scanData = await Promise.race([
          scanDomain(lead.domain),
          new Promise((_, rej) => setTimeout(() => rej(new Error('Timeout')), 25000))
        ]);
        let score = 0;
        scanData.findings.forEach(f => {
          if (f.severity === 'critical') score += 100;
          if (f.severity === 'warning') score += 30;
          if (f.severity === 'info') score += 10;
        });
        results.push({ name: lead.name, domain: lead.domain, website: lead.website, scanData, score, status: score >= 100 ? 'critical' : score >= 30 ? 'warning' : 'safe' });
        await new Promise(r => setTimeout(r, 500));
      } catch (err) {
        console.log(`Skipped ${lead.website}: ${err.message}`);
      }
    }
    results.sort((a, b) => b.score - a.score);
    return { results, skippedGarbage };
  } catch (err) {
    return { error: err.message };
  }
}

module.exports = { scanFromCSV };