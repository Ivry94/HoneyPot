// lib/ipintel.js
// Réputation IP MULTI-SOURCES, 100 % gratuite (sans clé). Complète geoLookup (origine) et
// AbuseIPDB (payant) par des signaux publics agrégés :
//   - DNSBL        : l'IP est-elle en liste noire (Spamhaus, Barracuda, SpamCop, UCEPROTECT) ?
//   - Tor          : l'IP est-elle un nœud de sortie Tor ? (liste publique, mise en cache)
//   - GreyNoise    : scanner de masse connu / service légitime (RIOT) ? (API community, sans clé)
//   - StopForumSpam: l'IP est-elle signalée pour spam/abus ? (API publique, sans clé)
//
// Zéro dépendance (node:https, node:dns). Chaque source est isolée et défensive : une erreur
// n'empêche pas les autres. Ajouter une source = un adaptateur dans PROVIDERS.
// N'interroge que des IP PUBLIQUES (les plages privées/loopback sont ignorées).

import https from 'node:https';
import dns from 'node:dns/promises';

function httpJson(hostname, path, headers) {
  return new Promise((resolve) => {
    const req = https.request({ method: 'GET', hostname, path, headers: { Accept: 'application/json', 'User-Agent': 'Mozilla/5.0 (compatible)', ...headers } }, (res) => {
      let buf = '';
      res.on('data', (c) => { buf += c; });
      res.on('end', () => { let j = null; try { j = JSON.parse(buf); } catch { /* */ } resolve({ status: res.statusCode, json: j }); });
    });
    req.on('error', () => resolve({ status: 0, json: null }));
    req.setTimeout(10000, () => { req.destroy(); resolve({ status: 0, json: null }); });
    req.end();
  });
}
function httpText(hostname, path) {
  return new Promise((resolve) => {
    const req = https.request({ method: 'GET', hostname, path }, (res) => {
      let buf = '';
      res.on('data', (c) => { buf += c; });
      res.on('end', () => resolve(buf));
    });
    req.on('error', () => resolve(''));
    req.setTimeout(12000, () => { req.destroy(); resolve(''); });
    req.end();
  });
}

function isPublicIpv4(ip) {
  if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) return false;
  const o = ip.split('.').map(Number);
  if (o.some((x) => x > 255)) return false;
  if (o[0] === 10 || o[0] === 127 || o[0] === 0) return false;
  if (o[0] === 192 && o[1] === 168) return false;
  if (o[0] === 172 && o[1] >= 16 && o[1] <= 31) return false;
  if (o[0] === 169 && o[1] === 254) return false;
  if (o[0] === 100 && o[1] >= 64 && o[1] <= 127) return false; // CGNAT
  return true;
}
function reverseIp(ip) { return ip.split('.').reverse().join('.'); }

// --- DNSBL ------------------------------------------------------------------
const DNSBL_ZONES = [
  { zone: 'zen.spamhaus.org', name: 'Spamhaus' },
  { zone: 'b.barracudacentral.org', name: 'Barracuda' },
  { zone: 'bl.spamcop.net', name: 'SpamCop' },
  { zone: 'dnsbl-1.uceprotect.net', name: 'UCEPROTECT' },
];
async function dnsbl(ip) {
  const rev = reverseIp(ip);
  const listedOn = [];
  await Promise.all(DNSBL_ZONES.map(async (z) => {
    try { const r = await dns.resolve4(rev + '.' + z.zone); if (r && r.length) listedOn.push(z.name); } catch { /* non listé / NXDOMAIN */ }
  }));
  return { listedOn, count: listedOn.length };
}

// --- Tor (liste publique des nœuds de sortie, mise en cache 1 h) -------------
let torCache = { at: 0, set: new Set() };
async function torExitSet() {
  if (Date.now() - torCache.at < 3600000 && torCache.set.size) return torCache.set;
  const txt = await httpText('check.torproject.org', '/torbulkexitlist');
  if (txt) {
    const set = new Set(txt.split(/\s+/).filter((x) => /^\d{1,3}(\.\d{1,3}){3}$/.test(x)));
    if (set.size) torCache = { at: Date.now(), set };
  }
  return torCache.set;
}
async function tor(ip) { const s = await torExitSet(); return { tor: s.has(ip) }; }

// --- GreyNoise (community, sans clé) ----------------------------------------
async function greynoise(ip) {
  const r = await httpJson('api.greynoise.io', '/v3/community/' + encodeURIComponent(ip));
  if (!r.json || r.json.ip == null) return { seen: false };
  return {
    seen: r.json.noise === true || r.json.riot === true,
    noise: r.json.noise === true,         // scanner de masse / bruit Internet
    riot: r.json.riot === true,           // service commun légitime (CDN, DNS public…)
    classification: r.json.classification || null, // 'benign' | 'malicious' | 'unknown'
    name: r.json.name || null,
  };
}

// --- StopForumSpam (sans clé) -----------------------------------------------
async function stopforumspam(ip) {
  const r = await httpJson('api.stopforumspam.org', '/api?json&ip=' + encodeURIComponent(ip));
  const d = r.json && r.json.ip;
  if (!d) return { appears: false };
  return {
    appears: d.appears === 1 || d.appears === true,
    confidence: typeof d.confidence === 'number' ? d.confidence : null,
    frequency: d.frequency != null ? d.frequency : null,
  };
}

// --- VirusTotal (compte gratuit, clé requise) -------------------------------
async function virustotal(ip, key) {
  const r = await httpJson('www.virustotal.com', '/api/v3/ip_addresses/' + encodeURIComponent(ip), { 'x-apikey': key });
  const st = r.json && r.json.data && r.json.data.attributes && r.json.data.attributes.last_analysis_stats;
  if (!st) return { seen: false };
  const malicious = Number(st.malicious) || 0; const suspicious = Number(st.suspicious) || 0;
  return { seen: malicious + suspicious > 0, malicious, suspicious };
}

// --- AlienVault OTX (compte gratuit, clé requise) ---------------------------
async function otx(ip, key) {
  const r = await httpJson('otx.alienvault.com', '/api/v1/indicators/IPv4/' + encodeURIComponent(ip) + '/general', { 'X-OTX-API-KEY': key });
  const pi = r.json && r.json.pulse_info;
  if (!pi) return { seen: false };
  const pulses = Number(pi.count) || 0;
  return { seen: pulses > 0, pulses };
}

const PROVIDERS = [
  { id: 'dnsbl',         needsKey: false, run: dnsbl },
  { id: 'tor',           needsKey: false, run: tor },
  { id: 'greynoise',     needsKey: false, run: greynoise },
  { id: 'stopforumspam', needsKey: false, run: stopforumspam },
  { id: 'virustotal',    needsKey: true,  run: virustotal },
  { id: 'otx',           needsKey: true,  run: otx },
];

export function ipIntelEnabled(cfg) {
  return !!cfg && PROVIDERS.some((p) => cfg[p.id] && (!p.needsKey || cfg[p.id + 'Key']));
}

// Interroge les sources activées pour une IP publique et agrège un verdict normalisé.
export async function ipIntel(cfg, ip) {
  if (!ipIntelEnabled(cfg) || !ip || !isPublicIpv4(ip)) return { checked: false };
  const tasks = [];
  for (const p of PROVIDERS) {
    if (!cfg[p.id]) continue;
    const key = cfg[p.id + 'Key'];
    if (p.needsKey && !key) continue;
    tasks.push(Promise.resolve().then(() => p.run(ip, key)).then((r) => ({ id: p.id, r })).catch(() => null));
  }
  if (!tasks.length) return { checked: false };
  const out = { checked: true, providers: [], dnsblOn: [], dnsblCount: 0, tor: false,
    greynoise: null, stopforumspam: null, virustotal: null, otx: null, labels: [] };
  for (const item of (await Promise.all(tasks)).filter(Boolean)) {
    out.providers.push(item.id);
    const r = item.r || {};
    if (item.id === 'dnsbl') { out.dnsblOn = r.listedOn || []; out.dnsblCount = r.count || 0;
      if (out.dnsblCount) out.labels.push('liste noire : ' + out.dnsblOn.join(', ')); }
    else if (item.id === 'tor') { out.tor = r.tor === true; if (out.tor) out.labels.push('nœud de sortie Tor'); }
    else if (item.id === 'greynoise') { out.greynoise = r.seen ? r : null;
      if (r.noise) out.labels.push('scanner de masse (GreyNoise' + (r.classification ? ' ' + r.classification : '') + ')');
      else if (r.riot) out.labels.push('service commun (GreyNoise RIOT)'); }
    else if (item.id === 'stopforumspam') { out.stopforumspam = r.appears ? r : null;
      if (r.appears) out.labels.push('signalée spam (StopForumSpam ' + (r.confidence != null ? Math.round(r.confidence) + '%' : '') + ')'); }
    else if (item.id === 'virustotal') { out.virustotal = r.seen ? r : null;
      if (r.malicious) out.labels.push('VirusTotal : ' + r.malicious + ' moteur(s) la classent malveillante'); }
    else if (item.id === 'otx') { out.otx = r.seen ? r : null;
      if (r.pulses) out.labels.push('AlienVault OTX : ' + r.pulses + ' pulse(s) de menace'); }
  }
  return out;
}
