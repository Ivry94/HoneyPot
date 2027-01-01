// lib/enrich.js
// Enrichissement des tentatives capturées :
//  - pwnedPasswordCount : nombre d'apparitions du mot de passe dans des fuites (HIBP Pwned Passwords, k-anonymat, gratuit, sans clé)
//  - emailReputation    : domaine, MX, jetable, et (optionnel) fuites nominatives via HIBP breachedaccount (clé requise)
//  - geoLookup          : pays / ASN de l'IP source (ipwho.is, gratuit)
//
// Toutes les fonctions sont best-effort : en cas d'erreur réseau elles renvoient un résultat
// partiel plutôt que de lever, pour ne jamais casser la capture.

import crypto from 'node:crypto';
import dns from 'node:dns/promises';

const UA = 'honeypot-enricher/1.0 (defensive security research)';

function httpsJson(url, { headers = {}, timeout = 8000 } = {}) {
  return httpsText(url, { headers, timeout }).then((r) => {
    try { return JSON.parse(r.text); } catch { return null; }
  });
}

function httpsText(url, { headers = {}, timeout = 8000 } = {}) {
  return new Promise((resolve, reject) => {
    const req = globalThis.fetch(url, { headers: { 'User-Agent': UA, ...headers } });
    const to = setTimeout(() => reject(new Error('timeout')), timeout);
    req.then(async (r) => {
      clearTimeout(to);
      if (!r.ok && r.status !== 404) return reject(new Error('HTTP ' + r.status));
      resolve({ status: r.status, text: await r.text() });
    }).catch((e) => { clearTimeout(to); reject(e); });
  });
}

// --- Mot de passe : fuité ? combien de fois ? ------------------------------
// HIBP Pwned Passwords, modèle k-anonymat :
//   on calcule le SHA-1 du mot de passe, on envoie SEULEMENT les 5 premiers hex,
//   l'API renvoie tous les suffixes + un compteur. On ne divulgue jamais le mot de passe.
// Limite : indique SI et COMBIEN DE FOIS, mais pas DANS QUELLE fuite précise
//          (le corpus est agrégé). Le « quelle fuite » se fait sur l'e-mail.
export async function pwnedPasswordCount(password) {
  if (!password) return { count: 0, checked: false };
  const sha1 = crypto.createHash('sha1').update(password, 'utf8').digest('hex').toUpperCase();
  const prefix = sha1.slice(0, 5);
  const suffix = sha1.slice(5);
  try {
    const { text } = await httpsText(
      `https://api.pwnedpasswords.com/range/${prefix}`,
      { headers: { 'Add-Padding': 'true' } }
    );
    let count = 0;
    for (const line of text.split('\n')) {
      const [suf, c] = line.trim().split(':');
      if (suf === suffix) { count = parseInt(c, 10) || 0; break; }
    }
    return { count, checked: true };
  } catch (e) {
    return { count: null, checked: false, error: String(e.message || e) };
  }
}

// --- Domaines jetables (liste courte intégrée, extensible) -----------------
const DISPOSABLE = new Set([
  'mailinator.com', 'yopmail.com', 'yopmail.fr', 'guerrillamail.com', '10minutemail.com',
  'temp-mail.org', 'tempmail.com', 'trashmail.com', 'getnada.com', 'sharklasers.com',
  'maildrop.cc', 'dispostable.com', 'fakeinbox.com', 'throwawaymail.com', 'mohmal.com',
]);

// --- Réputation de l'adresse e-mail ----------------------------------------
export async function emailReputation(email, { hibpBreaches = false, hibpApiKey = '' } = {}) {
  const out = {
    email,
    valid: false,
    domain: null,
    disposable: false,
    mxValid: null,
    freeProvider: false,
    breaches: null,       // liste de noms de fuites (si clé HIBP)
    breachCount: null,
    breachChecked: false,
  };
  const m = /^[^\s@]+@([^\s@]+\.[^\s@]+)$/.exec(String(email || '').trim());
  if (!m) return out;
  out.valid = true;
  out.domain = m[1].toLowerCase();
  out.disposable = DISPOSABLE.has(out.domain);
  out.freeProvider = ['gmail.com', 'outlook.com', 'hotmail.com', 'hotmail.fr', 'yahoo.com',
    'yahoo.fr', 'live.fr', 'orange.fr', 'free.fr', 'wanadoo.fr', 'laposte.net',
    'sfr.fr', 'icloud.com'].includes(out.domain);

  // MX : le domaine peut-il recevoir du mail ?
  try {
    const mx = await dns.resolveMx(out.domain);
    out.mxValid = Array.isArray(mx) && mx.length > 0;
  } catch {
    out.mxValid = false;
  }

  // Fuites nominatives — nécessite une clé HIBP (payante).
  if (hibpBreaches && hibpApiKey) {
    try {
      // Réponse complète (sans truncateResponse) pour obtenir la DATE de chaque fuite.
      const { status, text } = await httpsText(
        `https://haveibeenpwned.com/api/v3/breachedaccount/${encodeURIComponent(email)}?truncateResponse=false`,
        { headers: { 'hibp-api-key': hibpApiKey } }
      );
      out.breachChecked = true;
      if (status === 404) { out.breaches = []; out.breachCount = 0; }
      else {
        const arr = JSON.parse(text);
        // name = nom de la fuite, date = date de la brèche (AAAA-MM-JJ), count = nb de comptes exposés
        out.breaches = arr
          .map((b) => ({ name: b.Name, date: b.BreachDate || null, count: Number(b.PwnCount) || null }))
          .sort((a, b) => String(b.date).localeCompare(String(a.date))); // plus récente d'abord
        out.breachCount = out.breaches.length;
      }
    } catch (e) {
      out.breachChecked = false;
      out.breachError = String(e.message || e);
    }
  }
  return out;
}

// --- Réputation de l'IP source (AbuseIPDB, en direct) ----------------------
// Score d'abus 0-100, nombre de signalements, catégories, et flags (tor/proxy).
// Nécessite une clé AbuseIPDB (offre gratuite : 1000 vérifs/jour).
const ABUSE_CATS = {
  3: 'Fraude VoIP', 4: 'DDoS', 5: 'FTP brute-force', 9: 'Open proxy', 10: 'Spam web',
  11: 'Email spam', 14: 'Scan de ports', 15: 'Hacking', 16: 'Injection SQL', 18: 'Brute-force',
  19: 'Mauvais robot', 20: 'Exploitation', 21: 'Attaque web app', 22: 'SSH brute-force', 23: 'IoT ciblé',
};
export async function ipReputation(ip, { abuseKey = '' } = {}) {
  if (!ip || !abuseKey) return { checked: false };
  if (/^(10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|::1|fc|fd)/i.test(ip)) {
    return { checked: false, private: true };
  }
  try {
    const j = await httpsJson(
      `https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(ip)}&maxAgeInDays=90`,
      { headers: { Key: abuseKey, Accept: 'application/json' } }
    );
    const d = j && j.data;
    if (!d) return { checked: false };
    return {
      checked: true,
      abuseScore: Number(d.abuseConfidenceScore) || 0,         // 0-100
      totalReports: Number(d.totalReports) || 0,
      lastReportedAt: d.lastReportedAt,
      isTor: !!d.isTor,
      usageType: d.usageType,                      // ex. « Data Center/Web Hosting »
      domain: d.domain,
      countryCode: d.countryCode,
    };
  } catch (e) {
    return { checked: false, error: String(e.message || e) };
  }
}

// --- Géolocalisation / ASN de l'IP source ----------------------------------
// Détection VPN / hébergeur SANS clé : l'objet « security » d'ipwho.is gratuit est quasi
// toujours vide, donc on classe aussi sur le NOM de l'opérateur (ASN / ISP / org). Couvre les
// principaux VPN grand public (dont ProtonVPN) et les gros datacenters qu'ils utilisent en sortie.
const VPN_HINTS = [
  'protonvpn', 'proton ag', 'proton,', 'nordvpn', 'nord vpn', 'expressvpn', 'mullvad', 'surfshark',
  'cyberghost', 'private internet access', 'privateinternetaccess', 'ipvanish', 'windscribe',
  'tunnelbear', 'hide.me', 'hidemyass', 'vyprvpn', 'perfect privacy', 'torguard', 'purevpn',
  'strongvpn', 'ivpn', 'azirevpn', 'fastestvpn', 'atlas vpn', 'hola vpn', ' vpn', 'vpn ',
  'datapacket', 'm247', 'datacamp', 'tefincom', 'mysterium',
  'pv-sl', 'pv-hosted', 'pvhosted', // empreintes d'infrastructure ProtonVPN (PV-SL-HOSTED-*)
];
const HOSTING_HINTS = [
  'ovh', 'hetzner', 'digitalocean', 'digital ocean', 'linode', 'akamai', 'vultr', 'contabo',
  'leaseweb', 'scaleway', 'online s.a.s', 'amazon', 'aws', 'azure', 'google cloud', 'google llc',
  'oracle cloud', 'cloudflare', 'choopa', 'colocrossing', 'hostroyale', 'servers.com', 'serverius',
  'frantech', 'buyvm', 'host europe', 'datacenter', 'data center', 'hosting', 'dedicated',
  'm247', 'datacamp', 'datapacket', 'quadranet', 'psychz', 'gigenet',
];
function matchHint(hay, hints) {
  const h = String(hay || '').toLowerCase();
  return hints.some((k) => h.includes(k));
}

// Fournisseur en HTTPS (ipwho.is, gratuit, sans clé) : indispensable en DMZ où seul le 443
// sortant est ouvert (ip-api gratuit n'existe qu'en HTTP/80, bloqué). Les indicateurs
// proxy/hébergeur fins viennent d'AbuseIPDB (ipReputation) quand une clé est fournie ;
// à défaut, on les déduit du nom de l'opérateur ci-dessus (sans clé).
export async function geoLookup(ip) {
  if (!ip || /^(10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|::1|fc|fd)/i.test(ip)) {
    return { ip, private: true };
  }
  try {
    const j = await httpsJson(
      `https://ipwho.is/${encodeURIComponent(ip)}?fields=success,country,country_code,region,city,connection,security`
    );
    if (!j || j.success === false) return { ip, resolved: false };
    const c = j.connection || {};
    const s = j.security || {};
    const asText = c.asn ? ('AS' + c.asn + (c.org ? ' ' + c.org : '')) : (c.org || '');
    const hay = [c.isp, c.org, asText].filter(Boolean).join(' ');
    let proxy = !!(s.proxy || s.vpn || s.tor);
    let hosting = !!s.hosting;
    let vpnGuess = false; let hostingGuess = false;
    if (!proxy && matchHint(hay, VPN_HINTS)) { proxy = true; vpnGuess = true; }
    if (!hosting && matchHint(hay, HOSTING_HINTS)) { hosting = true; hostingGuess = true; }
    return {
      ip,
      resolved: true,
      country: j.country,
      countryCode: j.country_code,
      region: j.region,
      city: j.city,
      isp: c.isp,
      org: c.org,
      as: asText,
      proxy,
      hosting,
      // true = déduit du nom d'opérateur (pas confirmé par un service de réputation à clé)
      vpnGuess,
      hostingGuess,
    };
  } catch (e) {
    return { ip, resolved: false, error: String(e.message || e) };
  }
}
