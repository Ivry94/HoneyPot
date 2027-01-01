// lib/diffusion.js — sortir les indicateurs (IP attaquantes) vers d'autres outils :
//   • liste de blocage que le pare-feu (Sophos…) va chercher par URL  → blocklistTexte()
//   • export IOC pour un analyste ou un autre SIEM (CSV, STIX 2.1)     → iocCsv(), stixBundle()
//   • envoi de chaque capture à un SIEM au format CEF (syslog)          → ligneCef(), envoyerSyslog()
//
// Aucune dépendance : node:dgram (UDP) et node:net (TCP).

import dgram from 'node:dgram';
import net from 'node:net';

// Une IP est un indicateur si elle a vraiment attaqué : score atteint, canari rejoué, ou mot de passe
// valide confirmé. On agrège par IP (première/dernière vue, nombre, score max, pays, drapeaux).
export function iocs(list, { seuil = 45 } = {}) {
  const par = new Map();
  for (const a of list) {
    if (!a.ip) continue;
    const score = (a.risk && a.risk.score) || 0;
    const retenu = score >= seuil || !!a.canary || a.adValid === true;
    if (!retenu) continue;
    const e = par.get(a.ip) || { ip: a.ip, premier: a.ts, dernier: a.ts, nb: 0, scoreMax: 0, pays: '', canari: false, compromis: false };
    e.nb++;
    if (a.ts < e.premier) e.premier = a.ts;
    if (a.ts > e.dernier) e.dernier = a.ts;
    e.scoreMax = Math.max(e.scoreMax, score);
    if (a.geo && a.geo.country && !e.pays) e.pays = a.geo.country;
    if (a.canary) e.canari = true;
    if (a.adValid === true) e.compromis = true;
    par.set(a.ip, e);
  }
  return [...par.values()].sort((x, y) => y.scoreMax - x.scoreMax || (x.ip < y.ip ? -1 : 1));
}

// Liste de blocage : une IP par ligne, que le pare-feu récupère par URL. En-tête en commentaires (#)
// que Sophos et la plupart des pare-feux ignorent.
export function blocklistTexte(list, { seuil = 45, org = '', maintenant = new Date() } = {}) {
  const ips = iocs(list, { seuil });
  const entete = [
    `# Honeypot${org ? ' — ' + org : ''} : adresses IP à bloquer`,
    `# Généré le ${maintenant.toISOString()} — ${ips.length} adresse(s), score ≥ ${seuil}`,
    '# Une adresse par ligne. À récupérer périodiquement par le pare-feu.',
  ];
  return entete.concat(ips.map((e) => e.ip)).join('\n') + '\n';
}

const champCsv = (c) => {
  let s = String(c == null ? '' : c);
  if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;               // pas de formule exécutée par le tableur
  return /[",;\r\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
};
export function iocCsv(list, opts = {}) {
  const lignes = [['ip', 'premier_vu', 'dernier_vu', 'tentatives', 'score_max', 'pays', 'canari', 'compte_compromis']];
  for (const e of iocs(list, opts)) lignes.push([e.ip, e.premier, e.dernier, e.nb, e.scoreMax, e.pays, e.canari ? 'oui' : '', e.compromis ? 'oui' : '']);
  return '\uFEFF' + lignes.map((r) => r.map(champCsv).join(';')).join('\r\n');
}

// Bundle STIX 2.1 minimal et valide : une identité + un indicator par IP (pattern ipv4-addr).
export function stixBundle(list, { seuil = 45, org = 'Honeypot', maintenant = new Date() } = {}) {
  const uuid = (germe) => {
    // UUIDv5-like déterministe à partir de l'IP, sans dépendance (suffit pour un id STIX stable).
    let h = 0x811c9dc5;
    for (const c of germe) { h ^= c.charCodeAt(0); h = Math.imul(h, 0x01000193); }
    const x = (n) => ((h = Math.imul(h ^ n, 0x01000193)) >>> 0).toString(16).padStart(8, '0');
    const s = x(1) + x(2) + x(3) + x(4);
    return `${s.slice(0, 8)}-${s.slice(8, 12)}-5${s.slice(13, 16)}-8${s.slice(17, 20)}-${s.slice(20, 32)}`;
  };
  const now = maintenant.toISOString();
  const identityId = 'identity--' + uuid('identity:' + org);
  const objets = [{ type: 'identity', spec_version: '2.1', id: identityId, created: now, modified: now, name: org, identity_class: 'organization' }];
  for (const e of iocs(list, { seuil })) {
    objets.push({
      type: 'indicator', spec_version: '2.1', id: 'indicator--' + uuid('ip:' + e.ip),
      created: e.premier, modified: e.dernier, created_by_ref: identityId,
      name: `IP malveillante ${e.ip}`, pattern_type: 'stix', pattern: `[ipv4-addr:value = '${e.ip}']`,
      valid_from: e.premier, labels: ['malicious-activity'],
      confidence: Math.min(100, e.scoreMax),
    });
  }
  return JSON.stringify({ type: 'bundle', id: 'bundle--' + uuid('bundle:' + now), objects: objets }, null, 2);
}

// --- SIEM : une ligne CEF par capture (ArcSight Common Event Format), via syslog -----------------
const echapCef = (v) => String(v == null ? '' : v).replace(/([\\|])/g, '\\$1').replace(/[\r\n]+/g, ' ');
const echapExt = (v) => String(v == null ? '' : v).replace(/([\\=])/g, '\\$1').replace(/[\r\n]+/g, ' ');

export function ligneCef(a, { version = '', org = 'Ivry' } = {}) {
  const score = (a.risk && a.risk.score) || 0;
  const severite = Math.max(0, Math.min(10, Math.round(score / 10)));
  const nom = a.canary ? 'Canari rejoué' : a.adValid === true ? 'Mot de passe valide capturé' : 'Tentative sur un leurre';
  const ext = {
    src: a.ip, suser: a.username, duser: a.email, requestClientApplication: a.ua,
    cs1Label: 'portail', cs1: a.portal || 'owa',
    cs2Label: 'risque', cs2: a.risk && a.risk.level,
    cn1Label: 'score', cn1: score,
    cs3Label: 'pays', cs3: a.geo && a.geo.country,
    cs4Label: 'compromis', cs4: a.adValid === true ? 'oui' : 'non',
    rt: Date.parse(a.ts) || Date.now(),
  };
  const corps = Object.entries(ext).filter(([, v]) => v != null && v !== '').map(([k, v]) => `${k}=${echapExt(v)}`).join(' ');
  return `CEF:0|${echapCef(org)}|Honeypot|${echapCef(version) || '0'}|${a.canary ? 'canary' : 'credential'}|${echapCef(nom)}|${severite}|${corps}`;
}

// Connexion à un faux service du réseau interne.
export function ligneCefSonde(s, { version = '', org = 'Ivry' } = {}) {
  const service = String(s.portal || '').replace('sonde:', '');
  const ext = { src: s.ip, cs1Label: 'service', cs1: service, msg: s.ua, cs2Label: 'risque', cs2: s.risk && s.risk.level, rt: Date.parse(s.ts) || Date.now() };
  const corps = Object.entries(ext).filter(([, v]) => v != null && v !== '').map(([k, v]) => `${k}=${echapExt(v)}`).join(' ');
  return `CEF:0|${echapCef(org)}|Honeypot|${echapCef(version) || '0'}|sonde|${echapCef('Connexion à un faux service')}|6|${corps}`;
}

// En-tête syslog RFC 5424 minimal + message. facility 13 (log audit), severity selon le risque.
function trameSyslog(message, { host = 'honeypot', app = 'honeypot', maintenant = new Date() } = {}) {
  const pri = 13 * 8 + 5; // audit.notice
  return `<${pri}>1 ${maintenant.toISOString()} ${host} ${app} - - - ${message}`;
}

// Envoi non bloquant : une erreur réseau ne doit jamais interrompre la capture.
export function envoyerSyslog(cfg, message, { maintenant = new Date() } = {}) {
  return new Promise((resolve) => {
    if (!cfg || !cfg.enabled || !cfg.host) return resolve(false);
    const trame = Buffer.from(trameSyslog(message, { host: cfg.host_local || 'honeypot', maintenant }), 'utf8');
    const port = Number(cfg.port) || 514;
    if ((cfg.proto || 'udp') === 'tcp') {
      const sock = net.connect({ host: cfg.host, port, timeout: 5000 }, () => sock.end(trame));
      sock.on('error', () => resolve(false));
      sock.on('close', () => resolve(true));
    } else {
      const sock = dgram.createSocket('udp4');
      sock.send(trame, port, cfg.host, (err) => { sock.close(); resolve(!err); });
    }
  });
}
