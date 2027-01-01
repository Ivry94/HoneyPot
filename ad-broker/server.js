// ad-broker/server.js
// -----------------------------------------------------------------------------
// Relais AD minimal — à déployer sur le SERVEUR DE CŒUR (LAN), PAS en DMZ.
//
// Chaîne : front-end (faux OWA) → back-end DMZ (honeypot) → CE RELAIS → API annuaire.
//
// Rôle : n'exposer au honeypot QUE trois fonctions (lookup, authenticate, disable), au lieu de
// lui donner la clé de l'API annuaire complète (AD, mail, SMS, IA…). Même si le honeypot
// — qui est un appât exposé — est compromis, l'attaquant n'atteint que ces trois routes,
// plafonnées et tracées. La clé de l'API annuaire reste ICI, sur le cœur, jamais en DMZ.
//
// Zéro dépendance (node:http/https). Node 18+.
// -----------------------------------------------------------------------------

import http from 'node:http';
import net from 'node:net';
import dgram from 'node:dgram';
import https from 'node:https';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

function loadConfig() {
  const p = process.env.BROKER_CONFIG || path.join(__dirname, 'config.json');
  if (!fs.existsSync(p)) {
    console.error('config.json manquant — copiez config.example.json vers config.json et éditez-le.');
    process.exit(1);
  }
  return JSON.parse(fs.readFileSync(p, 'utf8'));
}
const cfg = loadConfig();
const GUARDS = cfg.guards || {};
const APM = cfg.apm || {};
const DISABLE = cfg.disable || {};
// Contrat attendu de l'API annuaire : voir docs/GUIDE.md, « Brancher un annuaire ».
const LOOKUP_PATH = APM.lookupPath || '/api/v1/ad/user?identifier=';
const AUTH_PATH = APM.authPath || '/api/v1/ad/authenticate';

// --- Journal d'audit (toute requête, tout verdict) --------------------------
function audit(entry) {
  const line = JSON.stringify({ ts: new Date().toISOString(), ...entry }) + '\n';
  try { fs.appendFileSync(path.resolve(__dirname, cfg.logFile || 'ad-broker.log'), line); }
  catch (e) { console.error('[audit] journal non écrit :', e.message); }
  console.log('[audit]', line.trim());
}

// --- Appel à l'API annuaire (interne, porte la clé) -------------------
function apmRequest(method, urlPath, body) {
  return new Promise((resolve) => {
    let data = null;
    if (body) data = Buffer.from(JSON.stringify(body));
    const u = new URL(APM.url.replace(/\/+$/, '') + urlPath);
    const req = (u.protocol === 'http:' ? http : https).request({
      method,
      hostname: u.hostname,
      port: u.port || (u.protocol === 'http:' ? 80 : 443),
      path: u.pathname + u.search,
      headers: {
        'X-API-KEY': APM.key,
        'Accept': 'application/json',
        ...(data ? { 'Content-Type': 'application/json', 'Content-Length': data.length } : {}),
      },
      rejectUnauthorized: APM.rejectUnauthorized !== false,
      // Certificat auto-signé de l'API annuaire (ou autorité interne) : le déclarer plutôt que ne plus vérifier.
      ...(APM.caFile ? { ca: fs.readFileSync(path.resolve(__dirname, APM.caFile)) } : {}),
      timeout: 20000,
    }, (res) => {
      let buf = '';
      res.on('data', (c) => { buf += c; });
      res.on('end', () => {
        let json = null;
        try { json = JSON.parse(buf); } catch { /* non-JSON */ }
        resolve({ status: res.statusCode, json });
      });
    });
    req.on('timeout', () => { req.destroy(); resolve({ status: 0, json: null, error: 'timeout' }); });
    req.on('error', (e) => resolve({ status: 0, json: null, error: e.message }));
    if (data) req.write(data);
    req.end();
  });
}

// --- Sélection du compte EXACT (évite les correspondances floues) -----------
// L'API annuaire /ad/user renvoie une LISTE. On ne retient que le compte dont le
// sAMAccountName, l'UPN ou une adresse SMTP correspond EXACTEMENT à l'identifiant.
function pickAccount(list, identifier) {
  if (!Array.isArray(list)) list = list ? [list] : [];
  const id = String(identifier || '').trim().toLowerCase();
  const local = id.includes('@') ? id.split('@')[0] : id;
  const matches = list.filter((a) => {
    const sam = String(a.sAMAccountName || '').toLowerCase();
    const upn = String(a.userPrincipalName || '').toLowerCase();
    const upnLocal = upn.split('@')[0];
    const smtp = (a.proxyAddresses || []).map((x) => String(x).toLowerCase())
      .filter((x) => x.startsWith('smtp:')).map((x) => x.slice(5));
    return sam === id || sam === local || upn === id || upnLocal === local || smtp.includes(id);
  });
  return matches;
}

function normalize(a) {
  const uac = parseInt(a.userAccountControl || '0', 10) || 0;
  const badPwd = parseInt(a.badPwdCount || '0', 10) || 0;
  const lockoutTime = String(a.lockoutTime || '0');
  return {
    found: true,
    sAMAccountName: a.sAMAccountName || null,
    displayName: a.displayName || a.cn || null,
    enabled: !(uac & 0x2),            // bit ACCOUNTDISABLE
    locked: lockoutTime !== '0' && lockoutTime !== '',
    badPwdCount: badPwd,
    isUser: Array.isArray(a.objectClass) ? a.objectClass.includes('user') : undefined,
  };
}

// --- État des garde-fous (en mémoire) ---------------------------------------
const authTimes = [];          // horodatages des binds (plafond horaire)
const credCache = new Map();   // hash(sam:password) -> { ts, valid }  (un bind par credential)
const disableTimes = [];       // horodatages des désactivations (plafond horaire dédié, prudent)
const disabledCache = new Map(); // sam déjà traité -> réussite (évite les appels répétés pour le même compte)
const lookupTimes = [];        // horodatages des recherches (plafond par minute)
const authParCompte = new Map(); // sam -> horodatages des binds (plafond par compte)
const prouves = new Map();     // sam -> instant où CE relais a lui-même constaté un mot de passe valide
const PREUVE_MS = 10 * 60000;
const VALIDE_MS = 3600000;     // au-delà, un « valide » mémorisé est revérifié : le mot de passe a pu changer

// Oublie les entrées les plus anciennes au-delà de `max`.
function borner(map, max) { while (map.size > max) map.delete(map.keys().next().value); }

function underLookupCap() {
  const cutoff = Date.now() - 60000;
  while (lookupTimes.length && lookupTimes[0] < cutoff) lookupTimes.shift();
  if (lookupTimes.length >= (GUARDS.maxLookupPerMinute || 120)) return false;
  lookupTimes.push(Date.now());
  return true;
}

// Plafond de binds PAR COMPTE, réservé avant tout appel : des saisies simultanées ne peuvent pas
// épuiser le seuil de verrouillage d'un agent pendant que badPwdCount se met à jour.
function reserverBind(sam) {
  const recents = (authParCompte.get(sam) || []).filter((t) => t > Date.now() - 3600000);
  const ok = recents.length < (GUARDS.maxAuthPerAccountPerHour || 2);
  if (ok) recents.push(Date.now());
  authParCompte.set(sam, recents);
  borner(authParCompte, 5000);
  return ok;
}

function underHourlyDisableCap() {
  const cutoff = Date.now() - 3600000;
  while (disableTimes.length && disableTimes[0] < cutoff) disableTimes.shift();
  return disableTimes.length < (DISABLE.maxPerHour != null ? DISABLE.maxPerHour : 5);
}

function underHourlyCap() {
  const cutoff = Date.now() - 3600000;
  while (authTimes.length && authTimes[0] < cutoff) authTimes.shift();
  return authTimes.length < (GUARDS.maxAuthPerHour || 30);
}

// --- Autorisation du honeypot (token + IP source optionnelle) ---------------
function peerIp(req) { return (req.socket.remoteAddress || '').replace(/^::ffff:/, ''); }
function safeEq(a, b) {
  const ba = Buffer.from(String(a)); const bb = Buffer.from(String(b));
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}
// Le jeton du modèle est public : il n'autorise personne.
const JETON_OK = !!cfg.brokerToken && !/^REMPLACER/i.test(cfg.brokerToken);
// « 10.0.0.5 » = cette adresse seule ; « 10.0.0 » ou « 10.0.0. » = tout le préfixe.
function adresseAdmise(ip, p) {
  p = String(p).trim();
  return !!p && (ip === p || (net.isIP(p) === 0 && ip.startsWith(/[.:]$/.test(p) ? p : p + '.')));
}
function authorized(req) {
  const tok = req.headers['x-broker-token'] || '';
  const okTok = JETON_OK && safeEq(tok, cfg.brokerToken);
  const allow = Array.isArray(cfg.allowFrom) ? cfg.allowFrom : [];
  const okIp = allow.length === 0 || allow.some((p) => adresseAdmise(peerIp(req), p));
  return okTok && okIp;
}

function readBody(req, limit = 16 * 1024) {
  return new Promise((resolve) => {
    let d = ''; let n = 0;
    req.on('data', (c) => { n += c.length; if (n > limit) { req.destroy(); return; } d += c; });
    req.on('end', () => { try { resolve(JSON.parse(d || '{}')); } catch { resolve({}); } });
    req.on('error', () => resolve({}));
  });
}
function send(res, status, obj) {
  const b = Buffer.from(JSON.stringify(obj));
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Content-Length': b.length });
  res.end(b);
}

// --- Sondes du réseau interne (lecture seule, facultatif) --------------------
// La console du honeypot les lit à travers ce relais : le flux est déjà ouvert, et le jeton de
// lecture du collecteur reste ici, sur le réseau interne.
const COLLECTEUR = cfg.collecteur || {};
function lireSondes() {
  return new Promise((resolve) => {
    const echec = () => resolve({ status: 502, corps: { error: 'upstream' } });
    let u, ca;
    try {
      u = new URL(String(COLLECTEUR.url).replace(/\/+$/, '') + '/api/sondes');
      if (COLLECTEUR.caFile) ca = fs.readFileSync(path.resolve(__dirname, COLLECTEUR.caFile));
    } catch { return echec(); }
    const req = (u.protocol === 'http:' ? http : https).get(u, {
      headers: { 'X-Collecteur-Lecture': COLLECTEUR.tokenLecture || '' }, timeout: 5000, ...(ca ? { ca } : {}),
    }, (res) => {
      let buf = '';
      res.on('data', (c) => { buf += c; if (buf.length > 1e6) req.destroy(); });
      res.on('end', () => {
        try { if (res.statusCode === 200) return resolve({ status: 200, corps: { sondes: JSON.parse(buf).sondes || [] } }); }
        catch { /* illisible */ }
        echec();
      });
    });
    req.on('timeout', () => req.destroy());
    req.on('error', echec);
    req.on('close', echec);
  });
}

// --- Transmission au SIEM (facultatif) ---------------------------------------
// Le honeypot confie ses lignes CEF au relais : rien de nouveau à ouvrir depuis la DMZ.
const SIEM = cfg.siem || {};
const siemTemps = [];
// Seulement une ligne CEF du honeypot, sur une ligne, et à débit borné : le honeypot est exposé.
function ligneAdmise(l) {
  if (typeof l !== 'string' || l.length > 4000 || /[\r\n\0]/.test(l) || !/^CEF:0\|(?:\\.|[^|\\])*\|Honeypot\|/.test(l)) return false;
  while (siemTemps.length && siemTemps[0] < Date.now() - 60000) siemTemps.shift();
  if (siemTemps.length >= 600) return false;
  siemTemps.push(Date.now());
  return true;
}
function versSiem(ligne) {
  const trame = Buffer.from(`<109>1 ${new Date().toISOString()} honeypot honeypot - - - ${ligne}`, 'utf8');
  const port = Number(SIEM.port) || 514;
  return new Promise((resolve) => {
    if (SIEM.proto === 'tcp') {
      let ok = false;
      const s = net.connect({ host: SIEM.host, port, timeout: 5000 }, () => { ok = true; s.end(trame); });
      s.on('timeout', () => s.destroy());
      s.on('error', () => {});
      s.on('close', () => resolve(ok));
    } else {
      const s = dgram.createSocket('udp4');
      s.send(trame, port, SIEM.host, (e) => { s.close(); resolve(!e); });
    }
  });
}

// --- Routeur ----------------------------------------------------------------
async function handle(req, res) {
  const url = new URL(req.url, 'http://localhost');
  const p = url.pathname;

  if (p === '/healthz') return send(res, 200, { ok: true });

  if (!authorized(req)) {
    audit({ route: p, ip: peerIp(req), denied: 'unauthorized' });
    return send(res, 401, { error: 'unauthorized' });
  }

  // La console interroge toutes les 20 s : seuls les refus sont tracés (ci-dessus).
  if (p === '/api/sondes' && req.method === 'GET') {
    if (!COLLECTEUR.url) return send(res, 404, { error: 'not found' });
    const r = await lireSondes();
    return send(res, r.status, r.corps);
  }

  if (p === '/siem' && req.method === 'POST') {
    const { ligne } = await readBody(req);
    if (!SIEM.host) return send(res, 404, { error: 'not found' });
    if (!ligneAdmise(ligne)) return send(res, 400, { error: 'ligne refusée' });
    return send(res, 200, { envoye: await versSiem(ligne) });
  }

  // Lookup : le compte existe-t-il dans l'AD ? (lecture seule, AUCUN risque de lockout)
  if (p === '/ad/lookup' && req.method === 'POST') {
    const { identifier } = await readBody(req);
    if (!identifier) return send(res, 400, { error: 'identifier requis' });
    if (!underLookupCap()) { audit({ route: 'lookup', skipped: 'rate-limited' }); return send(res, 429, { error: 'rate-limited' }); }
    const r = await apmRequest('GET', LOOKUP_PATH + encodeURIComponent(identifier));
    if (r.status !== 200) { audit({ route: 'lookup', identifier, upstream: r.status, error: r.error }); return send(res, 502, { error: 'upstream', status: r.status }); }
    const matches = pickAccount(r.json, identifier);
    const acc = matches.length === 1 ? normalize(matches[0]) : { found: false, ambiguous: matches.length > 1 };
    audit({ route: 'lookup', identifier, found: acc.found, sam: acc.sAMAccountName });
    return send(res, 200, acc);
  }

  // Authenticate : VALIDE réellement le mot de passe (bind AD) — sous garde-fous stricts.
  if (p === '/ad/authenticate' && req.method === 'POST') {
    const { username, password } = await readBody(req);
    if (!username || !password) return send(res, 400, { error: 'username et password requis' });

    // 1) Résoudre le compte exact et vérifier son éligibilité (sans toucher au mot de passe)
    const look = await apmRequest('GET', LOOKUP_PATH + encodeURIComponent(username));
    if (look.status !== 200) return send(res, 502, { error: 'upstream-lookup', status: look.status });
    const matches = pickAccount(look.json, username);
    if (matches.length !== 1) { audit({ route: 'auth', username, skipped: 'no-exact-account' }); return send(res, 200, { valid: false, skipped: 'no-exact-account' }); }
    const acc = normalize(matches[0]);
    if (acc.enabled === false) { audit({ route: 'auth', username, sam: acc.sAMAccountName, skipped: 'disabled' }); return send(res, 200, { valid: false, skipped: 'disabled', account: acc }); }
    if (acc.locked) { audit({ route: 'auth', username, sam: acc.sAMAccountName, skipped: 'locked' }); return send(res, 200, { valid: false, skipped: 'locked', account: acc }); }
    if (acc.badPwdCount >= (GUARDS.skipIfBadPwdCountGte != null ? GUARDS.skipIfBadPwdCountGte : 3)) {
      audit({ route: 'auth', username, sam: acc.sAMAccountName, skipped: 'near-lockout', badPwdCount: acc.badPwdCount });
      return send(res, 200, { valid: false, skipped: 'near-lockout', account: acc });
    }

    // 2) Dédoublonnage : un seul bind par couple (compte, mot de passe)
    const hash = crypto.createHash('sha256').update(acc.sAMAccountName + ':' + password).digest('hex');
    const samCle = String(acc.sAMAccountName).toLowerCase();
    const memo = credCache.get(hash);
    if (memo && memo.valid && Date.now() - memo.ts > VALIDE_MS) credCache.delete(hash);
    if (GUARDS.oncePerCredential !== false && credCache.has(hash)) {
      const c = credCache.get(hash);
      if (c.valid) prouves.set(samCle, Date.now());
      return send(res, 200, { valid: c.valid, cached: true, account: acc });
    }

    // 3) Coupe-circuit : plafond horaire de binds (anti-abus si le honeypot est compromis)
    if (!underHourlyCap()) {
      audit({ route: 'auth', username, sam: acc.sAMAccountName, skipped: 'rate-limited' });
      return send(res, 429, { valid: false, skipped: 'rate-limited' });
    }
    if (!reserverBind(samCle)) {
      audit({ route: 'auth', username, sam: acc.sAMAccountName, skipped: 'account-rate-limited' });
      return send(res, 200, { valid: false, skipped: 'account-rate-limited', account: acc });
    }
    authTimes.push(Date.now());

    // 4) Bind réel (une fois)
    const r = await apmRequest('POST', AUTH_PATH, { username: acc.sAMAccountName, password });
    // API en panne ou saturée : aucun verdict, et rien à mémoriser.
    if (!r.status || r.status === 429 || r.status >= 500) {
      audit({ route: 'auth', username, sam: acc.sAMAccountName, upstream: r.status, skipped: 'upstream' });
      return send(res, 200, { valid: null, skipped: 'upstream', account: acc });
    }
    // Une API qui répond 200 avec un refus dans le corps ne vaut pas « mot de passe valide ».
    const refus = r.json && [r.json.success, r.json.valid, r.json.authenticated].includes(false);
    const valid = r.status === 200 && !refus;
    credCache.set(hash, { ts: Date.now(), valid });
    borner(credCache, 5000);
    if (valid) { prouves.set(samCle, Date.now()); borner(prouves, 1000); }
    audit({ route: 'auth', username, sam: acc.sAMAccountName, upstream: r.status, valid });
    // On ne renvoie QUE le verdict + l'état du compte (jamais de jeton/JWT de l'API annuaire).
    return send(res, 200, { valid, account: acc });
  }

  // Désactivation RÉELLE du compte — appelée seulement si le honeypot a confirmé que le
  // mot de passe capturé authentifie le compte (adValid === true) ET que l'admin a coché
  // l'option « autoDisable ». Garde-fous : master switch, liste d'exclusion, dédoublonnage,
  // plafond horaire dédié, et surtout un mode SIMULATION (dryRun) actif par défaut tant que
  // le contrat exact de l'API annuaire (disable.endpointPath / method) n'a pas été vérifié.
  if (p === '/ad/disable' && req.method === 'POST') {
    const { username } = await readBody(req);
    if (!username) return send(res, 400, { error: 'username requis' });
    if (!DISABLE.enabled) {
      audit({ route: 'disable', username, skipped: 'feature-disabled' });
      return send(res, 200, { disabled: false, skipped: 'feature-disabled' });
    }
    const look = await apmRequest('GET', LOOKUP_PATH + encodeURIComponent(username));
    if (look.status !== 200) return send(res, 502, { error: 'upstream-lookup', status: look.status });
    const matches = pickAccount(look.json, username);
    if (matches.length !== 1) { audit({ route: 'disable', username, skipped: 'no-exact-account' }); return send(res, 200, { disabled: false, skipped: 'no-exact-account' }); }
    const acc = normalize(matches[0]);
    const sam = (acc.sAMAccountName || '').toLowerCase();
    const excl = (DISABLE.excludeAccounts || []).map((s) => String(s).toLowerCase());
    if (excl.includes(sam)) {
      audit({ route: 'disable', username, sam: acc.sAMAccountName, skipped: 'excluded' });
      return send(res, 200, { disabled: false, skipped: 'excluded', account: acc });
    }
    // Le honeypot est exposé : s'il est compromis, son seul jeton ne doit pas permettre de désactiver
    // n'importe quel agent. Le relais exige d'avoir lui-même constaté le mot de passe valide.
    if (!(Date.now() - prouves.get(sam) < PREUVE_MS)) {
      audit({ route: 'disable', username, sam: acc.sAMAccountName, skipped: 'not-validated' });
      return send(res, 200, { disabled: false, skipped: 'not-validated', account: acc });
    }
    if (acc.enabled === false) {
      audit({ route: 'disable', username, sam: acc.sAMAccountName, already: true });
      return send(res, 200, { disabled: true, already: true, account: acc });
    }
    if (disabledCache.has(sam)) {
      audit({ route: 'disable', username, sam: acc.sAMAccountName, cached: true });
      return send(res, 200, { disabled: disabledCache.get(sam), cached: true, account: acc });
    }
    if (!underHourlyDisableCap()) {
      audit({ route: 'disable', username, sam: acc.sAMAccountName, skipped: 'rate-limited' });
      return send(res, 429, { disabled: false, skipped: 'rate-limited' });
    }
    disableTimes.push(Date.now());
    if (DISABLE.dryRun !== false) {
      audit({ route: 'disable', username, sam: acc.sAMAccountName, dryRun: true, wouldDisable: true });
      console.log(`[DISABLE][SIMULATION] le compte ${acc.sAMAccountName} AURAIT été désactivé (disable.dryRun actif — aucun appel réel à l'API annuaire)`);
      return send(res, 200, { disabled: false, dryRun: true, account: acc });
    }
    disabledCache.set(sam, false);
    // Contrat réel de l'API annuaire : POST /api/v1/ad/compte/activation { compte, actif, par } (droit « ad_activation »).
    const r = await apmRequest(DISABLE.method || 'POST', DISABLE.endpointPath || '/api/v1/ad/compte/activation',
      { compte: acc.sAMAccountName, actif: false, par: DISABLE.par || 'Honeypot (compte compromis, mot de passe validé)' });
    const ok = r.status === 200;
    disabledCache.set(sam, ok);
    audit({ route: 'disable', username, sam: acc.sAMAccountName, upstream: r.status, disabled: ok });
    console.log(`[DISABLE] ${ok ? 'COMPTE DÉSACTIVÉ' : 'ÉCHEC désactivation'} : ${acc.sAMAccountName} (upstream ${r.status})`);
    return send(res, ok ? 200 : 502, { disabled: ok, account: acc, upstream: r.status });
  }

  return send(res, 404, { error: 'not found' });
}

const server = (cfg.https && cfg.https.enabled)
  ? https.createServer({ key: fs.readFileSync(cfg.https.key), cert: fs.readFileSync(cfg.https.cert) },
      (req, res) => handle(req, res).catch((e) => { console.error(e); try { send(res, 500, { error: 'internal' }); } catch { /* */ } }))
  : http.createServer((req, res) => handle(req, res).catch((e) => { console.error(e); try { send(res, 500, { error: 'internal' }); } catch { /* */ } }));

// Sans HTTPS, jeton et mots de passe traverseraient le réseau en clair : le relais refuse de démarrer.
if (!(cfg.https && cfg.https.enabled) && !['127.0.0.1', '::1', 'localhost'].includes(cfg.host)) {
  console.error('[sécurité] https désactivé : créez un certificat (creer-certificat.sh) et activez « https » dans config.json.');
  process.exit(1);
}

server.listen(cfg.port || 8099, cfg.host || '0.0.0.0', () => {
  console.log(`AD-broker à l'écoute sur ${cfg.host || '0.0.0.0'}:${cfg.port || 8099}`);
  console.log(`Amont API annuaire : ${APM.url}  |  routes exposées : /ad/lookup, /ad/authenticate, /ad/disable`);
  if (!JETON_OK) console.warn('[sécurité] brokerToken absent ou égal à celui du modèle : toutes les demandes sont refusées.');
  if (!(cfg.allowFrom || []).length) console.warn('[sécurité] allowFrom vide : toute adresse connaissant le jeton est admise.');
  if (APM.rejectUnauthorized === false) console.warn("[sécurité] apm.rejectUnauthorized=false : le certificat de l'API annuaire n'est pas vérifié.");
  console.log(`Garde-fous : skipBadPwd≥${GUARDS.skipIfBadPwdCountGte ?? 3}  maxBind/h=${GUARDS.maxAuthPerHour ?? 30}  1bind/credential=${GUARDS.oncePerCredential !== false}`);
  console.log(`Désactivation auto : enabled=${!!DISABLE.enabled}  dryRun=${DISABLE.dryRun !== false}  maxDisable/h=${DISABLE.maxPerHour ?? 5}  exclus=${(DISABLE.excludeAccounts || []).length}`);
});
