// collecteur.js — Collecteur central du honeypot.
//
// Plusieurs instances de honeypot (DMZ, réseau interne…) POUSSENT leurs captures ici ; le collecteur
// en offre une VUE CONSOLIDÉE (console de lecture seule). À l'image de server.js, en beaucoup plus simple.
//
//   POST /api/ingest                 reçoit UNE capture d'une instance (en-tête X-Collecteur-Token)
//   GET  <path>/                     console HTML de lecture seule (Basic auth, chemin secret)
//   GET  <path>/api/apercu           compteurs consolidés (JSON)
//   GET  <path>/api/captures?instance=&limite=   captures consolidées, plus récentes d'abord (JSON)
//   GET  /healthz                    sonde de disponibilité (sans secret)
//
// Sécurité : le collecteur ne reçoit ni ne stocke JAMAIS de mot de passe (liste blanche de champs,
// tout `password` rejeté) ; jeton comparé à temps constant ; corps bornés ; débit limité par instance ;
// console non indexée (X-Robots-Tag) et protégée par les mêmes en-têtes que server.js.
//
// Aucune dépendance npm.

import http from 'node:http';
import https from 'node:https';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { CollecteurStore } from './lib/collecteur-store.js';
import { Debit } from './lib/limites.js';
import { ligneCefSonde, envoyerSyslog } from './lib/diffusion.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

// --- Configuration -----------------------------------------------------------
function chargerConfig() {
  const p = process.env.COLLECTEUR_CONFIG || path.join(__dirname, 'collecteur.config.json');
  if (!fs.existsSync(p)) {
    console.error('collecteur.config.json manquant — copiez collecteur.config.example.json puis éditez-le.');
    process.exit(1);
  }
  return JSON.parse(fs.readFileSync(p, 'utf8'));
}
const cfg = chargerConfig();
cfg.admin = cfg.admin || {};
const DATA_DIR = process.env.COLLECTEUR_DATA || cfg.dataDir || path.join(__dirname, 'data', 'collecteur');

const TOKEN = String(cfg.token || '');
if (!TOKEN || /^CHANGE-MOI/i.test(TOKEN)) {
  console.error('token manquant ou laissé au modèle dans la configuration : indiquez un jeton partagé long et aléatoire.');
  process.exit(1);
}
const ADMIN_PATH = String(cfg.admin.path || '').replace(/\/+$/, '');
if (!/^\/[^/]/.test(ADMIN_PATH)) {
  console.error('admin.path manquant ou invalide : indiquez un chemin secret, par exemple /_collecteur-xxxx.');
  process.exit(1);
}
const ADMIN_OK = !!cfg.admin.user && !!cfg.admin.password && !/^CHANGE-MOI/i.test(cfg.admin.password);
if (!ADMIN_OK) console.warn('[collecteur] console inaccessible : admin.user/password non configurés (ou laissés au modèle).');

const MAX_BODY = (Number(cfg.maxBodyKo) || 64) * 1024;
const FRAICHEUR_MS = (Number(cfg.fraicheurMinutes) || 15) * 60000; // au-delà, une instance est dite « hors ligne »
const store = new CollecteurStore(DATA_DIR, { maxParInstance: cfg.maxParInstance });
// Débit d'ingestion par instance (anti-saturation, même si le jeton fuit).
const DEBIT_INSTANCE = new Debit(Number(cfg.maxParInstanceParMinute) || 600, 60000);
const NOMS = new Map((Array.isArray(cfg.instances) ? cfg.instances : []).map((i) => [String(i.id), String(i.nom || i.id)]));

const consoleTpl = fs.readFileSync(path.join(__dirname, 'views', 'collecteur.html'), 'utf8');

// Les SEULS champs conservés d'une capture reçue (liste blanche). `password` n'y figure jamais.
const CHAMPS_ADMIS = [
  'id', 'ts', 'ip', 'username', 'email', 'portal', 'ua',
  'risk', 'canary', 'adValid', 'geo', 'passwordLen', 'passwordHash',
];

// --- Utilitaires --------------------------------------------------------------
function egalConstant(a, b) {
  const ba = Buffer.from(String(a)); const bb = Buffer.from(String(b));
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}

function envoyer(res, status, body, headers = {}) {
  res.writeHead(status, { 'Server': 'nginx', ...headers });
  res.end(body);
}
const envoyerJson = (res, status, obj, headers = {}) =>
  envoyer(res, status, JSON.stringify(obj), { 'Content-Type': 'application/json; charset=utf-8', ...headers });

function render(tpl, vars) {
  return tpl.replace(/\{\{(\w+)\}\}/g, (_, k) => (vars[k] != null ? String(vars[k]) : ''));
}
function esc(s) {
  return String(s == null ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

function lireCorps(req, limite = MAX_BODY) {
  return new Promise((resolve) => {
    let data = ''; let taille = 0; let trop = false;
    req.on('data', (c) => { taille += c.length; if (taille > limite) { trop = true; req.destroy(); return; } data += c; });
    req.on('end', () => resolve(trop ? null : data));
    req.on('error', () => resolve(null));
    req.on('close', () => resolve(trop ? null : data));
  });
}

// Charge utile validée par liste blanche, horodatée à la réception, sans aucun champ sensible.
function normaliser(brut, instance) {
  const out = { instance };
  for (const k of CHAMPS_ADMIS) if (brut[k] !== undefined) out[k] = brut[k];
  out.recuLe = new Date().toISOString();
  return out;
}

// --- Ingestion ----------------------------------------------------------------
async function ingerer(req, res) {
  if (req.method !== 'POST') return envoyerJson(res, 405, { error: 'méthode non autorisée' });
  const jeton = req.headers['x-collecteur-token'] || '';
  if (!egalConstant(jeton, TOKEN)) {
    console.warn('[ingest] jeton refusé depuis', req.socket.remoteAddress);
    return envoyerJson(res, 401, { error: 'jeton refusé' });
  }
  const instance = String(req.headers['x-instance'] || '');
  if (!CollecteurStore.instanceValide(instance)) return envoyerJson(res, 400, { error: 'instance invalide' });
  if (!DEBIT_INSTANCE.prendre(instance)) {
    console.warn('[ingest] débit dépassé pour l’instance', instance);
    return envoyerJson(res, 429, { error: 'débit dépassé' }, { 'Retry-After': '60' });
  }
  const corps = await lireCorps(req);
  if (corps == null) return envoyerJson(res, 413, { error: 'corps trop volumineux ou interrompu' });
  let brut;
  try { brut = JSON.parse(corps); } catch { return envoyerJson(res, 400, { error: 'json invalide' }); }
  if (!brut || typeof brut !== 'object' || Array.isArray(brut)) return envoyerJson(res, 400, { error: 'objet attendu' });
  // Défense en profondeur : un mot de passe envoyé par erreur est ÉCARTÉ (jamais stocké ni renvoyé).
  // La capture est quand même acceptée ; la liste blanche de normaliser() ne retient pas ce champ.
  if (brut.password != null || brut.passwordText != null) {
    console.warn('[ingest] mot de passe présent dans la charge utile : écarté (instance', instance + ')');
  }
  const capture = store.ajouter(instance, normaliser(brut, instance));
  versSiem(capture);
  return envoyerJson(res, 202, { ok: true, id: capture.id || null });
}

// --- Vue consolidée -----------------------------------------------------------
function apercu() {
  const toutes = store.toutes();
  const compteur = (arr, f, n = 10) => {
    const m = new Map();
    for (const a of arr) { const v = f(a); if (v) m.set(v, (m.get(v) || 0) + 1); }
    return [...m.entries()].sort((x, y) => y[1] - x[1]).slice(0, n).map(([valeur, nb]) => ({ valeur, nb }));
  };
  const ids = new Set([...NOMS.keys(), ...store.instances()]);
  const instances = [...ids].sort().map((id) => {
    const derniere = store.derniere(id);
    const recuLe = derniere && (derniere.recuLe || derniere.ts);
    return {
      id, nom: NOMS.get(id) || id,
      total: store.captures(id).length,
      derniere: recuLe || null,
      enLigne: !!recuLe && (Date.now() - Date.parse(recuLe) < FRAICHEUR_MS),
    };
  });
  return {
    genereLe: new Date().toISOString(),
    total: toutes.length,
    comptesCompromis: toutes.filter((a) => a.adValid === true).length,
    canaris: toutes.filter((a) => a.canary).length,
    instances,
    parInstance: instances.map((i) => ({ valeur: i.id, nb: i.total })),
    parPays: compteur(toutes, (a) => a.geo && a.geo.country),
    topIp: compteur(toutes, (a) => a.ip),
  };
}

// Captures consolidées, plus récentes d'abord, SANS mot de passe (le stockage n'en contient aucun).
function captures(params) {
  const instance = params.get('instance') || '';
  const limite = Math.min(Math.max(Number(params.get('limite')) || 200, 1), 1000);
  let liste = store.toutes();
  if (instance) liste = liste.filter((a) => a.instance === instance);
  return liste.slice(0, limite);
}

// Sondes réseau pour une console distante : connexions aux faux services uniquement. La découverte
// Windows (LLMNR, NBT-NS, mDNS, SSDP) est du bruit de fond et reste dans la console du collecteur.
const DECOUVERTE = new Set(['sonde:llmnr', 'sonde:nbtns', 'sonde:mdns', 'sonde:ssdp']);
const LECTURE = String(cfg.tokenLecture || '');
// Envoi des mêmes sondes au SIEM, depuis le réseau interne. « siem » absent : rien ne part.
const VERSION = JSON.parse(fs.readFileSync(path.join(__dirname, 'package.json'), 'utf8')).version;
function versSiem(capture) {
  const portal = String(capture.portal || '');
  if (!cfg.siem || !cfg.siem.host || !portal.startsWith('sonde:') || DECOUVERTE.has(portal)) return;
  envoyerSyslog({ ...cfg.siem, enabled: true }, ligneCefSonde(capture, { version: VERSION, org: cfg.siem.org || 'Honeypot' })).catch(() => {});
}

function servirSondes(req, res) {
  const jeton = String(req.headers['x-collecteur-lecture'] || '');
  // Jeton de lecture distinct : il ne donne accès ni à la console, ni à l'ingestion.
  if (LECTURE.length < 16 || !egalConstant(jeton, LECTURE)) return envoyer(res, 404, 'Introuvable', { 'Content-Type': 'text/plain; charset=utf-8' });
  const sondes = store.toutes()
    .filter((a) => String(a.portal || '').startsWith('sonde:') && !DECOUVERTE.has(a.portal))
    .slice(0, 200)
    .map((a) => ({ ts: a.ts, ip: a.ip, portal: a.portal, ua: a.ua, instance: a.instance }));
  return envoyerJson(res, 200, { sondes });
}

// --- Console (Basic auth) -----------------------------------------------------
const PROTECTION_CONSOLE = {
  'X-Frame-Options': 'DENY',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'X-Robots-Tag': 'noindex, nofollow, noarchive, nosnippet',
  'Content-Security-Policy': "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
};

function consoleAutorisee(req) {
  if (!ADMIN_OK) return false;
  const h = req.headers['authorization'] || '';
  const m = /^Basic (.+)$/.exec(h);
  if (!m) return false;
  const dec = Buffer.from(m[1], 'base64').toString('utf8');
  const i = dec.indexOf(':');
  const u = i < 0 ? dec : dec.slice(0, i);
  const p = i < 0 ? '' : dec.slice(i + 1);
  return egalConstant(u, cfg.admin.user) && egalConstant(p, cfg.admin.password);
}

function handleConsole(req, res, sousChemin) {
  for (const [k, v] of Object.entries(PROTECTION_CONSOLE)) res.setHeader(k, v);
  if (!consoleAutorisee(req)) {
    return envoyer(res, 401, 'Authentification requise', {
      'WWW-Authenticate': 'Basic realm="Collecteur"', 'Content-Type': 'text/plain; charset=utf-8',
    });
  }
  if (sousChemin === '/api/apercu') return envoyerJson(res, 200, apercu());
  if (sousChemin.startsWith('/api/captures')) {
    const params = new URL(req.url, 'http://x').searchParams;
    return envoyerJson(res, 200, { captures: captures(params) });
  }
  if (sousChemin === '/' || sousChemin === '') {
    return envoyer(res, 200, render(consoleTpl, { base: esc(ADMIN_PATH), org: esc(cfg.admin.titre || 'Honeypot') }),
      { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
  }
  return envoyer(res, 404, 'Introuvable', { 'Content-Type': 'text/plain; charset=utf-8' });
}

// --- Routage ------------------------------------------------------------------
function onReq(req, res) {
  let pathname;
  try { pathname = new URL(req.url, 'http://localhost').pathname; } catch { return envoyer(res, 400, ''); }
  if (pathname === '/healthz') return envoyerJson(res, 200, { ok: true });
  if (pathname === '/api/sondes' && req.method === 'GET') return servirSondes(req, res);
  if (pathname === '/api/ingest' || pathname === ADMIN_PATH + '/api/ingest') return ingerer(req, res);
  if (pathname === ADMIN_PATH || pathname.startsWith(ADMIN_PATH + '/')) {
    return handleConsole(req, res, pathname.slice(ADMIN_PATH.length) || '/');
  }
  // Rien d'autre n'est servi : le collecteur n'expose aucune page publique.
  return envoyer(res, 404, 'Introuvable', { 'Content-Type': 'text/plain; charset=utf-8' });
}

const TLS = cfg.https && cfg.https.enabled
  ? { key: fs.readFileSync(cfg.https.key), cert: fs.readFileSync(cfg.https.cert) } : null;
// HTTPS est la norme en production ; le mode http n'est admis que pour un essai local.
if (!TLS && !['127.0.0.1', 'localhost', '::1'].includes(cfg.host)) {
  console.warn('[collecteur] ATTENTION : démarrage en HTTP sur une adresse non locale. Activez https.enabled en production.');
}

const srv = (TLS ? https.createServer(TLS, onReq) : http.createServer(onReq));
srv.headersTimeout = 10000;
srv.requestTimeout = 20000;
srv.maxConnections = 500;
const proto = TLS ? 'https' : 'http';
srv.listen(cfg.port || 8443, cfg.host || '0.0.0.0', () => {
  console.log(`Collecteur à l'écoute sur ${proto}://${cfg.host || '0.0.0.0'}:${cfg.port || 8443}`);
  console.log(`Ingestion : POST ${proto}://<hôte>:${cfg.port || 8443}/api/ingest  (en-tête X-Collecteur-Token)`);
  if (ADMIN_OK) console.log(`Console   : ${proto}://<hôte>:${cfg.port || 8443}${ADMIN_PATH}  (user: ${cfg.admin.user})`);
});
