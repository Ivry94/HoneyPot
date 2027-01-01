// lib/adcheck.js
// Client du RELAIS AD (ad-broker), côté honeypot. Le honeypot ne connaît QUE le broker
// (routes /ad/lookup et /ad/authenticate) et un token ; il n'a jamais la clé de l'API annuaire.
//
//   lookup(identifier)          → le compte existe-t-il dans l'AD ? (lecture seule, sans risque)
//   authenticate(user, pass)    → le mot de passe capturé est-il VALIDE ? (bind gardé côté broker)
//
// Toute la logique anti-lockout (skip si près du seuil, un bind par credential, plafond
// horaire, coupe-circuit) est appliquée par le broker : ici on ne fait qu'appeler.

import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';

// Le jeton et les mots de passe saisis ne voyagent qu'en HTTPS. Seul un essai sur la machine même peut s'en passer.
export function adresseRelaisAdmise(url) {
  try {
    const u = new URL(url);
    return u.protocol === 'https:' || (u.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(u.hostname));
  } catch { return false; }
}

function request({ brokerUrl: baseUrl, brokerToken: token, rejectUnauthorized, caFile }, routePath, body) {
  return new Promise((resolve, reject) => {
    if (!adresseRelaisAdmise(baseUrl)) return reject(new Error('adresse du relais refusée : https exigé'));
    const u = new URL(baseUrl.replace(/\/+$/, '') + routePath);
    const mod = u.protocol === 'https:' ? https : http;
    const data = Buffer.from(JSON.stringify(body || {}));
    const req = mod.request({
      method: 'POST',
      hostname: u.hostname,
      port: u.port || (u.protocol === 'https:' ? 443 : 80),
      path: u.pathname,
      headers: {
        'Content-Type': 'application/json',
        'Content-Length': data.length,
        'X-Broker-Token': token || '',
      },
      rejectUnauthorized: rejectUnauthorized !== false,
      // Certificat auto-signé du relais, déposé sur le honeypot.
      ...(caFile && fs.existsSync(caFile) ? { ca: fs.readFileSync(caFile) } : {}),
      timeout: 20000,
    }, (res) => {
      let buf = '';
      res.on('data', (c) => { buf += c; });
      res.on('end', () => {
        let json = null;
        try { json = JSON.parse(buf); } catch { /* */ }
        resolve({ status: res.statusCode, json });
      });
    });
    req.on('timeout', () => { req.destroy(); reject(new Error('broker timeout')); });
    req.on('error', reject);
    req.write(data);
    req.end();
  });
}

// Le relais répond-il ? Sans jeton ni donnée : sa route de santé, avec le même certificat.
// Autre demande au relais (même jeton, même certificat). Rejette en cas d'échec.
export function versRelais(cfg, chemin, corps) { return request(cfg || {}, chemin, corps); }

export function adSante(cfg) {
  return new Promise((ok) => {
    if (!adresseRelaisAdmise(cfg.brokerUrl)) return ok({ joint: false, detail: 'adresse en http ou incomplète' });
    const u = new URL(cfg.brokerUrl.replace(/\/+$/, '') + '/healthz');
    const req = (u.protocol === 'https:' ? https : http).get(u, {
      rejectUnauthorized: cfg.rejectUnauthorized !== false, timeout: 4000,
      ...(cfg.caFile && fs.existsSync(cfg.caFile) ? { ca: fs.readFileSync(cfg.caFile) } : {}),
    }, (res) => { res.resume(); ok({ joint: res.statusCode === 200, detail: res.statusCode === 200 ? '' : 'réponse ' + res.statusCode }); });
    req.on('timeout', () => req.destroy(new Error('pas de réponse')));
    req.on('error', (e) => ok({ joint: false, detail: e.message }));
  });
}

// Renvoie { checked, found, enabled, locked, badPwdCount, sAMAccountName, displayName } ou { checked:false }.
export async function adLookup(cfg, identifier) {
  if (!cfg || !cfg.enabled || !cfg.brokerUrl || !identifier) return { checked: false };
  try {
    const r = await request(cfg, '/ad/lookup', { identifier });
    if (r.status !== 200 || !r.json) return { checked: false, error: 'broker ' + r.status };
    return { checked: true, ...r.json };
  } catch (e) {
    return { checked: false, error: e.message };
  }
}

// Renvoie { valid:true|false, skipped?, account? } ou { valid:null } si non tenté/erreur.
// Désactive le compte dans l'AD via le relais — UNIQUEMENT si le mot de passe capturé a été
// validé (adValid === true) et que l'option « autoDisable » est cochée en console. Le relais
// applique ses propres garde-fous (liste d'exclusion, limite horaire, et un mode simulation
// tant que son opérateur n'a pas confirmé le contrat de l'API annuaire).
// Renvoie { disabled, dryRun?, skipped?, account? }.
export async function adDisable(cfg, username) {
  if (!cfg || !cfg.enabled || !cfg.brokerUrl) return { disabled: false, skipped: 'disabled' };
  try {
    const r = await request(cfg, '/ad/disable', { username });
    if (!r.json) return { disabled: false, skipped: 'broker ' + r.status };
    return r.json;
  } catch (e) {
    return { disabled: false, skipped: e.message };
  }
}

export async function adAuthenticate(cfg, username, password) {
  if (!cfg || !cfg.enabled || !cfg.validate || !cfg.brokerUrl) return { valid: null, skipped: 'disabled' };
  if (!username || !password) return { valid: null, skipped: 'incomplete' };
  try {
    const r = await request(cfg, '/ad/authenticate', { username, password });
    if (!r.json) return { valid: null, skipped: 'broker ' + r.status };
    return r.json; // { valid, skipped?, account? }
  } catch (e) {
    return { valid: null, skipped: e.message };
  }
}
