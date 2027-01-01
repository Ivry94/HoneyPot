// lib/collecteur-client.js
// Côté « instance honeypot qui pousse » : envoie UNE capture au collecteur central, sans bloquer.
//
//   pousserCapture(cfg, tentative)  → POST HTTPS vers <url>/api/ingest, jamais rejeté (log silencieux)
//   collecteurActif(cfg)            → la remontée est-elle configurée et l'adresse admise ?
//
// Règle de sécurité FONDAMENTALE : le mot de passe saisi ne quitte JAMAIS l'instance. On ne transmet
// qu'une LISTE BLANCHE de champs non sensibles (voir CHAMPS_ADMIS) ; tout le reste, `password` compris,
// est écarté explicitement. Le jeton partagé et les données ne voyagent qu'en HTTPS (sauf localhost).
//
// Aucune dépendance : node:http / node:https / node:fs.

import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';

// Le jeton et les captures ne voyagent qu'en HTTPS. Seul un collecteur sur la machine même peut s'en passer.
// (Même logique que lib/adcheck.js : réimplémentée ici pour garder ce module autonome.)
export function adresseCollecteurAdmise(url) {
  try {
    const u = new URL(url);
    return u.protocol === 'https:' || (u.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(u.hostname));
  } catch { return false; }
}

// La remontée est-elle exploitable ? (activée, adresse et jeton présents, protocole admis)
export function collecteurActif(cfg) {
  return !!(cfg && cfg.enabled && cfg.url && cfg.token && cfg.instance && adresseCollecteurAdmise(cfg.url));
}

// Les SEULS champs transmis : non sensibles, utiles à la vue consolidée. Tout le reste est écarté.
// `password` n'y figure pas et ne doit jamais y figurer.
const CHAMPS_ADMIS = [
  'id', 'ts', 'ip', 'username', 'email', 'portal', 'ua',
  'risk', 'canary', 'adValid', 'geo', 'passwordLen', 'passwordHash',
];

// Construit la charge utile par liste blanche (jamais par suppression : un nouveau champ sensible
// ajouté plus tard à la capture ne fuira pas par défaut).
export function chargeUtile(tentative) {
  const src = tentative || {};
  const out = {};
  for (const k of CHAMPS_ADMIS) if (src[k] !== undefined) out[k] = src[k];
  return out;
}

// Envoi non bloquant d'UNE capture. Renvoie une promesse qui NE REJETTE JAMAIS :
//   { envoye:true, status } en cas de succès, { envoye:false, raison } sinon.
export function pousserCapture(cfg, tentative) {
  return new Promise((resolve) => {
    if (!collecteurActif(cfg)) return resolve({ envoye: false, raison: 'désactivé ou adresse refusée' });

    let u;
    try { u = new URL(cfg.url.replace(/\/+$/, '') + '/api/ingest'); }
    catch { return resolve({ envoye: false, raison: 'url invalide' }); }

    const corps = Buffer.from(JSON.stringify(chargeUtile(tentative)));
    const mod = u.protocol === 'https:' ? https : http;
    const req = mod.request({
      method: 'POST',
      hostname: u.hostname,
      port: u.port || (u.protocol === 'https:' ? 443 : 80),
      path: u.pathname,
      headers: {
        'Content-Type': 'application/json',
        'Content-Length': corps.length,
        'X-Collecteur-Token': cfg.token,
        'X-Instance': String(cfg.instance),
      },
      // Le certificat du collecteur est toujours vérifié ; un collecteur auto-signé se DÉCLARE (caFile).
      rejectUnauthorized: true,
      ...(cfg.caFile && fs.existsSync(cfg.caFile) ? { ca: fs.readFileSync(cfg.caFile) } : {}),
      timeout: 8000,
    }, (res) => {
      res.resume(); // on vide la réponse sans la lire : le collecteur ne renvoie rien d'utile
      res.on('end', () => resolve(
        res.statusCode >= 200 && res.statusCode < 300
          ? { envoye: true, status: res.statusCode }
          : { envoye: false, raison: 'réponse ' + res.statusCode, status: res.statusCode },
      ));
    });
    req.on('timeout', () => { req.destroy(); resolve({ envoye: false, raison: 'délai dépassé' }); });
    req.on('error', (e) => resolve({ envoye: false, raison: e.message }));
    req.write(corps);
    req.end();
  });
}
