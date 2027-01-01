// lib/sondes-lecture.js
// La console lit À LA DEMANDE les sondes du réseau interne auprès du collecteur, avec un jeton de
// LECTURE seule. Rien n'est stocké côté console : ces adresses internes ne restent pas en DMZ, et
// n'entrent ni dans les statistiques, ni dans la liste de blocage, ni dans les alertes.
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import { adresseCollecteurAdmise } from './collecteur-client.js';

// Réglage effectif : « relais: true » reprend l'adresse, le jeton et le certificat du relais d'annuaire.
export function reglageSondes(cfg) {
  const s = cfg.sondes || {}, ad = cfg.adCheck || {};
  return s.relais ? { url: ad.brokerUrl, token: ad.brokerToken, caFile: ad.caFile, relais: true } : s;
}

export function sondesActives(cfg) {
  return !!(cfg && cfg.url && cfg.token && adresseCollecteurAdmise(cfg.url));
}

// Ne rejette jamais : { sondes: [...] } ou { sondes: [], erreur }.
export function lireSondes(cfg) {
  return new Promise((resolve) => {
    const echec = (erreur) => resolve({ sondes: [], erreur });
    if (!sondesActives(cfg)) return echec('non configuré');
    const u = new URL(cfg.url.replace(/\/+$/, '') + '/api/sondes');
    let ca;
    try { if (cfg.caFile) ca = fs.readFileSync(cfg.caFile); } catch { return echec('certificat illisible'); }
    const req = (u.protocol === 'https:' ? https : http).get(u, {
      // Par le relais d'annuaire : c'est son jeton qui est présenté.
      headers: { [cfg.relais ? 'X-Broker-Token' : 'X-Collecteur-Lecture']: cfg.token }, timeout: 6000, ...(ca ? { ca } : {}),
    }, (res) => {
      let corps = '';
      res.setEncoding('utf8');
      res.on('data', (d) => { corps += d; if (corps.length > 1e6) req.destroy(new Error('réponse trop longue')); });
      res.on('end', () => {
        if (res.statusCode !== 200) return echec('réponse ' + res.statusCode);
        try { const j = JSON.parse(corps); resolve({ sondes: Array.isArray(j.sondes) ? j.sondes.slice(0, 500) : [] }); }
        catch { echec('réponse illisible'); }
      });
    });
    req.on('timeout', () => req.destroy(new Error('délai dépassé')));
    req.on('error', (e) => echec(e.message));
  });
}
