#!/usr/bin/env node
// capteur.js
// CAPTEUR INTERNE (« mouchards de protocole »), à poser sur le réseau local — PAS en DMZ.
//
// Il ouvre de faux services TCP (SSH, FTP, SMB, RDP…) et écoute les diffusions de découverte
// réseau (LLMNR, NBT-NS, mDNS, SSDP). Sur un LAN, rien de légitime ne s'adresse à ces leurres :
// toute sonde est donc un signal d'intrusion (scan, mouvement latéral, empoisonnement de noms).
// Chaque événement est remonté au COLLECTEUR CENTRAL, sans jamais transmettre de secret.
//
// Ce n'est pas un analyseur de paquets : il ne voit PAS les scans ARP/ICMP/SYN purs (il faut
// pour cela Suricata/Zeek sur un port miroir). Il voit les connexions TCP établies, les tentatives
// sur ses ports, et les requêtes de découverte diffusées.
//
// Pour recevoir les diffusions, le capteur doit être sur le réseau de l'hôte (docker : network_mode host).
// Les ports < 1024 (22, 21, 137…) exigent des privilèges : un port refusé est ignoré, les autres tiennent.
//
// Config : ./capteur.config.json ou $CAPTEUR_CONFIG. Aucune dépendance (node: net/dgram/http/fs).

import fs from 'node:fs';
import net from 'node:net';
import dgram from 'node:dgram';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  BANNIERES, PORTS_DEFAUT, analyserLLMNR, analyserMDNS, analyserNBTNS, analyserSSDP, evenementSonde, resumeOctets,
} from './lib/sondes.js';
import { pousserCapture, adresseCollecteurAdmise } from './lib/collecteur-client.js';

const ICI = path.dirname(fileURLToPath(import.meta.url));

// --- Configuration -----------------------------------------------------------
const CHEMIN = process.env.CAPTEUR_CONFIG || path.join(ICI, 'capteur.config.json');
let cfg;
try {
  cfg = JSON.parse(fs.readFileSync(CHEMIN, 'utf8'));
} catch (e) {
  console.error(`[capteur] configuration illisible (${CHEMIN}) : ${e.message}`);
  console.error('Copiez capteur.config.example.json en capteur.config.json et renseignez le collecteur.');
  process.exit(1);
}

const instance = String(cfg.instance || 'capteur-lan');
const hote = cfg.host || '0.0.0.0';
const collecteur = {
  enabled: true,
  url: (cfg.collecteur && cfg.collecteur.url) || '',
  token: (cfg.collecteur && cfg.collecteur.token) || '',
  instance,
  caFile: (cfg.collecteur && cfg.collecteur.caFile) || '',
};
const dossierData = process.env.CAPTEUR_DATA || (cfg.dataDir ? path.resolve(ICI, cfg.dataDir) : path.join(ICI, 'data'));
const journalLocal = cfg.journalLocal === false ? null : path.join(dossierData, 'capteur.jsonl');
const antiReboundMs = Number(cfg.antiReboundMs) || 15000;   // une même sonde répétée n'inonde pas le collecteur
const avecBannieres = cfg.bannieres !== false;

if (!collecteur.url || !collecteur.token) {
  console.warn('[capteur] collecteur non configuré : les sondes seront journalisées localement mais non remontées.');
} else if (!adresseCollecteurAdmise(collecteur.url)) {
  console.error('[capteur] l’adresse du collecteur doit être en https (sauf localhost). Arrêt.');
  process.exit(1);
}
if (journalLocal) { try { fs.mkdirSync(dossierData, { recursive: true }); } catch { /* */ } }

// --- Remontée d'un événement (journal local + collecteur), avec anti-rebond ---
const vus = new Map();   // clé sonde -> { dernier: ts, supprimes: n }
setInterval(() => {      // purge des clés anciennes pour borner la mémoire
  const lim = Date.now() - antiReboundMs * 4;
  for (const [k, v] of vus) if (v.dernier < lim) vus.delete(k);
}, 60000).unref();

function signaler(ev) {
  const cle = `${ev.ip}|${ev.portal}|${ev.username}`;
  const m = vus.get(cle);
  const maintenant = Date.now();
  if (m && maintenant - m.dernier < antiReboundMs) { m.dernier = maintenant; m.supprimes++; return; }
  vus.set(cle, { dernier: maintenant, supprimes: 0 });

  if (journalLocal) {
    try { fs.appendFile(journalLocal, JSON.stringify({ ...ev, instance }) + '\n', () => {}); } catch { /* */ }
  }
  console.log(`[sonde] ${ev.ts} ${ev.portal} depuis ${ev.ip}${ev.username ? ' (' + ev.username + ')' : ''}`);
  pousserCapture(collecteur, ev).then((r) => {
    if (collecteur.url && r && !r.envoye) console.warn('[capteur] remontée échouée :', r.raison);
  });
}

// --- Faux services TCP -------------------------------------------------------
function servicesTcp() {
  const conf = cfg.tcp && typeof cfg.tcp === 'object' ? cfg.tcp : {};
  for (const [service, valeur] of Object.entries(conf)) {
    if (valeur === false) continue;
    const port = Number(valeur === true ? PORTS_DEFAUT[service] : valeur);
    if (!Number.isInteger(port) || port < 1 || port > 65535) { console.warn(`[capteur] port invalide pour ${service}`); continue; }
    lancerTcp(service, port);
  }
}

function lancerTcp(service, port) {
  const banniere = avecBannieres ? (BANNIERES[service] || '') : '';
  const srv = net.createServer((sock) => {
    const ip = (sock.remoteAddress || '').replace(/^::ffff:/, '');
    let recu = Buffer.alloc(0);
    let fait = false;
    sock.setTimeout(4000);
    sock.on('data', (d) => { if (recu.length < 256) recu = Buffer.concat([recu, d]).slice(0, 256); });
    const fin = () => {
      if (fait) return; fait = true;       // une seule remontée par connexion (bannière + timeout)
      // JAMAIS le contenu brut reçu (il pourrait contenir un mot de passe) : seulement un résumé sûr.
      const detail = resumeOctets(recu);
      signaler(evenementSonde({ service, ip, port, detail, canal: 'tcp' }));
      try { sock.destroy(); } catch { /* */ }
    };
    sock.on('timeout', fin);
    sock.on('close', () => { /* fin déjà appelée sur timeout ou après bannière */ });
    sock.on('error', () => { try { sock.destroy(); } catch { /* */ } });
    if (banniere) { try { sock.write(banniere); } catch { /* */ } }
    // On laisse un court instant pour récupérer les premiers octets, puis on journalise.
    setTimeout(fin, 700);
  });
  srv.on('error', (e) => {
    if (e.code === 'EACCES') console.warn(`[capteur] ${service}:${port} refusé (port privilégié, lancez en root ou setcap).`);
    else if (e.code === 'EADDRINUSE') console.warn(`[capteur] ${service}:${port} déjà occupé : ignoré.`);
    else console.warn(`[capteur] ${service}:${port} : ${e.message}`);
  });
  srv.listen(port, hote, () => console.log(`[capteur] faux ${service} à l'écoute sur ${hote}:${port}`));
}

// --- Écouteurs de découverte (UDP diffusion / multicast) ---------------------
const DECOUVERTE = {
  llmnr: { port: 5355, groupe: '224.0.0.252', parse: analyserLLMNR },
  mdns:  { port: 5353, groupe: '224.0.0.251', parse: analyserMDNS },
  ssdp:  { port: 1900, groupe: '239.255.255.250', parse: analyserSSDP },
  nbtns: { port: 137,  diffusion: true,         parse: analyserNBTNS },
};

function ecouteursUdp() {
  const conf = cfg.udp && typeof cfg.udp === 'object' ? cfg.udp : {};
  for (const [nom, def] of Object.entries(DECOUVERTE)) {
    if (conf[nom] === false) continue;     // activés par défaut, désactivables
    lancerUdp(nom, def);
  }
}

function lancerUdp(service, def) {
  const sock = dgram.createSocket({ type: 'udp4', reuseAddr: true });
  sock.on('error', (e) => {
    if (e.code === 'EACCES') console.warn(`[capteur] ${service} (UDP ${def.port}) refusé (port privilégié).`);
    else if (e.code === 'EADDRINUSE') console.warn(`[capteur] ${service} (UDP ${def.port}) déjà occupé : ignoré.`);
    else console.warn(`[capteur] ${service} (UDP ${def.port}) : ${e.message}`);
    try { sock.close(); } catch { /* */ }
  });
  sock.on('message', (msg, rinfo) => {
    const cible = def.parse(msg);
    if (cible == null && service !== 'ssdp') return;   // message illisible : on n'invente rien
    const ip = (rinfo.address || '').replace(/^::ffff:/, '');
    signaler(evenementSonde({ service, ip, port: def.port, cible, canal: 'udp' }));
  });
  sock.bind(def.port, () => {
    try {
      if (def.diffusion) sock.setBroadcast(true);
      if (def.groupe) sock.addMembership(def.groupe);
      console.log(`[capteur] écoute ${service} sur UDP ${def.port}${def.groupe ? ' (' + def.groupe + ')' : ' (diffusion)'}`);
    } catch (e) { console.warn(`[capteur] ${service} : adhésion multicast impossible (${e.message}). Écoute directe seulement.`); }
  });
}

// --- Santé (facultatif, pour la supervision) ---------------------------------
function sante() {
  const p = Number(cfg.healthPort);
  if (!Number.isInteger(p) || p < 1) return;
  http.createServer((req, res) => {
    if (req.url === '/healthz') { res.writeHead(200, { 'Content-Type': 'text/plain' }); res.end('ok'); }
    else { res.writeHead(404); res.end(); }
  }).listen(p, cfg.healthHost || '127.0.0.1', () => console.log(`[capteur] santé sur ${cfg.healthHost || '127.0.0.1'}:${p}/healthz`));
}

// --- Démarrage ---------------------------------------------------------------
console.log(`[capteur] instance « ${instance} » → collecteur ${collecteur.url || '(aucun)'}`);
servicesTcp();
ecouteursUdp();
sante();
console.log('[capteur] prêt. Toute sonde reçue est anormale sur un réseau interne.');
