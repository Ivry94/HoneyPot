// lib/sondes.js
// Capteur interne : « mouchards de protocole ». Fonctions PURES pour
//  - fabriquer les bannières des faux services TCP,
//  - décoder les requêtes de découverte réseau (LLMNR, NBT-NS, mDNS, SSDP),
//  - construire l'événement à remonter au collecteur, au FORMAT d'une capture.
//
// Un mouchard ne reçoit aucun trafic légitime sur le LAN : toute sonde est donc un signal.
// On ne renvoie jamais de secret ; l'événement suit la liste blanche du collecteur
// (id, ts, ip, portal, username, ua, risk) — voir lib/collecteur-client.js.
//
// Aucune dépendance : node:crypto seulement. Les parseurs ne lèvent jamais d'exception.

import crypto from 'node:crypto';

// --- Bannières des faux services TCP -----------------------------------------
// De quoi « ressembler » au vrai service une fraction de seconde, le temps que le scanneur
// note le port ouvert et sa version. Volontairement anodines et figées.
export const BANNIERES = {
  ssh:    'SSH-2.0-OpenSSH_8.4p1 Debian-5\r\n',
  ftp:    '220 (vsFTPd 3.0.3)\r\n',
  telnet: '\r\nUbuntu 20.04 LTS\r\nlogin: ',
  smtp:   '220 mail.local ESMTP Postfix\r\n',
  http:   'HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm="Router"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n',
  mysql:  '', // protocole binaire : on se contente d'accepter et de journaliser
  rdp:    '',
  smb:    '',
  vnc:    'RFB 003.008\n',
};

// Ports « par défaut » proposés pour chaque service (modifiables par configuration).
export const PORTS_DEFAUT = {
  ssh: 22, ftp: 21, telnet: 23, smtp: 25, http: 80, smb: 445, rdp: 3389, mysql: 3306, vnc: 5900,
};

// --- Gravité d'une sonde -----------------------------------------------------
// Sur un réseau interne, une sonde vers un leurre est anormale. L'empoisonnement de
// résolution de noms (LLMNR/NBT-NS, façon Responder) est la plus parlante : mouvement latéral.
export function risqueSonde(service) {
  const s = String(service || '').toLowerCase();
  if (s === 'llmnr' || s === 'nbtns') return { score: 80, level: 'critique', reasons: ['résolution de noms empoisonnée (LLMNR/NBT-NS)'], verdict: 'sonde' };
  if (s === 'mdns' || s === 'ssdp') return { score: 35, level: 'moyen', reasons: ['découverte réseau'], verdict: 'sonde' };
  return { score: 60, level: 'élevé', reasons: ['connexion à un service leurre'], verdict: 'sonde' };
}

// --- Outils de décodage ------------------------------------------------------
function texteSur(s, max = 120) {
  // Nettoie une chaîne pour l'affichage/journal : imprimables seulement, longueur bornée.
  return String(s == null ? '' : s).replace(/[^\x20-\x7E]+/g, ' ').trim().slice(0, max);
}

// Résumé SÛR des octets reçus sur un faux service TCP. On ne recopie JAMAIS le contenu brut :
// un intrus (ou un script mal réglé) pourrait y taper un vrai mot de passe. On ne renvoie qu'une
// classe de protocole reconnue à l'amorce, ou une simple taille. Jamais de secret.
export function resumeOctets(buf) {
  try {
    if (!buf || !buf.length) return '';
    if (buf.length >= 4 && buf.slice(0, 4).toString('latin1') === 'SSH-') return 'amorce SSH';
    if (/^(GET|POST|HEAD|PUT|OPTIONS|DELETE) /.test(buf.slice(0, 8).toString('latin1'))) return 'requête HTTP';
    if (buf.length >= 3 && buf[0] === 0x16 && buf[1] === 0x03) return 'poignée TLS';
    if (buf[0] === 0x03 && buf[1] === 0x00) return 'amorce RDP';            // TPKT
    return `${buf.length} octets`;
  } catch { return ''; }
}

// Nom de question d'un message DNS (LLMNR et mDNS partagent le format DNS).
// En-tête 12 octets, puis QNAME = suite de labels <longueur><octets>, terminée par 0x00.
export function analyserDns(buf) {
  try {
    if (!Buffer.isBuffer(buf) || buf.length < 13) return null;
    let i = 12;
    const labels = [];
    let gardes = 0;
    while (i < buf.length && gardes++ < 64) {
      const n = buf[i++];
      if (n === 0) break;
      if (n > 63 || i + n > buf.length) return null; // pointeur de compression ou tronqué : on s'arrête
      labels.push(texteSur(buf.slice(i, i + n).toString('latin1'), 63));
      i += n;
    }
    const nom = labels.join('.');
    return nom ? nom : null;
  } catch { return null; }
}
export const analyserLLMNR = analyserDns;
export const analyserMDNS = analyserDns;

// Nom NetBIOS (UDP 137). QNAME « premier niveau » : 0x20 puis 32 octets encodés
// (chaque demi-octet + 'A'), soit 16 octets ; le dernier est le suffixe de type.
export function analyserNBTNS(buf) {
  try {
    if (!Buffer.isBuffer(buf) || buf.length < 12 + 1 + 32) return null;
    let i = 12;
    const len = buf[i++];
    if (len !== 0x20) return null;
    let nom = '';
    for (let k = 0; k < 16; k++) {
      const hi = buf[i + k * 2] - 0x41;
      const lo = buf[i + k * 2 + 1] - 0x41;
      if (hi < 0 || hi > 15 || lo < 0 || lo > 15) return null;
      nom += String.fromCharCode((hi << 4) | lo);
    }
    const suffixe = nom.charCodeAt(15);
    const nomClair = texteSur(nom.slice(0, 15), 15);
    return nomClair ? `${nomClair} <${suffixe.toString(16).padStart(2, '0')}>` : null;
  } catch { return null; }
}

// SSDP (UDP 1900) : requête texte de style HTTP. On extrait la méthode et l'en-tête ST (cible).
export function analyserSSDP(buf) {
  try {
    const t = String(buf || '');
    if (!/^(M-SEARCH|NOTIFY)\b/i.test(t)) return null;
    const methode = (t.match(/^([A-Z-]+)\b/) || [])[1] || 'SSDP';
    const st = (t.match(/\n\s*ST\s*:\s*([^\r\n]+)/i) || [])[1] || (t.match(/\n\s*NT\s*:\s*([^\r\n]+)/i) || [])[1] || '';
    return texteSur(methode + (st ? ' ' + st : ''), 120);
  } catch { return null; }
}

// --- Construction de l'événement (format capture) ----------------------------
// canal = 'tcp' ou 'udp'. `service` nomme le mouchard (ssh, llmnr…). `cible` = nom
// demandé (LLMNR/NBT-NS) ou détail (ST SSDP). `detail` = octets reçus nettoyés.
export function evenementSonde({ service, ip, port, cible, detail, canal }) {
  const svc = String(service || 'inconnu').toLowerCase();
  const morceaux = [];
  if (canal && port) morceaux.push(`${canal}/${port}`);
  if (detail) morceaux.push(texteSur(detail, 80));
  return {
    id: crypto.randomUUID(),
    ts: new Date().toISOString(),
    ip: ip || '',
    portal: 'sonde:' + svc,      // distingue une sonde réseau d'une capture d'identifiant
    username: cible ? texteSur(cible, 80) : '',
    ua: morceaux.join(' · '),
    risk: risqueSonde(svc),
  };
}
