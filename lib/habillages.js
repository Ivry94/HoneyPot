// lib/habillages.js — registre des habillages de leurre (messagerie, VPN).
//
// Un habillage est un dossier sous views/habillages/<type>/<id>/ contenant un manifeste.json
// et les pages attendues pour ce type. Ajouter un habillage ne demande AUCUNE modification de
// code : déposer le dossier (ou le récupérer d'un autre dépôt), le pousser dans Git, puis
// mettre à jour le honeypot (la mise à jour redémarre le serveur, qui relit ce dossier).
//
//   mail : manifeste.json + reason0.html (formulaire vierge) + reason2.html (identifiants refusés)
//   vpn  : manifeste.json + portail.html

import fs from 'node:fs';
import path from 'node:path';

const ATTENDUS = { mail: ['reason0.html', 'reason2.html'], vpn: ['portail.html'] };

function lireManifeste(dossier) {
  try { return JSON.parse(fs.readFileSync(path.join(dossier, 'manifeste.json'), 'utf8')); }
  catch { return null; }
}

function lireType(racine, type) {
  const dir = path.join(racine, type);
  const reg = {};
  if (!fs.existsSync(dir)) return reg;
  for (const id of fs.readdirSync(dir).sort()) {
    if (!/^[a-z0-9-]+$/.test(id)) continue; // un dossier mal nommé n'est pas un habillage
    const dossier = path.join(dir, id);
    if (!fs.statSync(dossier).isDirectory()) continue;
    const manifeste = lireManifeste(dossier);
    if (!manifeste) continue;
    if (!ATTENDUS[type].every((f) => fs.existsSync(path.join(dossier, f)))) continue;
    reg[id] = {
      id,
      nom: String(manifeste.nom || id),
      urlModele: String(manifeste.urlModele || ''),
      entetes: manifeste.entetes && typeof manifeste.entetes === 'object' ? manifeste.entetes : null,
      sonde: typeof manifeste.sonde === 'string' ? manifeste.sonde : null,
      dossier,
    };
  }
  return reg;
}

// { mail: { [id]: {...} }, vpn: { [id]: {...} } }
export function chargerHabillages(viewsDir) {
  const racine = path.join(viewsDir, 'habillages');
  return { mail: lireType(racine, 'mail'), vpn: lireType(racine, 'vpn') };
}

// Pour l'API et la console : liste triée par nom, avec l'URL modèle.
export function listerHabillages(registre) {
  const l = (reg) => Object.values(reg).map(({ id, nom, urlModele }) => ({ id, nom, urlModele }))
    .sort((a, b) => a.nom.localeCompare(b.nom, 'fr'));
  return { mail: l(registre.mail), vpn: l(registre.vpn) };
}
