// Mise à jour demandée depuis la console. Le honeypot ne se met JAMAIS à jour lui-même : il est exposé, il n'a donc ni accès à Docker, ni droit
// d'écrire son propre code. Il dépose une demande (un mot parmi deux) ; une tâche du serveur, outils/mise-a-jour.sh, la lit et fait le travail.
//   maj/demandes : écrit par le honeypot, lu par le serveur      maj/etat : écrit par le serveur, en lecture seule ici
import fs from 'node:fs';
import path from 'node:path';

const ACTIONS = new Set(['verifier', 'mettre-a-jour']);
const MUETTE_MS = 26 * 3600 * 1000;   // la tâche du serveur écrit au moins une fois par jour
const texte = (v, n) => String(v ?? '').replace(/[\u0000-\u001f\u007f]/g, ' ').slice(0, n);

export class MiseAJour {
  constructor(dossier, version) {
    this.demandes = path.join(dossier, 'demandes', 'demande.json');
    this.fichierEtat = path.join(dossier, 'etat', 'etat.json');
    this.version = version;
  }

  etat() {
    const base = { version: this.version, service: false, enAttente: fs.existsSync(this.demandes) };
    let e;
    try { e = JSON.parse(fs.readFileSync(this.fichierEtat, 'utf8')); } catch { return base; }
    const le = Date.parse(e.le);
    return {
      ...base,
      service: Number.isFinite(le) && Date.now() - le < MUETTE_MS,
      le: Number.isFinite(le) ? new Date(le).toISOString() : null,
      etape: texte(e.etape, 30), message: texte(e.message, 300),
      installee: texte(e.installee, 60), disponible: texte(e.disponible, 60),
      retard: Number.isInteger(e.retard) && e.retard >= 0 ? e.retard : null,
      nouveautes: (Array.isArray(e.nouveautes) ? e.nouveautes : []).slice(0, 20).map((n) => texte(n, 160)),
    };
  }

  demander(action, par) {
    if (!ACTIONS.has(action)) throw new Error('action inconnue');
    const e = this.etat();
    if (!e.service) throw new Error('le service de mise à jour n’est pas installé sur le serveur (docs/GUIDE.md)');
    if (e.enAttente || e.etape === 'en cours') throw new Error('une demande est déjà en cours');
    if (action === 'mettre-a-jour' && !e.retard) throw new Error('aucune mise à jour disponible');
    const tmp = `${this.demandes}.tmp`;
    try {
      fs.writeFileSync(tmp, JSON.stringify({ action, par: texte(par, 60), le: new Date().toISOString() }));
      fs.renameSync(tmp, this.demandes);
    } catch { throw new Error('demande impossible à déposer : vérifiez les droits du dossier maj/demandes'); }
  }
}

// Installation automatique : la même demande que le bouton « Installer », au plus une fois par jour, pour qu'une
// version qui échoue ne soit pas retentée en boucle. Rend la version demandée, ou null.
export function installerSiDisponible(maj, actif, memoire, maintenant = Date.now()) {
  if (!actif) return null;
  const e = maj.etat();
  if (!(e.retard > 0)) return null;
  let dernier = 0;
  try { dernier = JSON.parse(fs.readFileSync(memoire, 'utf8')).le || 0; } catch { /* premier essai */ }
  if (maintenant - dernier < 20 * 3600e3) return null;
  try { maj.demander('mettre-a-jour', 'automatique'); } catch { return null; }
  fs.writeFileSync(memoire, JSON.stringify({ le: maintenant }), { mode: 0o600 });
  return e.disponible || 'nouvelle version';
}
