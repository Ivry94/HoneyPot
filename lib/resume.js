// Résumé hebdomadaire par courriel : les sept derniers jours, sans aucun mot de passe.
import fs from 'node:fs';

const JOUR = 86400000;
const ech = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
const compter = (liste, f, n = 5) => {
  const m = new Map();
  for (const a of liste) { const v = f(a); if (v) m.set(v, (m.get(v) || 0) + 1); }
  return [...m.entries()].sort((x, y) => y[1] - x[1]).slice(0, n);
};

export function construireResume(tentatives, { org = '', estInterne, urgent, maintenant = Date.now() }) {
  const semaine = tentatives.filter((a) => maintenant - Date.parse(a.ts) < 7 * JOUR);
  const internes = semaine.filter((a) => estInterne(a.email));
  const afaire = tentatives.filter((a) => urgent(a) && !a.traite).length;
  const lignes = [
    ['Tentatives', semaine.length],
    ['Adresses IP sources', new Set(semaine.map((a) => a.ip)).size],
    ['Tentatives sur un compte interne', internes.length],
    ['Mots de passe valides dans l’annuaire', semaine.filter((a) => a.adValid === true).length],
    ['Canaris rejoués', semaine.filter((a) => a.canary).length],
    ['Alertes non traitées (toutes dates)', afaire],
  ];
  const liste = (titre, l) => (l.length ? `<h3>${titre}</h3><ul>${l.map(([v, n]) => `<li>${ech(v)} : ${n}</li>`).join('')}</ul>` : '');
  return {
    subject: `[Honeypot] Résumé de la semaine${org ? ', ' + org : ''} : ${semaine.length} tentative(s), ${afaire} alerte(s) à traiter`,
    html: `<h2>Les sept derniers jours</h2><table cellpadding="4">${lignes.map(([l, n]) => `<tr><td>${l}</td><td><b>${n}</b></td></tr>`).join('')}</table>`
      + liste('Comptes internes visés', compter(internes, (a) => a.email, 10))
      + liste('Adresses les plus actives', compter(semaine, (a) => a.ip))
      + liste('Pays', compter(semaine, (a) => a.geo && a.geo.country))
      + '<p>Le détail se consulte dans la console.</p>',
  };
}

// Le lundi à partir de 8 h (heure du serveur), une fois par semaine. « memoire » retient le dernier envoi réussi.
export function resumeDu(actif, memoire, maintenant = Date.now()) {
  const d = new Date(maintenant);
  if (!actif || d.getDay() !== 1 || d.getHours() < 8) return false;
  let dernier = 0;
  try { dernier = JSON.parse(fs.readFileSync(memoire, 'utf8')).le || 0; } catch { /* jamais envoyé */ }
  return maintenant - dernier > 2 * JOUR;
}
