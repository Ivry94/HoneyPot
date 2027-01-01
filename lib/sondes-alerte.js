// lib/sondes-alerte.js
// Courriel quand une nouvelle connexion aux faux services du réseau interne apparaît.
// Un seul message groupé par passage, et une même source sur un même service n'est pas redite
// avant `silenceMs` : un outil de supervision qui repasse ne doit pas inonder la boîte.
// Seule la date de la dernière sonde vue est écrite sur disque, aucune adresse.
import fs from 'node:fs';

const echappe = (v) => String(v ?? '').replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));

export function messageSondes(sondes) {
  const ips = [...new Set(sondes.map((s) => s.ip))];
  const lignes = sondes.slice(0, 50).map((s) => `<tr><td>${echappe(new Date(s.ts).toLocaleString('fr-FR', { timeZone: 'Europe/Paris' }))}</td>`
    + `<td>${echappe(s.ip)}</td><td>${echappe(String(s.portal).replace('sonde:', ''))}</td><td>${echappe(s.ua)}</td></tr>`).join('');
  return {
    subject: `[Honeypot réseau] Connexion à un faux service depuis ${ips.length === 1 ? ips[0] : ips.length + ' adresses'}`,
    html: '<p>Personne n’a de raison de se connecter à ces faux services. L’adresse peut être celle d’un routeur si le trafic est traduit en route.</p>'
      + `<table border="1" cellpadding="4" style="border-collapse:collapse"><tr><th>Heure</th><th>Adresse</th><th>Service</th><th>Détail</th></tr>${lignes}</table>`
      + (sondes.length > 50 ? `<p>… et ${sondes.length - 50} autres, à voir dans la rubrique « Réseau » de la console.</p>` : ''),
  };
}

// lire() → { sondes, erreur } ; envoyer(message) → promesse. Renvoie la fonction à appeler périodiquement.
export function veilleSondes({ fichier, lire, envoyer, silenceMs = 6 * 3600000, maintenant = Date.now }) {
  const redites = new Map();
  let dernier = '';
  try { dernier = JSON.parse(fs.readFileSync(fichier, 'utf8')).dernier || ''; } catch { /* premier passage */ }
  const noter = (ts) => { dernier = ts; fs.writeFileSync(fichier, JSON.stringify({ dernier }), { mode: 0o600 }); };
  let enCours = false;
  return async function passage() {
    if (enCours) return 0;
    enCours = true;
    try {
      const { sondes, erreur } = await lire();
      if (erreur) return 0;
      // Premier passage : l'historique déjà présent ne déclenche rien.
      if (!dernier) { noter(new Date(maintenant()).toISOString()); return 0; }
      const neuves = sondes.filter((s) => String(s.ts) > dernier);
      if (!neuves.length) return 0;
      const t = maintenant();
      const cle = (s) => `${s.ip}|${s.portal}`;
      const aDire = neuves.filter((s) => t - (redites.get(cle(s)) ?? -Infinity) >= silenceMs);
      // En cas d'échec d'envoi, l'exception remonte et rien n'est noté : le passage suivant réessaie.
      if (aDire.length) await envoyer(messageSondes(aDire));
      for (const s of aDire) redites.set(cle(s), t);
      noter(neuves.map((s) => String(s.ts)).sort().at(-1));
      return aDire.length;
    } finally { enCours = false; }
  };
}
