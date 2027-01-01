// lib/sessions.js — regrouper les tentatives capturées en « sessions d'attaque ».
//
// Une session = une suite de tentatives venant d'une MÊME IP, rapprochées dans le temps.
// On coupe une nouvelle session dès que l'écart avec la tentative précédente de la même IP
// dépasse un délai d'inactivité (défaut 30 min). Une IP qui revient plus tard produit donc
// plusieurs sessions.
//
// Fonction pure, sans dépendance, sans réseau. Le mot de passe en clair n'est JAMAIS ressorti :
// on ne renvoie qu'un compte de mots de passe distincts (motsDePasseDistincts), jamais les valeurs.

const INACTIVITE_DEFAUT_MS = 30 * 60 * 1000; // 30 minutes
const SEUIL_BRUTEFORCE_DEFAUT = 10;

// Ordre des niveaux de risque, du plus faible au plus fort, pour retenir « le plus élevé ».
const ORDRE_NIVEAUX = ['faible', 'modéré', 'modere', 'moyen', 'élevé', 'eleve', 'critique'];
const rangNiveau = (n) => {
  const i = ORDRE_NIVEAUX.indexOf(String(n || '').toLowerCase());
  return i < 0 ? -1 : i;
};

const PLAFOND_LISTE = 20; // on borne les listes déduplicées aux ~20 premières valeurs

// Ajoute une valeur non vide à un Set, utilisé pour identifiants/emails/portails et mots de passe.
const ajouterSiRempli = (set, v) => {
  if (v == null) return;
  const s = String(v).trim();
  if (s) set.add(s);
};

// Horodatage d'une tentative en millisecondes ; NaN si absent/illisible → traité comme 0.
const instant = (a) => {
  const t = Date.parse(a && a.ts);
  return Number.isFinite(t) ? t : 0;
};

// Finalise une session en cours de construction (objet de travail → objet renvoyé).
function cloturer(acc) {
  const niveau = acc.rangNiveau >= 0 ? ORDRE_NIVEAUX[acc.rangNiveau] : '';
  // Heuristiques de qualification :
  //  • bruteforce : beaucoup de tentatives (≥ seuil) concentrées sur peu d'identifiants (≤ 2).
  //    → acharnement sur un ou deux comptes.
  //  • pulvérisation (password spraying) : beaucoup d'identifiants distincts (≥ seuil) avec très
  //    peu de mots de passe distincts (≤ 2) — on essaie un même mot de passe sur de nombreux comptes.
  const nbIdentifiants = acc.identifiants.size;
  const bruteforce = acc.nb >= acc.seuilBruteforce && nbIdentifiants > 0 && nbIdentifiants <= 2;
  const pulverisation = nbIdentifiants >= acc.seuilBruteforce && acc.motsDePasse.size <= 2;
  return {
    ip: acc.ip,
    debut: acc.debut,
    fin: acc.fin,
    dureeMs: Math.max(0, acc.finMs - acc.debutMs),
    nb: acc.nb,
    identifiants: [...acc.identifiants].slice(0, PLAFOND_LISTE),
    emails: [...acc.emails].slice(0, PLAFOND_LISTE),
    portails: [...acc.portails].slice(0, PLAFOND_LISTE),
    pays: acc.pays,
    scoreMax: acc.scoreMax,
    niveau,
    canari: acc.canari,
    compromis: acc.compromis,
    motsDePasseDistincts: acc.motsDePasse.size,
    bruteforce,
    pulverisation,
  };
}

export function grouperSessions(tentatives, options = {}) {
  if (!Array.isArray(tentatives) || tentatives.length === 0) return [];
  const inactiviteMs = Number(options.inactiviteMs) > 0 ? Number(options.inactiviteMs) : INACTIVITE_DEFAUT_MS;
  const seuilBruteforce = Number(options.seuilBruteforce) > 0 ? Number(options.seuilBruteforce) : SEUIL_BRUTEFORCE_DEFAUT;

  // Grouper d'abord par IP, en gardant l'ordre chronologique dans chaque groupe.
  const parIp = new Map();
  for (const a of tentatives) {
    if (!a || !a.ip) continue;
    const ip = String(a.ip);
    if (!parIp.has(ip)) parIp.set(ip, []);
    parIp.get(ip).push(a);
  }

  const sessions = [];
  for (const [ip, liste] of parIp) {
    liste.sort((x, y) => instant(x) - instant(y));
    let acc = null;
    for (const a of liste) {
      const ms = instant(a);
      if (acc && ms - acc.finMs > inactiviteMs) {
        sessions.push(cloturer(acc));
        acc = null;
      }
      if (!acc) {
        acc = {
          ip, seuilBruteforce,
          debut: a.ts, fin: a.ts, debutMs: ms, finMs: ms,
          nb: 0, scoreMax: 0, rangNiveau: -1, pays: '',
          identifiants: new Set(), emails: new Set(), portails: new Set(), motsDePasse: new Set(),
          canari: false, compromis: false,
        };
      }
      acc.nb++;
      acc.fin = a.ts;
      acc.finMs = ms;
      const score = (a.risk && Number(a.risk.score)) || 0;
      if (score > acc.scoreMax) acc.scoreMax = score;
      const r = rangNiveau(a.risk && a.risk.level);
      if (r > acc.rangNiveau) acc.rangNiveau = r;
      if (a.geo && a.geo.country && !acc.pays) acc.pays = String(a.geo.country);
      if (a.canary) acc.canari = true;
      if (a.adValid === true) acc.compromis = true;
      ajouterSiRempli(acc.identifiants, a.username);
      ajouterSiRempli(acc.emails, a.email);
      ajouterSiRempli(acc.portails, a.portal);
      // Mots de passe : on compte les valeurs distinctes sans jamais les conserver dans la sortie.
      // On tolère `password` (clair) ou `passwordHash` (empreinte) ; les deux comptent pour une valeur.
      ajouterSiRempli(acc.motsDePasse, a.password != null ? 'c:' + a.password : (a.passwordHash != null ? 'h:' + a.passwordHash : null));
    }
    if (acc) sessions.push(cloturer(acc));
  }

  // Tri par gravité décroissante : compromis, puis canari, puis scoreMax, puis nb, puis plus récentes.
  sessions.sort((x, y) =>
    (y.compromis - x.compromis) ||
    (y.canari - x.canari) ||
    (y.scoreMax - x.scoreMax) ||
    (y.nb - x.nb) ||
    (Date.parse(y.fin) || 0) - (Date.parse(x.fin) || 0)
  );
  return sessions;
}
