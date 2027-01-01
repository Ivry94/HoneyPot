// lib/risk.js
// Évalue, pour chaque tentative, la « plausibilité qu'elle comporte un risque pour nous »
// (la collectivité). Score 0-100 + niveau + raisons détaillées, entièrement transparent.
//
// Logique : on ne cherche pas « l'attaque est-elle sophistiquée » mais « quelle est la
// probabilité que ça débouche sur une compromission d'un VRAI compte de l'organisation ».
// Le facteur décisif est donc le ciblage d'une adresse interne réelle, combiné à un mot de
// passe exploitable (présent dans une fuite, ou adresse déjà fuitée = risque de réutilisation).

import { estRealiste } from './motdepasse.js';

export function assessRisk(a, { domaines = ['example.org'], sameEmailCount = 1, sameIpCount = 1 } = {}) {
  const reasons = [];
  let score = 0;
  const add = (pts, label) => { score += pts; reasons.push({ pts, label }); };

  const rep = a.reputation || {};
  const geo = a.geo || {};
  const ipRep = a.ipRep || {};
  const domaine = a.email && domaines.find((d) => a.email.toLowerCase().endsWith('@' + d));
  const isOrg = !!domaine;
  const pwned = (a.pwnedCount || 0) > 0;
  const breached = (rep.breachCount || 0) > 0;

  // 1. Ciblage d'une adresse de l'organisation (le signal « pour nous » le plus fort)
  if (isOrg) {
    add(35, `Cible une adresse @${domaine} (ciblage interne, pas un spray générique)`);
    if (rep.mxValid === true) add(5, 'Domaine de messagerie actif (adresse potentiellement réelle)');
    // Conventions de comptes courantes : pnom (« cmartin ») ou prenom.nom.
    const local = a.email.split('@')[0].toLowerCase();
    const generic = ['admin', 'administrateur', 'administrator', 'root', 'test', 'user',
      'info', 'contact', 'support', 'webmaster', 'postmaster', 'noreply', 'service'];
    const looksPnom = /^[a-z]{3,20}$/.test(local) || /^[a-z]+[.\-][a-z]+$/.test(local);
    if (looksPnom && !generic.includes(local)) {
      add(8, `Identifiant « ${local} » conforme à une convention de comptes courante (pnom ou prenom.nom)`);
    }
  } else if (a.email && rep.valid) {
    add(4, 'Adresse externe valide (ciblage faible pour nous)');
  }

  // 1b. Confirmation par l'annuaire (lookup AD, SANS mot de passe → aucun risque de lockout)
  const ad = a.adAccount || {};
  if (ad.checked && ad.found) {
    add(ad.enabled === false ? 6 : 15,
      ad.enabled === false
        ? 'Compte présent dans l\'AD mais désactivé (ex-agent : surface réduite)'
        : 'Compte réel confirmé dans l\'Active Directory (l\'identifiant existe et est actif)');
  }

  // 2. Exploitabilité du couple identifiant / mot de passe
  if (breached) {
    add(25, `L'adresse figure dans ${rep.breachCount} fuite(s) connue(s) → risque élevé de réutilisation du mot de passe`);
  }
  if (pwned) {
    // Mot de passe déjà vu en fuite = attaque par credential-stuffing / dictionnaire
    add(a.pwnedCount > 10000 ? 12 : 16,
      `Mot de passe présent dans des fuites publiques (${a.pwnedCount.toLocaleString('fr')}×) → credential-stuffing`);
  } else if (isOrg && a.politique) {
    if (a.politique.conforme) add(18, 'Mot de passe conforme à votre politique et inconnu des fuites publiques → possible vrai mot de passe interne');
    else add(0, `Mot de passe non conforme à votre politique (${a.politique.manques.join(', ')}) → ne peut pas être celui d'un compte à jour`);
  } else if (isOrg && a.passwordLen >= 8 && (a.passwordStrong || estRealiste(a.password))) {
    // Non trouvé dans les fuites MAIS réaliste et visant un compte interne :
    // peut être un vrai secret deviné / connu (ex-agent, fuite ciblée).
    add(14, 'Mot de passe réaliste et inconnu des fuites publiques → possible secret interne deviné/connu');
  }

  // 2b. Fuites par PAIRE identifiant↔mot de passe (multi-sources : LeakCheck, DeHashed, ProxyNova…)
  const cl = a.credLeak || {};
  if (cl.checked) {
    if (cl.pairMatch) {
      add(22, `Le mot de passe capturé figure DÉJÀ parmi les fuites connues de ce compte (${(cl.sources || []).slice(0, 3).join(', ') || 'source non précisée'}) → credential-stuffing quasi-certain`);
    } else if (cl.records > 0) {
      add(6, `Adresse présente dans des bases de fuites (${cl.records} enregistrement(s), ${cl.sourceCount || (cl.sources || []).length} source(s)) → mots de passe de ce compte potentiellement exposés`);
    }
    if (cl.stealer) {
      add(18, 'Adresse retrouvée dans des logs d\'infostealer (poste infecté) → risque de compromission directe des identifiants');
    }
  }

  // 3. Réputation de la source
  if (ipRep.checked) {
    if (ipRep.abuseScore >= 50) add(18, `IP très signalée pour abus (score ${ipRep.abuseScore}/100, ${ipRep.totalReports} signalements)`);
    else if (ipRep.abuseScore >= 10) add(8, `IP signalée pour abus (score ${ipRep.abuseScore}/100)`);
    if (ipRep.isTor) add(10, 'Connexion via le réseau Tor (anonymisation)');
  } else {
    if (geo.proxy) add(6, 'IP identifiée comme proxy/VPN (anonymisation)');
    if (geo.hosting) add(4, 'IP d\'un hébergeur/datacenter (trafic non résidentiel)');
  }

  // 3b. Réputation IP multi-sources gratuite (DNSBL, Tor, GreyNoise, StopForumSpam)
  const ii = a.ipIntel || {};
  if (ii.checked) {
    if (ii.dnsblCount >= 2) add(10, `IP en liste noire sur ${ii.dnsblCount} DNSBL (${(ii.dnsblOn || []).join(', ')})`);
    else if (ii.dnsblCount === 1) add(5, `IP en liste noire (${(ii.dnsblOn || []).join(', ')})`);
    if (ii.tor && !(ipRep.checked && ipRep.isTor)) add(10, 'Nœud de sortie Tor (anonymisation)');
    if (ii.greynoise && ii.greynoise.classification === 'malicious') add(10, 'IP classée malveillante par GreyNoise');
    else if (ii.greynoise && ii.greynoise.noise) add(4, 'Scanner de masse connu (GreyNoise) → balayage automatisé');
    if (ii.stopforumspam && ii.stopforumspam.confidence >= 50) add(6, `IP signalée pour spam/abus (StopForumSpam ${Math.round(ii.stopforumspam.confidence)}%)`);
    if (ii.virustotal && ii.virustotal.malicious >= 1) add(ii.virustotal.malicious >= 3 ? 10 : 6, `IP classée malveillante par ${ii.virustotal.malicious} moteur(s) VirusTotal`);
    if (ii.otx && ii.otx.pulses >= 1) add(6, `IP référencée dans ${ii.otx.pulses} pulse(s) de menace (AlienVault OTX)`);
  }

  // 4. Acharnement (brute-force ciblé)
  if (sameEmailCount >= 10) add(12, `${sameEmailCount} tentatives sur cette adresse → brute-force ciblé`);
  else if (sameEmailCount >= 4) add(7, `${sameEmailCount} tentatives sur cette adresse`);
  if (sameIpCount >= 20) add(6, `${sameIpCount} tentatives depuis cette IP → balayage automatisé`);

  // Identifiant canari : personne n'a de raison légitime de le saisir → risque maximal.
  if (a.canary) {
    const what = { couple: 'identifiant et mot de passe', motdepasse: 'mot de passe', identifiant: 'identifiant' }[a.canary.kind];
    reasons.unshift({ pts: 100, label: `Piège déclenché : ${what} d'un canari rejoué` });
    return {
      score: 100, level: 'critique', reasons,
      verdict: `URGENCE : un identifiant piège a été rejoué${a.canary.location ? ' (semé ici : ' + a.canary.location + ')' : ''}. L'emplacement a vraisemblablement été lu par un intrus : investiguer.`,
    };
  }

  // Validation AD : si le mot de passe capturé authentifie RÉELLEMENT un compte de l'annuaire,
  // c'est une compromission confirmée → risque maximal, quel que soit le reste.
  if (a.adValid === true) {
    reasons.unshift({ pts: 100, label: 'Mot de passe VALIDE dans l\'Active Directory → compte réellement compromis' });
    return {
      score: 100, level: 'critique', reasons,
      verdict: 'URGENCE : le mot de passe capturé authentifie un compte réel de l\'organisation. Réinitialiser ce compte et invalider ses sessions IMMÉDIATEMENT.',
    };
  }

  score = Math.min(100, Math.round(score));
  const level = score >= 70 ? 'critique' : score >= 45 ? 'élevé' : score >= 20 ? 'moyen' : 'faible';

  return { score, level, reasons, verdict: verdictFor(level, isOrg, pwned, breached) };
}

function verdictFor(level, isOrg, pwned, breached) {
  if (level === 'critique') {
    return isOrg && (pwned || breached)
      ? 'Compte interne ciblé avec un mot de passe lié à une fuite : vérifier/réinitialiser ce compte en priorité.'
      : 'Tentative à fort potentiel de compromission : à investiguer.';
  }
  if (level === 'élevé') return 'Risque réel de compromission si le compte existe : surveiller et prévenir l\'agent concerné.';
  if (level === 'moyen') return 'Tentative opportuniste ; peu probable d\'aboutir mais à tracer.';
  return 'Bruit de fond (scan/spray) sans ciblage interne crédible.';
}
