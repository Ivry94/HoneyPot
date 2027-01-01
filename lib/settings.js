// lib/settings.js
// Paramètres d'intégration pilotables depuis la console (clés externes + relais AD).
//
// Les valeurs sont persistées dans data/settings.json (volume Docker, hors dépôt) et
// APPLIQUÉES À CHAUD sur l'objet de configuration en mémoire — aucun redémarrage requis.
// config.json fournit les valeurs par défaut ; data/settings.json les surcharge.
//
// Les secrets (clés d'API, jeton du relais) ne sont JAMAIS renvoyés en clair à l'UI :
// seul un aperçu masqué (••••last4) et l'état « configurée ou non » sont exposés.

import fs from 'node:fs';
import path from 'node:path';
import { adresseRelaisAdmise } from './adcheck.js';

// Déclaration des champs : identifiant exposé à l'UI ↔ chemin dans l'objet cfg ↔ type.
// Pour ajouter un futur fournisseur (ex. LeakCheck/DeHashed), il suffit d'ajouter une ligne.
const FIELDS = [
  { id: 'abuseipdb',      p: ['enrichment', 'abuseipdb'],      t: 'bool' },
  { id: 'abuseipdbKey',   p: ['enrichment', 'abuseipdbKey'],   t: 'secret' },
  { id: 'hibpBreaches',   p: ['enrichment', 'hibpBreaches'],   t: 'bool' },
  { id: 'hibpApiKey',     p: ['enrichment', 'hibpApiKey'],     t: 'secret' },
  { id: 'pwnedPasswords', p: ['enrichment', 'pwnedPasswords'], t: 'bool' },
  { id: 'geoip',          p: ['enrichment', 'geoip'],          t: 'bool' },
  // Fuites par paire identifiant↔mot de passe (multi-sources).
  { id: 'credHudson',          p: ['credLeak', 'hudson'],          t: 'bool' },   // gratuit
  { id: 'credProxynova',       p: ['credLeak', 'proxynova'],       t: 'bool' },   // gratuit
  { id: 'credLeakcheckPublic', p: ['credLeak', 'leakcheckpublic'], t: 'bool' },   // gratuit
  { id: 'credXposed',          p: ['credLeak', 'xposedornot'],     t: 'bool' },   // gratuit
  { id: 'credLeakcheck',       p: ['credLeak', 'leakcheck'],       t: 'bool' },
  { id: 'credLeakcheckKey',    p: ['credLeak', 'leakcheckKey'],    t: 'secret' },
  { id: 'credDehashed',        p: ['credLeak', 'dehashed'],        t: 'bool' },
  { id: 'credDehashedKey',     p: ['credLeak', 'dehashedKey'],     t: 'secret' },
  // Réputation IP multi-sources gratuite.
  { id: 'ipDnsbl',         p: ['ipIntel', 'dnsbl'],         t: 'bool' },
  { id: 'ipTor',           p: ['ipIntel', 'tor'],           t: 'bool' },
  { id: 'ipGreynoise',     p: ['ipIntel', 'greynoise'],     t: 'bool' },
  { id: 'ipStopforumspam', p: ['ipIntel', 'stopforumspam'], t: 'bool' },
  { id: 'ipVirustotal',    p: ['ipIntel', 'virustotal'],    t: 'bool' },
  { id: 'ipVirustotalKey', p: ['ipIntel', 'virustotalKey'], t: 'secret' },
  { id: 'ipOtx',           p: ['ipIntel', 'otx'],           t: 'bool' },
  { id: 'ipOtxKey',        p: ['ipIntel', 'otxKey'],        t: 'secret' },
  { id: 'adEnabled',      p: ['adCheck', 'enabled'],           t: 'bool' },
  { id: 'adValidate',     p: ['adCheck', 'validate'],          t: 'bool' },
  { id: 'adBrokerUrl',    p: ['adCheck', 'brokerUrl'],         t: 'relais' },
  { id: 'adBrokerToken',  p: ['adCheck', 'brokerToken'],       t: 'secret' },
  { id: 'adAutoDisable',       p: ['adCheck', 'autoDisable'],        t: 'bool' },
  { id: 'adAutoDisableExclude', p: ['adCheck', 'autoDisableExclude'], t: 'text' },
  // Nom affiché sur les leurres neutres, dans la console et les courriels.
  { id: 'orgName', p: ['branding', 'orgName'], t: 'text' },
  // Résumé des sept derniers jours, envoyé le lundi aux destinataires des alertes.
  { id: 'resumeHebdo', p: ['mail', 'weekly'], t: 'bool' },
  // Installation automatique des nouvelles versions (le serveur fait le contrôle chaque nuit).
  { id: 'majAuto', p: ['maj', 'auto'], t: 'bool' },
  // Dépôt du projet : la console y renvoie pour le guide, la licence et le code.
  { id: 'depotUrl', p: ['branding', 'repoUrl'], t: 'lien' },
  // Domaine(s) de l'organisation, séparés par des virgules : le premier complète un identifiant sans domaine.
  { id: 'orgDomain', p: ['branding', 'orgDomain'], t: 'domaines' },
  // Politique de mot de passe à laquelle comparer les saisies (lib/politique.js).
  { id: 'mdpControle',    p: ['passwordPolicy', 'enabled'],        t: 'bool' },
  { id: 'mdpLongueur',    p: ['passwordPolicy', 'minLength'],      t: 'nombre', min: 1, max: 128, defaut: 12 },
  { id: 'mdpCategories',  p: ['passwordPolicy', 'minCategories'],  t: 'nombre', min: 1, max: 4, defaut: 3 },
  { id: 'mdpIdentifiant', p: ['passwordPolicy', 'forbidUsername'], t: 'bool' },
  { id: 'mdpInterdits',   p: ['passwordPolicy', 'forbiddenWords'], t: 'text' },
  // Capture et conservation.
  { id: 'capEnClair',       p: ['capture', 'storePlaintextPassword'], t: 'bool' },
  { id: 'capDureeMdp',      p: ['capture', 'passwordRetentionDays'],  t: 'nombre', min: 0, max: 3650, defaut: 0 },
  { id: 'capDuree',         p: ['capture', 'retentionDays'],          t: 'nombre', min: 0, max: 3650, defaut: 0 },
  { id: 'capMax',           p: ['capture', 'maxAttempts'],            t: 'nombre', min: 100, max: 100000, defaut: 20000 },
  { id: 'capParIp',         p: ['capture', 'maxPerIpPerMinute'],      t: 'nombre', min: 1, max: 10000, defaut: 30 },
  { id: 'capParMinute',     p: ['capture', 'maxPerMinute'],           t: 'nombre', min: 1, max: 100000, defaut: 300 },
  { id: 'capRelais',        p: ['capture', 'trustedProxy'],           t: 'text' },
  // Habillages des leurres, pilotables à chaud depuis le volet « Portails » (redémarrage inutile).
  // Les habillages disponibles sont découverts au démarrage (lib/habillages.js) : voir Settings.brancherHabillages.
  { id: 'mailTheme', p: ['portals', 'mail', 'theme'], t: 'choice', choices: ['neutre'] },
  { id: 'vpnTheme',  p: ['portals', 'vpn', 'theme'],  t: 'choice', choices: ['neutre'] },
  // Diffusion des indicateurs vers d'autres outils (pare-feu, SIEM).
  { id: 'blocklistActif', p: ['diffusion', 'blocklist', 'enabled'], t: 'bool' },
  { id: 'blocklistSeuil', p: ['diffusion', 'blocklist', 'seuil'],   t: 'nombre', min: 0, max: 100, defaut: 45 },
  { id: 'blocklistToken', p: ['diffusion', 'blocklist', 'token'],   t: 'secret' },
  { id: 'siemActif', p: ['diffusion', 'siem', 'enabled'], t: 'bool' },
  { id: 'siemHost',  p: ['diffusion', 'siem', 'host'],    t: 'text' },
  { id: 'siemPort',  p: ['diffusion', 'siem', 'port'],    t: 'nombre', min: 1, max: 65535, defaut: 514 },
  { id: 'siemProto', p: ['diffusion', 'siem', 'proto'],   t: 'choice', choices: ['udp', 'tcp'] },
  // Remontée vers un collecteur central (plusieurs leurres → une vue consolidée).
  { id: 'collecteurActif',    p: ['collecteur', 'enabled'],  t: 'bool' },
  { id: 'collecteurUrl',      p: ['collecteur', 'url'],      t: 'relais' },
  { id: 'collecteurToken',    p: ['collecteur', 'token'],    t: 'secret' },
  { id: 'collecteurInstance', p: ['collecteur', 'instance'], t: 'text' },
];

function getPath(obj, p) { return p.reduce((o, k) => (o == null ? undefined : o[k]), obj); }
function setPath(obj, p, v) {
  let o = obj;
  for (let i = 0; i < p.length - 1; i++) {
    if (o[p[i]] == null || typeof o[p[i]] !== 'object') o[p[i]] = {};
    o = o[p[i]];
  }
  o[p[p.length - 1]] = v;
}
const DOMAINE = /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$/;
export function listeDomaines(v) {
  return [...new Set(String(v || '').toLowerCase().split(/[\s,;]+/).map((d) => d.replace(/^@/, '')).filter(Boolean))];
}
function maskSecret(v) {
  if (!v) return { configured: false, preview: '' };
  const s = String(v);
  return { configured: true, preview: s.length > 4 ? '••••' + s.slice(-4) : '••••' };
}

export class Settings {
  constructor(dir, cfg) {
    this.file = path.join(dir, 'settings.json');
    this.cfg = cfg;
    fs.mkdirSync(dir, { recursive: true });
    this.overrides = {};
    try {
      if (fs.existsSync(this.file)) this.overrides = JSON.parse(fs.readFileSync(this.file, 'utf8')) || {};
    } catch { this.overrides = {}; }
    this._apply();
  }

  // Branche la liste des habillages réellement présents sur ce serveur, découverte au démarrage
  // (lib/habillages.js). Sans cet appel, seule la page neutre est acceptée.
  brancherHabillages({ mail, vpn }) {
    FIELDS.find((f) => f.id === 'mailTheme').choices = [...Object.keys(mail), 'neutre'];
    FIELDS.find((f) => f.id === 'vpnTheme').choices = [...Object.keys(vpn), 'neutre'];
  }

  // Applique les overrides persistés sur l'objet cfg en mémoire.
  _apply() {
    for (const f of FIELDS) {
      if (Object.prototype.hasOwnProperty.call(this.overrides, f.id)) {
        setPath(this.cfg, f.p, this.overrides[f.id]);
      }
    }
    // adCheck doit rester cohérent dès qu'un champ AD est présent.
    if (this.cfg.adCheck && this.cfg.adCheck.rejectUnauthorized == null) this.cfg.adCheck.rejectUnauthorized = true;
  }

  // Vue masquée pour la console (secrets jamais en clair).
  view() {
    const out = {};
    for (const f of FIELDS) {
      const v = getPath(this.cfg, f.p);
      if (f.t === 'secret') out[f.id] = maskSecret(v);
      else if (f.t === 'bool') out[f.id] = v === true;
      else if (f.t === 'choice') out[f.id] = f.choices.includes(String(v)) ? String(v) : f.choices[0];
      else if (f.t === 'nombre') out[f.id] = Number(v) || f.defaut;
      else out[f.id] = v == null ? '' : String(v);
    }
    return out;
  }

  // Applique un patch venu de la console.
  // - bool : coercition en booléen.
  // - text : remplacement (chaîne).
  // - secret : chaîne vide ou champ absent = INCHANGÉ ; null = EFFACER ; sinon = remplacer.
  // Persiste sur disque et applique à chaud. Renvoie la vue masquée à jour. Une valeur refusée n'enregistre rien.
  // `surChangement` reçoit la liste des changements (sans les secrets), pour le journal.
  update(patch, surChangement = () => {}) {
    patch = patch || {};
    const changements = [];
    for (const f of FIELDS) {
      if (!Object.prototype.hasOwnProperty.call(patch, f.id)) continue;
      let v = patch[f.id];
      if (f.t === 'bool') {
        v = (v === true || v === 'true' || v === 'on' || v === 1);
      } else if (f.t === 'secret') {
        if (v === null) v = '';                                  // effacement explicite
        else if (v === undefined || v === '') continue;          // inchangé
        else v = String(v);
      } else if (f.t === 'choice') {
        v = String(v);
        if (!f.choices.includes(v)) continue;                    // valeur inconnue : inchangé
      } else if (f.t === 'nombre') {
        v = Number(v);
        if (!Number.isInteger(v) || v < f.min || v > f.max) throw new Error(`nombre entre ${f.min} et ${f.max} attendu`);
      } else if (f.t === 'lien') {
        v = v == null ? '' : String(v).trim();
        // Seul « https » : un lien « javascript: » exécuterait du code dans la console.
        if (v && !/^https:\/\/[^\s"'<>\\]+$/i.test(v)) throw new Error('le lien doit commencer par https://');
      } else if (f.t === 'relais') {
        v = v == null ? '' : String(v).trim();
        // Une ancienne adresse en http déjà enregistrée ne bloque pas les autres réglages : seul un changement est contrôlé.
        if (v && v !== getPath(this.cfg, f.p) && !adresseRelaisAdmise(v)) throw new Error('l’adresse du relais doit commencer par https://');
      } else if (f.t === 'domaines') {
        const liste = listeDomaines(v);
        const faux = liste.find((d) => !DOMAINE.test(d));
        if (faux) throw new Error(`« ${faux} » n'est pas un nom de domaine`);
        if (!liste.length) throw new Error('au moins un domaine est nécessaire');
        v = liste.join(', ');
      } else {
        v = v == null ? '' : String(v);
      }
      const avant = getPath(this.cfg, f.p);
      if (avant === v || (avant == null && (v === '' || v === false))) continue; // config.json garde la main
      changements.push({ f, avant, v });
    }
    if (!changements.length) return this.view();
    for (const { f, v } of changements) { this.overrides[f.id] = v; setPath(this.cfg, f.p, v); }
    this._apply();
    this._persist();
    surChangement(changements.map(({ f, avant, v }) => (f.t === 'secret'
      ? `${f.id} : ${v ? 'remplacé' : 'effacé'}` : `${f.id} : ${avant == null || avant === '' ? '(vide)' : avant} → ${v === '' ? '(vide)' : v}`)));
    return this.view();
  }

  _persist() {
    const tmp = this.file + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(this.overrides, null, 2), { mode: 0o600 });
    fs.renameSync(tmp, this.file);
  }
}
