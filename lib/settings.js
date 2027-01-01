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
  { id: 'adBrokerUrl',    p: ['adCheck', 'brokerUrl'],         t: 'text' },
  { id: 'adBrokerToken',  p: ['adCheck', 'brokerToken'],       t: 'secret' },
  { id: 'adAutoDisable',       p: ['adCheck', 'autoDisable'],        t: 'bool' },
  { id: 'adAutoDisableExclude', p: ['adCheck', 'autoDisableExclude'], t: 'text' },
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

  // Applique les overrides persistés sur l'objet cfg en mémoire.
  _apply() {
    for (const f of FIELDS) {
      if (Object.prototype.hasOwnProperty.call(this.overrides, f.id)) {
        setPath(this.cfg, f.p, this.overrides[f.id]);
      }
    }
    // adCheck doit rester cohérent dès qu'un champ AD est présent.
    if (this.cfg.adCheck && this.cfg.adCheck.rejectUnauthorized == null) this.cfg.adCheck.rejectUnauthorized = false;
  }

  // Vue masquée pour la console (secrets jamais en clair).
  view() {
    const out = {};
    for (const f of FIELDS) {
      const v = getPath(this.cfg, f.p);
      if (f.t === 'secret') out[f.id] = maskSecret(v);
      else if (f.t === 'bool') out[f.id] = v === true;
      else out[f.id] = v == null ? '' : String(v);
    }
    return out;
  }

  // Applique un patch venu de la console.
  // - bool : coercition en booléen.
  // - text : remplacement (chaîne).
  // - secret : chaîne vide ou champ absent = INCHANGÉ ; null = EFFACER ; sinon = remplacer.
  // Persiste sur disque et applique à chaud. Renvoie la vue masquée à jour.
  update(patch) {
    patch = patch || {};
    for (const f of FIELDS) {
      if (!Object.prototype.hasOwnProperty.call(patch, f.id)) continue;
      let v = patch[f.id];
      if (f.t === 'bool') {
        v = (v === true || v === 'true' || v === 'on' || v === 1);
      } else if (f.t === 'secret') {
        if (v === null) v = '';                                  // effacement explicite
        else if (v === undefined || v === '') continue;          // inchangé
        else v = String(v);
      } else {
        v = v == null ? '' : String(v);
      }
      this.overrides[f.id] = v;
      setPath(this.cfg, f.p, v);
    }
    this._apply();
    this._persist();
    return this.view();
  }

  _persist() {
    const tmp = this.file + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(this.overrides, null, 2), { mode: 0o600 });
    fs.renameSync(tmp, this.file);
  }
}
