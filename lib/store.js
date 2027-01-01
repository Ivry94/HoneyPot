// lib/store.js
// Stockage simple et robuste, sans dépendance :
//  - data/attempts.jsonl : une tentative par ligne
//  - caches mémoire bornés pour dédoublonner les appels d'enrichissement
//
// Le volume est plafonné (maxAttempts) et les captures peuvent expirer (retentionDays) : un
// attaquant ne doit pouvoir saturer ni le disque ni la mémoire.

import fs from 'node:fs';
import path from 'node:path';
import { MapBornee } from './limites.js';
import { empreinte } from './motdepasse.js';

const JOUR = 86400000;
const PRIVE = { mode: 0o600 }; // captures lisibles par le seul compte du service

export class Store {
  constructor(dir, { maxAttempts = 20000, retentionDays = 0, passwordRetentionDays = 0, keepPlaintext = true } = {}) {
    this.dir = dir;
    this.file = path.join(dir, 'attempts.jsonl');
    fs.mkdirSync(dir, { recursive: true });
    this.retentionDays = Number(retentionDays) || 0;
    this.passwordRetentionDays = Number(passwordRetentionDays) || 0;
    this.keepPlaintext = keepPlaintext;
    this.attempts = [];
    this.minuteur = null;
    this.pwCache = new MapBornee(5000);    // empreinte du mot de passe -> { count }
    this.emailCache = new MapBornee(5000); // email    -> reputation
    this.geoCache = new MapBornee(5000);   // ip       -> geo
    this.ipRepCache = new MapBornee(5000); // ip       -> réputation (AbuseIPDB)
    this.credLeakCache = new MapBornee(500); // email  -> fuites multi-sources (mémoire seule ; contient
                                             //           les mots de passe fuités, jamais persisté)
    this.ipIntelCache = new MapBornee(5000); // ip     -> réputation IP multi-sources
    this._load();
    // Abaisser le plafond ne supprime rien de ce qui existe déjà.
    this.maxAttempts = Math.max(Number(maxAttempts) || 20000, this.attempts.length);
    this.purge();
  }

  _load() {
    if (!fs.existsSync(this.file)) return;
    const lines = fs.readFileSync(this.file, 'utf8').split('\n');
    for (const l of lines) {
      if (!l.trim()) continue;
      try {
        const a = JSON.parse(l);
        this.attempts.push(a);
        if (a.password != null && a.pwnedCount != null) this.pwCache.set(empreinte(a.password), { count: a.pwnedCount });
        if (a.email && a.reputation) this.emailCache.set(a.email, a.reputation);
        if (a.ip && a.geo) this.geoCache.set(a.ip, a.geo);
        if (a.ip && a.ipRep && a.ipRep.checked) this.ipRepCache.set(a.ip, a.ipRep);
        if (a.ip && a.ipIntel && a.ipIntel.checked) this.ipIntelCache.set(a.ip, a.ipIntel);
      } catch { /* ligne corrompue ignorée */ }
    }
  }

  add(attempt) {
    this.attempts.push(attempt);
    fs.appendFileSync(this.file, JSON.stringify(attempt) + '\n', PRIVE);
    if (this.attempts.length > this.maxAttempts) {
      // Les preuves (canari rejoué, compte compromis) partent en dernier.
      const i = this.attempts.findIndex((a) => !a.canary && a.adValid !== true);
      this.attempts.splice(Math.max(i, 0), 1);
      this._planifier();
    }
    return attempt;
  }

  // Met à jour une tentative déjà enregistrée (après enrichissement asynchrone).
  update(id, patch) {
    const a = this.attempts.findLast((x) => x.id === id);
    if (!a) return;
    Object.assign(a, patch);
    if (a.email && a.reputation) this.emailCache.set(a.email, a.reputation);
    if (a.ip && a.geo) this.geoCache.set(a.ip, a.geo);
    this._planifier();
  }

  // Supprime une tentative (utile pour retirer des entrées de test).
  remove(id) {
    const i = this.attempts.findIndex((x) => x.id === id);
    if (i < 0) return false;
    this.attempts.splice(i, 1);
    this.flush();
    return true;
  }

  // Applique les durées de conservation. Renvoie ce qui a été effacé.
  purge(now = Date.now()) {
    const age = (a) => now - Date.parse(a.ts);
    const avant = this.attempts.length;
    if (this.retentionDays > 0) this.attempts = this.attempts.filter((a) => !(age(a) > this.retentionDays * JOUR));
    let motsDePasse = 0;
    for (const a of this.attempts) {
      if (a.password == null) continue;
      if (!this.keepPlaintext || (this.passwordRetentionDays > 0 && age(a) > this.passwordRetentionDays * JOUR)) {
        a.password = null; motsDePasse++;
      }
    }
    const tentatives = avant - this.attempts.length;
    if (tentatives || motsDePasse) this.flush();
    return { tentatives, motsDePasse };
  }

  // Réécriture groupée : sous un envoi massif, une seule réécriture du fichier toutes les 2 s.
  _planifier() {
    if (this.minuteur) return;
    this.minuteur = setTimeout(() => {
      try { this.flush(); } catch (e) { console.error('[stockage]', e.message); }
    }, 2000);
  }

  flush() {
    clearTimeout(this.minuteur); this.minuteur = null;
    const tmp = this.file + '.tmp';
    fs.writeFileSync(tmp, this.attempts.map((a) => JSON.stringify(a)).join('\n') + (this.attempts.length ? '\n' : ''), PRIVE);
    fs.renameSync(tmp, this.file);
  }

  all() { return this.attempts; }

  stats() {
    const a = this.attempts;
    const uniq = (f) => new Set(a.map(f).filter(Boolean)).size;
    return {
      total: a.length,
      uniqueEmails: uniq((x) => x.email),
      uniqueIps: uniq((x) => x.ip),
      uniquePasswords: uniq((x) => x.password || x.passwordHash),
      pwnedPasswords: a.filter((x) => (x.pwnedCount || 0) > 0).length,
      withBreaches: a.filter((x) => x.reputation && x.reputation.breachCount > 0).length,
    };
  }
}
