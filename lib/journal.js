// lib/journal.js
// Journal de la console : qui s'est connecté, qui a changé quoi. Écrit dans data/journal.jsonl.
//
// Aucun secret n'y entre : pour une clé ou un mot de passe, seul le fait qu'il a changé est noté.
// La console permet de le lire, jamais de l'effacer.

import fs from 'node:fs';
import path from 'node:path';

const JOUR = 86400000;
const PAUSE = 30 * 60000; // au-delà, un nouveau passage du même compte compte pour une nouvelle connexion
const net = (v, n) => String(v == null ? '' : v).replace(/[\x00-\x1f\x7f]/g, ' ').slice(0, n);

export class Journal {
  constructor(dir, { jours = 365, max = 20000 } = {}) {
    fs.mkdirSync(dir, { recursive: true });
    this.file = path.join(dir, 'journal.jsonl');
    this.jours = jours;
    this.max = max;
    this.vus = new Map();
    this.lignes = [];
    try {
      for (const l of fs.readFileSync(this.file, 'utf8').split('\n')) {
        try { if (l) this.lignes.push(JSON.parse(l)); } catch { /* ligne coupée par un arrêt brutal */ }
      }
    } catch { /* premier démarrage */ }
    this.purger();
  }

  noter({ qui, role, ip, action, detail, ok = true }) {
    const e = { ts: new Date().toISOString(), qui: net(qui, 80) || null, role: role || null, ip: net(ip, 64) || null, action, detail: net(detail, 1000) || null, ok };
    this.lignes.push(e);
    try { fs.appendFileSync(this.file, JSON.stringify(e) + '\n', { mode: 0o600 }); } catch (err) { console.error('[journal] écriture impossible :', err.message); }
    if (this.lignes.length > this.max * 1.1) this.purger();
  }

  // L'authentification HTTP n'a pas d'ouverture de session : on note le premier appel, puis après une pause.
  acces({ qui, role, ip }) {
    const cle = `${qui}|${ip}`;
    const t = Date.now();
    const dernier = this.vus.get(cle) || 0;
    this.vus.set(cle, t);
    if (this.vus.size > 1000) for (const [k, v] of this.vus) if (t - v > PAUSE) this.vus.delete(k);
    if (t - dernier > PAUSE) this.noter({ qui, role, ip, action: 'connexion' });
  }

  purger() {
    const limite = new Date(Date.now() - this.jours * JOUR).toISOString();
    const garde = this.lignes.filter((e) => e.ts >= limite).slice(-this.max);
    if (garde.length === this.lignes.length) return;
    this.lignes = garde;
    const tmp = this.file + '.tmp';
    fs.writeFileSync(tmp, garde.map((e) => JSON.stringify(e) + '\n').join(''), { mode: 0o600 });
    fs.renameSync(tmp, this.file);
  }

  lire(n = 1000) { return this.lignes.slice(-n).reverse(); }
}
