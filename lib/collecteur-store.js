// lib/collecteur-store.js
// Stockage du collecteur central, sans dépendance : un fichier JSONL par instance sous
// <dataDir>/instances/<id>.jsonl (une capture par ligne, append-only).
//
// Dans l'esprit de lib/store.js : volume plafonné par instance (maxParInstance) pour qu'une
// instance bavarde — ou un attaquant qui aurait le jeton — ne puisse pas saturer le disque.
// Le collecteur ne reçoit JAMAIS de mot de passe ; ce module refuse d'en conserver par sécurité.

import fs from 'node:fs';
import path from 'node:path';

const PRIVE = { mode: 0o600 }; // captures lisibles par le seul compte du service
// Identifiant d'instance sûr pour un nom de fichier (le reste est refusé, pas « nettoyé »).
const INSTANCE_OK = /^[a-z0-9][a-z0-9_-]{0,63}$/i;
// Jamais persistés, même si une instance compromise les ajoutait à la charge utile.
const INTERDITS = ['password', 'passwordText', 'pass', 'motdepasse'];

export class CollecteurStore {
  constructor(dir, { maxParInstance = 20000 } = {}) {
    this.dir = path.join(dir, 'instances');
    fs.mkdirSync(this.dir, { recursive: true });
    this.maxParInstance = Number(maxParInstance) || 20000;
    this.parInstance = new Map(); // id -> [captures]
    this._charger();
  }

  static instanceValide(id) { return typeof id === 'string' && INSTANCE_OK.test(id); }

  _fichier(id) { return path.join(this.dir, id + '.jsonl'); }

  _charger() {
    for (const f of fs.readdirSync(this.dir)) {
      if (!f.endsWith('.jsonl')) continue;
      const id = f.slice(0, -6);
      if (!INSTANCE_OK.test(id)) continue;
      const liste = [];
      for (const l of fs.readFileSync(path.join(this.dir, f), 'utf8').split('\n')) {
        if (!l.trim()) continue;
        try { liste.push(JSON.parse(l)); } catch { /* ligne corrompue ignorée */ }
      }
      this.parInstance.set(id, liste);
    }
  }

  // Retire tout champ sensible (ceinture et bretelles : l'ingestion filtre déjà par liste blanche).
  static nettoyer(capture) {
    const c = { ...(capture || {}) };
    for (const k of INTERDITS) delete c[k];
    return c;
  }

  // Ajoute une capture déjà validée et horodatée à la réception. Renvoie la capture rangée.
  ajouter(instance, capture) {
    if (!INSTANCE_OK.test(instance)) throw new Error('instance invalide');
    const propre = CollecteurStore.nettoyer(capture);
    const liste = this.parInstance.get(instance) || [];
    liste.push(propre);
    this.parInstance.set(instance, liste);
    fs.appendFileSync(this._fichier(instance), JSON.stringify(propre) + '\n', PRIVE);
    if (liste.length > this.maxParInstance) { liste.splice(0, liste.length - this.maxParInstance); this._reecrire(instance); }
    return propre;
  }

  _reecrire(instance) {
    const liste = this.parInstance.get(instance) || [];
    const tmp = this._fichier(instance) + '.tmp';
    fs.writeFileSync(tmp, liste.map((a) => JSON.stringify(a)).join('\n') + (liste.length ? '\n' : ''), PRIVE);
    fs.renameSync(tmp, this._fichier(instance));
  }

  instances() { return [...this.parInstance.keys()].sort(); }
  captures(instance) { return this.parInstance.get(instance) || []; }
  // Toutes les captures, chacune marquée de son instance, les plus récentes d'abord.
  toutes() {
    const out = [];
    for (const [instance, liste] of this.parInstance) for (const a of liste) out.push({ ...a, instance });
    return out.sort((x, y) => (String(y.recuLe || y.ts) < String(x.recuLe || x.ts) ? -1 : 1));
  }
  // Dernière capture reçue pour une instance (sert à dire « en ligne / hors ligne »).
  derniere(instance) {
    const liste = this.parInstance.get(instance) || [];
    return liste.length ? liste[liste.length - 1] : null;
  }
}
