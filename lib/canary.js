// lib/canary.js
// Identifiants CANARI : de faux couples identifiant/mot de passe, semés là où seul un intrus
// pourrait les lire (fichier sur un partage, documentation, coffre leurre…). Aucun agent ne les
// utilise : les voir saisis sur un portail leurre prouve que l'emplacement semé a été lu.
// Stockage : data/canaries.json (jamais versionné). Ce sont des identifiants FICTIFS, conservés
// en clair pour que l'administrateur puisse les semer.

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

const MIN_PASSWORD = 12; // un mot de passe banal déclencherait de fausses alertes

const PRENOMS = ['a', 'b', 'c', 'd', 'e', 'f', 'j', 'l', 'm', 'n', 'p', 's', 't', 'v'];
const NOMS = ['garnier', 'lemaire', 'roussel', 'perrin', 'marchand', 'dumont', 'besson', 'carpentier', 'leclerc', 'masson', 'renard', 'collin'];
const MOTS = ['Automne', 'Maison', 'Jardin', 'Soleil', 'Archive', 'Budget', 'Riviere', 'Fontaine'];

const pick = (a) => a[crypto.randomInt(a.length)];
const localPart = (u) => {
  const s = String(u || '').trim().toLowerCase();
  return s.includes('\\') ? s.split('\\').pop() : s;
};

export class Canaries {
  constructor(dir, domaines = () => []) {
    fs.mkdirSync(dir, { recursive: true });
    this.file = path.join(dir, 'canaries.json');
    this.domaines = domaines;
    this.items = [];
    try { this.items = JSON.parse(fs.readFileSync(this.file, 'utf8')); } catch { /* premier démarrage */ }
  }

  _save() {
    const tmp = this.file + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(this.items, null, 2), { mode: 0o600 });
    fs.renameSync(tmp, this.file);
  }

  list() { return this.items.slice(); }

  // « DOMAINE\jdupont », « jdupont » et « jdupont@domaine » désignent le même canari.
  _ident(u) {
    const s = localPart(u);
    const d = this.domaines().find((x) => s.endsWith('@' + x));
    return d ? s.slice(0, -(d.length + 1)) : s;
  }

  suggest() {
    let username;
    do { username = pick(PRENOMS) + pick(NOMS); } while (this.items.some((c) => this._ident(c.username) === username));
    const password = `${pick(MOTS)}-${pick(MOTS)}!${crypto.randomInt(1000, 10000)}`;
    return { username, password };
  }

  create({ username, password, location }) {
    const u = String(username || '').trim();
    const p = String(password || '');
    if (!u) throw new Error('identifiant requis');
    if (p.length < MIN_PASSWORD) throw new Error(`mot de passe de ${MIN_PASSWORD} caractères minimum`);
    if (this.items.some((c) => this._ident(c.username) === this._ident(u))) throw new Error('un canari utilise déjà cet identifiant');
    const item = { id: crypto.randomUUID(), username: u.slice(0, 256), password: p.slice(0, 256), location: String(location || '').trim().slice(0, 200), createdAt: new Date().toISOString() };
    this.items.push(item);
    this._save();
    return item;
  }

  remove(id) {
    const i = this.items.findIndex((c) => c.id === id);
    if (i < 0) return false;
    this.items.splice(i, 1);
    this._save();
    return true;
  }

  // kind : 'couple' (identifiant + mot de passe), 'motdepasse' ou 'identifiant'.
  match(username, password) {
    const ident = this._ident(username);
    let partial = null;
    for (const c of this.items) {
      const sameUser = ident !== '' && this._ident(c.username) === ident;
      const samePw = password !== '' && password === c.password;
      if (sameUser && samePw) return { id: c.id, kind: 'couple', location: c.location };
      if (!partial && (sameUser || samePw)) partial = { id: c.id, kind: samePw ? 'motdepasse' : 'identifiant', location: c.location };
    }
    return partial;
  }
}
