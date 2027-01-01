// lib/users.js
// Comptes de la console (en plus du compte « bootstrap » de config.json).
// Deux rôles : 'admin' (accès complet) et 'read' (lecture + réception des alertes mail).
// Stockage : data/consoleUsers.json. Mots de passe hachés (scrypt, zéro-dépendance).

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

function hashPassword(pw) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(String(pw), salt, 32).toString('hex');
  return `scrypt$${salt}$${hash}`;
}
function verifyPassword(pw, stored) {
  const [algo, salt, hash] = String(stored || '').split('$');
  if (algo !== 'scrypt' || !salt || !hash) return false;
  const h = crypto.scryptSync(String(pw), salt, 32).toString('hex');
  const a = Buffer.from(h, 'hex'); const b = Buffer.from(hash, 'hex');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

export class Users {
  constructor(dir) {
    fs.mkdirSync(dir, { recursive: true });
    this.file = path.join(dir, 'consoleUsers.json');
    this.users = [];
    this._load();
  }
  _load() {
    if (!fs.existsSync(this.file)) return;
    try { this.users = JSON.parse(fs.readFileSync(this.file, 'utf8')) || []; } catch { this.users = []; }
  }
  _save() {
    const tmp = this.file + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(this.users, null, 2), { mode: 0o600 });
    fs.renameSync(tmp, this.file);
  }

  // Liste publique (jamais les hachés de mot de passe)
  list() {
    return this.users.map((u) => ({
      login: u.login, role: u.role, email: u.email || '', notify: !!u.notify, createdAt: u.createdAt || null,
    }));
  }
  find(login) {
    const l = String(login || '').toLowerCase();
    return this.users.find((u) => String(u.login).toLowerCase() === l);
  }

  create({ login, password, email, role, notify }) {
    login = String(login || '').trim();
    if (!login) throw new Error('login requis');
    if (!password) throw new Error('mot de passe requis');
    if (this.find(login)) throw new Error('ce login existe déjà');
    const r = role === 'admin' ? 'admin' : 'read';
    this.users.push({
      login,
      email: String(email || '').trim(),
      role: r,
      notify: !!notify,
      pwd: hashPassword(password),
      createdAt: new Date().toISOString(),
    });
    this._save();
    return this.list();
  }

  remove(login) {
    const l = String(login || '').toLowerCase();
    const i = this.users.findIndex((u) => String(u.login).toLowerCase() === l);
    if (i < 0) return false;
    this.users.splice(i, 1);
    this._save();
    return true;
  }

  // Authentifie ; renvoie { login, role, email, notify } ou null.
  authenticate(login, password) {
    const u = this.find(login);
    if (!u || !verifyPassword(password, u.pwd)) return null;
    return { login: u.login, role: u.role, email: u.email || '', notify: !!u.notify };
  }

  // Adresses des comptes abonnés aux alertes (pour les notifications mail).
  notifyRecipients() {
    return this.users.filter((u) => u.notify && u.email).map((u) => u.email);
  }
}
