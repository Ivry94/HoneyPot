// lib/mfa.js
// Double authentification des administrateurs : code à 6 chiffres (TOTP, RFC 6238), sans dépendance.
//
// data/mfa.json garde le secret de chaque compte et la clé qui signe la session. Le fichier est relu à chaque
// vérification : outils/mfa-reset.js agit donc sans redémarrage.

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const PAS = 30;
export const DUREE_SESSION = 12 * 3600;

export function base32(buf) {
  let bits = '';
  for (const o of buf) bits += o.toString(2).padStart(8, '0');
  return bits.match(/.{1,5}/g).map((b) => ALPHABET[parseInt(b.padEnd(5, '0'), 2)]).join('');
}
function depuisBase32(s) {
  const bits = [...s].map((c) => ALPHABET.indexOf(c).toString(2).padStart(5, '0')).join('');
  return Buffer.from((bits.match(/.{8}/g) || []).map((o) => parseInt(o, 2)));
}
export function code(secret, pas) {
  const compteur = Buffer.alloc(8);
  compteur.writeBigUInt64BE(BigInt(pas));
  const h = crypto.createHmac('sha1', depuisBase32(secret)).update(compteur).digest();
  const i = h[h.length - 1] & 15;
  return String((h.readUInt32BE(i) & 0x7fffffff) % 1e6).padStart(6, '0');
}
const egal = (a, b) => a.length === b.length && crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));

export class Mfa {
  constructor(dir) { fs.mkdirSync(dir, { recursive: true }); this.file = path.join(dir, 'mfa.json'); }

  _lire() {
    try { return JSON.parse(fs.readFileSync(this.file, 'utf8')); }
    catch (e) {
      // Un fichier illisible ne doit pas rouvrir l'inscription à qui ne connaît que le mot de passe.
      if (e.code !== 'ENOENT') throw e;
      return { cle: crypto.randomBytes(32).toString('hex'), comptes: {} };
    }
  }
  _ecrire(d) {
    fs.writeFileSync(this.file + '.tmp', JSON.stringify(d, null, 2), { mode: 0o600 });
    fs.renameSync(this.file + '.tmp', this.file);
  }
  _compte(d, login) { return Object.hasOwn(d.comptes, login.toLowerCase()) ? d.comptes[login.toLowerCase()] : null; }

  actif(login) { return this._compte(this._lire(), login)?.actif === true; }

  // Secret présenté à l'inscription : le même tant qu'aucun code ne l'a confirmé.
  inscription(login) {
    const d = this._lire();
    let c = this._compte(d, login);
    if (!c) { c = d.comptes[login.toLowerCase()] = { secret: base32(crypto.randomBytes(20)), actif: false, dernier: 0 }; this._ecrire(d); }
    return c.secret;
  }

  // Accepte le code courant et ses voisins (horloges décalées), jamais deux fois le même.
  verifier(login, saisi, maintenant = Date.now()) {
    const d = this._lire();
    const c = this._compte(d, login);
    const s = String(saisi || '').replace(/\s/g, '');
    if (!c || !/^\d{6}$/.test(s)) return false;
    const pas = Math.floor(maintenant / 1000 / PAS);
    const trouve = [pas - 1, pas, pas + 1].find((p) => p > c.dernier && egal(code(c.secret, p), s));
    if (trouve === undefined) return false;
    Object.assign(c, { actif: true, dernier: trouve });
    this._ecrire(d);
    return true;
  }

  // La session est liée au compte et à son secret : une réinitialisation la ferme.
  _signer(d, login, fin) {
    return crypto.createHmac('sha256', d.cle).update(`${login.toLowerCase()}|${fin}|${this._compte(d, login)?.secret}`).digest('hex');
  }
  session(login) {
    const d = this._lire();
    const fin = Math.floor(Date.now() / 1000) + DUREE_SESSION;
    return `${fin}.${this._signer(d, login, fin)}`;
  }
  sessionValide(login, jeton) {
    const [fin, signature] = String(jeton || '').split('.');
    if (!signature || !(Number(fin) > Date.now() / 1000)) return false;
    const d = this._lire();
    return this._compte(d, login)?.actif === true && egal(this._signer(d, login, fin), signature);
  }

  retirer(login) {
    const d = this._lire();
    if (!this._compte(d, login)) return false;
    delete d.comptes[login.toLowerCase()];
    this._ecrire(d);
    return true;
  }
}
