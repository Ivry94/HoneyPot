import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { code, base32, Mfa } from '../lib/mfa.js';
import { matrice } from '../lib/qr.js';
import { honeypot, RACINE } from './outils.js';

const maintenant = () => Math.floor(Date.now() / 30000);

test('code : valeurs de référence de la RFC 6238', () => {
  const secret = base32(Buffer.from('12345678901234567890'));
  assert.equal(code(secret, Math.floor(59 / 30)), '287082');
  assert.equal(code(secret, Math.floor(1111111109 / 30)), '081804');
});

test('console : un administrateur donne son code, un compte « lecture » non', async (t) => {
  const h = await honeypot(t, (c) => { delete c.admin.mfa; });
  const poster = (saisi, o = {}) => h.admin('/mfa', { method: 'POST', redirect: 'manual', body: new URLSearchParams({ code: saisi }), ...o });

  assert.deepEqual([(await h.admin('/api/attempts')).status, (await h.admin('/api/settings')).status, (await h.admin('/api/export.csv')).status], [401, 401, 401]);
  const page = await (await h.admin('/')).text();
  const secret = page.match(/<code>([A-Z2-7 ]+)<\/code>/)[1].replace(/ /g, '');
  assert.equal((await (await h.admin('/')).text()).includes(secret.slice(0, 4)), true, 'même clé tant que non confirmée');
  assert.match(page, /<svg class="qr"[^>]*viewBox/);

  assert.equal((await poster('000000' === code(secret, maintenant()) ? '111111' : '000000')).status, 200);
  assert.equal((await poster(code(secret, maintenant()), { headers: { origin: 'https://ailleurs.invalid' } })).status, 403);
  const bon = code(secret, maintenant());
  const r = await poster(bon);
  assert.equal(r.status, 303);
  const pose = r.headers.get('set-cookie');
  assert.match(pose, /HttpOnly; SameSite=Strict/);
  const session = { headers: { cookie: pose.split(';')[0] } };
  assert.equal((await h.admin('/api/attempts', session)).status, 200);
  assert.equal((await h.admin('/api/attempts', { headers: { cookie: 'hp_mfa=9999999999.faux' } })).status, 401);
  assert.equal((await poster(bon)).status, 200, 'un code ne sert qu’une fois');
  assert.ok(!(await (await h.admin('/')).text()).includes(secret.slice(0, 8)), 'la clé n’est plus montrée');

  const J = { 'Content-Type': 'application/json', cookie: session.headers.cookie };
  await h.admin('/api/users', { method: 'POST', headers: J, body: JSON.stringify({ login: 'lecteur', password: 'Lecture-essai-2027', role: 'read' }) });
  const lecteur = { headers: { authorization: 'Basic ' + Buffer.from('lecteur:Lecture-essai-2027').toString('base64') } };
  assert.equal((await h.admin('/api/attempts', lecteur)).status, 200);

  // Téléphone perdu : l'outil du serveur retire le second facteur, sans redémarrage.
  const o = spawnSync(process.execPath, [path.join(RACINE, 'outils/mfa-reset.js'), 'admin'], { env: { ...process.env, HONEYPOT_DATA: h.dir }, encoding: 'utf8' });
  assert.match(o.stdout, /retirée/);
  assert.equal((await h.admin('/api/attempts', session)).status, 401);
  assert.match(fs.readFileSync(path.join(h.dir, 'journal.jsonl'), 'utf8'), /double authentification activée[\s\S]*|code refusé/);
  assert.doesNotMatch(fs.readFileSync(path.join(h.dir, 'journal.jsonl'), 'utf8'), new RegExp(secret));
});

test('codes refusés : bloqués après cinq essais', async (t) => {
  const h = await honeypot(t, (c) => { delete c.admin.mfa; });
  await h.admin('/');
  const poster = async () => (await h.admin('/mfa', { method: 'POST', body: new URLSearchParams({ code: '12' }) })).text();
  for (let i = 0; i < 5; i++) await poster();
  assert.match(await poster(), /Trop de codes/);
});

test('fichier des secrets illisible : la console reste fermée', () => {
  const dir = fs.mkdtempSync(path.join(process.env.TEMP || '/tmp', 'mfa-'));
  fs.writeFileSync(path.join(dir, 'mfa.json'), '{cassé');
  assert.throws(() => new Mfa(dir).actif('admin'));
});

// Empreinte d'une matrice relue par un décodeur indépendant (jsQR) : toute dérive du générateur se voit.
test('QR code : matrice inchangée, et texte trop long refusé', () => {
  const m = matrice('otpauth://totp/Essai:admin?secret=JBSWY3DPEHPK3PXP&issuer=Essai');
  assert.equal(createHash('sha256').update(JSON.stringify(m)).digest('hex'), '2f2cd2181a5e52d09a94c7d5abde15bb5c9dcfa18cb2e42f173a3d32a7e53db3');
  assert.throws(() => matrice('x'.repeat(700)), /trop long/);
});
