// Tests du collecteur central : ingestion authentifiée, mot de passe jamais conservé, vue consolidée,
// console protégée. On lance collecteur.js sur un port libre, en HTTP local, dossier temporaire.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { RACINE, portLibre, attendre } from './outils.js';
import { pousserCapture } from '../lib/collecteur-client.js';

const TOKEN = 'jeton-de-collecte-d-essai';
const ADMIN = 'Basic ' + Buffer.from('admin:mot-de-passe-d-essai').toString('base64');

async function collecteur(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'col-'));
  const port = await portLibre();
  const cfg = {
    port, host: '127.0.0.1',
    https: { enabled: false },
    token: TOKEN,
    admin: { user: 'admin', password: 'mot-de-passe-d-essai', path: '/_secret', titre: 'Essai' },
    dataDir: dir,
    instances: [{ id: 'dmz', nom: 'Honeypot DMZ' }, { id: 'interne', nom: 'Honeypot interne' }],
  };
  const fichier = path.join(dir, 'collecteur.config.json');
  fs.writeFileSync(fichier, JSON.stringify(cfg));
  const p = spawn(process.execPath, [path.join(RACINE, 'collecteur.js')], {
    env: { ...process.env, COLLECTEUR_CONFIG: fichier, COLLECTEUR_DATA: dir },
  });
  let sortie = '';
  for (const f of [p.stdout, p.stderr]) f.on('data', (d) => { sortie += d; });
  t.after(() => p.kill());
  const url = `http://127.0.0.1:${port}`;
  await attendre(async () => (await fetch(url + '/healthz')).ok);
  return {
    dir, url, port, sortie: () => sortie,
    ingest: (corps, headers = {}) => fetch(url + '/api/ingest', {
      method: 'POST', headers: { 'Content-Type': 'application/json', ...headers }, body: JSON.stringify(corps),
    }),
    apercu: async () => (await fetch(url + '/_secret/api/apercu', { headers: { authorization: ADMIN } })).json(),
    captures: async (q = '') => (await fetch(url + '/_secret/api/captures' + q, { headers: { authorization: ADMIN } })).json(),
  };
}

const cfgClient = (url, instance) => ({ enabled: true, url, token: TOKEN, instance });

test('ingestion refusée sans le bon jeton', async (t) => {
  const c = await collecteur(t);
  const sans = await c.ingest({ id: 'a', ip: '1.2.3.4' });
  assert.equal(sans.status, 401);
  const mauvais = await c.ingest({ id: 'a', ip: '1.2.3.4' }, { 'X-Collecteur-Token': 'faux', 'X-Instance': 'dmz' });
  assert.equal(mauvais.status, 401);
  // Rien n'a été stocké.
  const ap = await c.apercu();
  assert.equal(ap.total, 0);
});

test('une capture avec mot de passe est acceptée mais le mot de passe n’est ni stocké ni renvoyé', async (t) => {
  const c = await collecteur(t);
  const r = await c.ingest(
    { id: 'p1', ts: new Date().toISOString(), ip: '9.9.9.9', username: 'jdoe', password: 'Secret123!', passwordLen: 10, geo: { country: 'RU' } },
    { 'X-Collecteur-Token': TOKEN, 'X-Instance': 'dmz' },
  );
  assert.ok(r.status >= 200 && r.status < 300, 'capture acceptée');

  // Ni dans la réponse, ni dans le fichier de stockage, ni dans l'API captures.
  const brut = fs.readFileSync(path.join(c.dir, 'instances', 'dmz.jsonl'), 'utf8');
  assert.ok(!/Secret123/.test(brut), 'le mot de passe n’apparaît pas sur le disque');
  assert.ok(/"passwordLen":10/.test(brut), 'les champs non sensibles sont conservés');

  const caps = (await c.captures()).captures;
  assert.equal(caps.length, 1);
  assert.equal(caps[0].password, undefined, 'aucun mot de passe renvoyé');
  assert.equal(caps[0].passwordLen, 10);
  assert.equal(caps[0].instance, 'dmz');
});

test('pousserCapture depuis deux instances alimente la vue consolidée', async (t) => {
  const c = await collecteur(t);
  const base = { ts: new Date().toISOString() };
  assert.deepEqual(
    (await pousserCapture(cfgClient(c.url, 'dmz'), { ...base, id: 'd1', ip: '1.1.1.1', username: 'a', geo: { country: 'FR' }, password: 'nope' })).envoye, true,
  );
  await pousserCapture(cfgClient(c.url, 'dmz'), { ...base, id: 'd2', ip: '1.1.1.1', username: 'b', geo: { country: 'FR' }, adValid: true });
  await pousserCapture(cfgClient(c.url, 'interne'), { ...base, id: 'i1', ip: '2.2.2.2', username: 'c', geo: { country: 'CN' }, canary: { kind: 'user' } });

  const ap = await c.apercu();
  assert.equal(ap.total, 3);
  assert.equal(ap.comptesCompromis, 1);
  assert.equal(ap.canaris, 1);
  const parInstance = Object.fromEntries(ap.parInstance.map((e) => [e.valeur, e.nb]));
  assert.equal(parInstance.dmz, 2);
  assert.equal(parInstance.interne, 1);
  // Le mot de passe poussé (« nope ») n'a pas été transmis par le client ni stocké.
  const brut = fs.readFileSync(path.join(c.dir, 'instances', 'dmz.jsonl'), 'utf8');
  assert.ok(!/nope/.test(brut));

  // Top pays et top IP présents.
  const pays = Object.fromEntries(ap.parPays.map((e) => [e.valeur, e.nb]));
  assert.equal(pays.FR, 2);
  assert.equal(pays.CN, 1);
  assert.equal(ap.topIp[0].valeur, '1.1.1.1');

  // Filtrage par instance.
  const interne = (await c.captures('?instance=interne')).captures;
  assert.equal(interne.length, 1);
  assert.equal(interne[0].id, 'i1');
});

test('la console exige l’authentification', async (t) => {
  const c = await collecteur(t);
  const page = await fetch(c.url + '/_secret/');
  assert.equal(page.status, 401);
  assert.match(page.headers.get('www-authenticate') || '', /Basic/);
  assert.equal(page.headers.get('x-robots-tag'), 'noindex, nofollow, noarchive, nosnippet');

  const api = await fetch(c.url + '/_secret/api/apercu');
  assert.equal(api.status, 401);

  const ok = await fetch(c.url + '/_secret/', { headers: { authorization: ADMIN } });
  assert.equal(ok.status, 200);
  assert.match(ok.headers.get('content-type') || '', /text\/html/);
});
