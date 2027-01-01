// La console lit les sondes au collecteur : jeton de lecture dédié, découverte écartée.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { RACINE, portLibre, attendre } from './outils.js';
import { lireSondes } from '../lib/sondes-lecture.js';

test('lecture des sondes : jeton dédié, sans découverte, sans identifiant', async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lec-'));
  const port = await portLibre();
  const fichier = path.join(dir, 'c.json');
  fs.writeFileSync(fichier, JSON.stringify({ port, host: '127.0.0.1', https: { enabled: false }, token: 'jeton-ingestion-essai',
    tokenLecture: 'jeton-de-lecture-essai', admin: { user: 'a', password: 'mot-de-passe', path: '/_s' }, dataDir: dir }));
  const p = spawn(process.execPath, [path.join(RACINE, 'collecteur.js')], { env: { ...process.env, COLLECTEUR_CONFIG: fichier, COLLECTEUR_DATA: dir } });
  t.after(() => p.kill());
  const url = `http://127.0.0.1:${port}`;
  await attendre(async () => (await fetch(url + '/healthz')).ok);
  for (const portal of ['sonde:ssh', 'sonde:nbtns', 'owa']) {
    const r = await fetch(url + '/api/ingest', { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Collecteur-Token': 'jeton-ingestion-essai', 'X-Instance': 'lan' },
      body: JSON.stringify({ id: portal, ts: new Date().toISOString(), ip: '10.0.0.1', portal, username: 'x' }) });
    assert.ok(r.ok);
  }
  const bon = await lireSondes({ url, token: 'jeton-de-lecture-essai' });
  assert.deepEqual(bon.sondes.map((s) => s.portal), ['sonde:ssh']);
  assert.ok(!('username' in bon.sondes[0]));
  assert.match((await lireSondes({ url, token: 'jeton-ingestion-essai' })).erreur, /404/);
  assert.equal((await lireSondes({ url: 'http://exemple.invalid', token: 'x' })).erreur, 'non configuré');
});

test('lecture par le relais : son jeton est exigé, le jeton de lecture reste chez lui', async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'rel-'));
  const amont = (await import('node:http')).createServer((req, res) => {
    const ok = req.headers['x-collecteur-lecture'] === 'jeton-de-lecture-essai';
    res.writeHead(ok ? 200 : 404); res.end(JSON.stringify({ sondes: ok ? [{ portal: 'sonde:ssh' }] : [] }));
  });
  await new Promise((r) => amont.listen(0, '127.0.0.1', r));
  const port = await portLibre();
  const fichier = path.join(dir, 'config.json');
  fs.writeFileSync(fichier, JSON.stringify({ port, host: '127.0.0.1', brokerToken: 'jeton-du-relais-essai', apm: { url: 'http://127.0.0.1:1' },
    logFile: path.join(dir, 'j.log'), collecteur: { url: `http://127.0.0.1:${amont.address().port}`, tokenLecture: 'jeton-de-lecture-essai' } }));
  const p = spawn(process.execPath, [path.join(RACINE, 'ad-broker', 'server.js')], { env: { ...process.env, BROKER_CONFIG: fichier } });
  t.after(() => { p.kill(); amont.close(); });
  const url = `http://127.0.0.1:${port}`;
  await attendre(async () => (await fetch(url + '/healthz')).ok);
  const cfg = { sondes: { relais: true }, adCheck: { brokerUrl: url, brokerToken: 'jeton-du-relais-essai' } };
  const { reglageSondes } = await import('../lib/sondes-lecture.js');
  assert.equal((await lireSondes(reglageSondes(cfg))).sondes[0].portal, 'sonde:ssh');
  assert.match((await lireSondes({ ...reglageSondes(cfg), token: 'faux' })).erreur, /401/);
});
