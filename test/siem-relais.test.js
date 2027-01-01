// SIEM depuis le réseau interne : le relais ne transmet que des lignes CEF du honeypot.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import dgram from 'node:dgram';
import { spawn } from 'node:child_process';
import { RACINE, portLibre, attendre } from './outils.js';
import { versRelais } from '../lib/adcheck.js';
import { ligneCef, ligneCefSonde } from '../lib/diffusion.js';

test('relais et collecteur vers le SIEM', async (t) => {
  const siem = dgram.createSocket('udp4');
  const recus = [];
  siem.on('message', (m) => recus.push(m.toString()));
  await new Promise((r) => siem.bind(0, '127.0.0.1', r));
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'siem-'));
  const vers = { host: '127.0.0.1', port: siem.address().port, proto: 'udp' };
  const lancer = async (script, variable, cfg) => {
    const fichier = path.join(dir, script.replace(/\W/g, '_') + '.json');
    fs.writeFileSync(fichier, JSON.stringify(cfg));
    const p = spawn(process.execPath, [path.join(RACINE, script)], { env: { ...process.env, [variable]: fichier, COLLECTEUR_DATA: dir } });
    t.after(() => p.kill());
    await attendre(async () => (await fetch(`http://127.0.0.1:${cfg.port}/healthz`)).ok);
    return `http://127.0.0.1:${cfg.port}`;
  };
  t.after(() => siem.close());
  const relais = await lancer('ad-broker/server.js', 'BROKER_CONFIG', { port: await portLibre(), host: '127.0.0.1', brokerToken: 'jeton-du-relais-essai',
    apm: { url: 'http://127.0.0.1:1' }, logFile: path.join(dir, 'j.log'), siem: vers });
  const cfg = { brokerUrl: relais, brokerToken: 'jeton-du-relais-essai' };
  const bonne = ligneCef({ ts: '2027-01-01T10:00:00Z', ip: '203.0.113.7', username: 'x' }, { org: 'Ville | d’essai' });
  assert.equal((await versRelais(cfg, '/siem', { ligne: bonne })).json.envoye, true);
  for (const ligne of ['bonjour', bonne + '\nCEF:0|faux', 'CEF:0|x|Autre|1|a|b|1|']) assert.equal((await versRelais(cfg, '/siem', { ligne })).status, 400);
  assert.equal((await versRelais({ ...cfg, brokerToken: 'faux' }, '/siem', { ligne: bonne })).status, 401);

  const col = await lancer('collecteur.js', 'COLLECTEUR_CONFIG', { port: await portLibre(), host: '127.0.0.1', https: { enabled: false }, token: 'jeton-ingestion-essai',
    admin: { user: 'a', password: 'mot-de-passe', path: '/_s' }, dataDir: dir, siem: vers });
  for (const portal of ['sonde:nbtns', 'sonde:ssh']) {
    await fetch(col + '/api/ingest', { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Collecteur-Token': 'jeton-ingestion-essai', 'X-Instance': 'lan' },
      body: JSON.stringify({ id: portal, ts: new Date().toISOString(), ip: '10.0.0.9', portal }) });
  }
  await attendre(async () => recus.length >= 2);
  assert.equal(recus.length, 2); // la découverte n'est pas transmise
  assert.match(recus[1], /\|sonde\|.*src=10\.0\.0\.9 cs1Label=service cs1=ssh/);
  assert.ok(ligneCefSonde({ portal: 'sonde:ssh', ip: 'a=b' }).includes('src=a\\=b'));
});
