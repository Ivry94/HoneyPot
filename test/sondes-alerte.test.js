// Alerte courriel des sondes : historique ignoré, envoi groupé, pas de redite, réessai après échec.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { veilleSondes, messageSondes } from '../lib/sondes-alerte.js';

const sonde = (ts, ip = '10.0.0.5', portal = 'sonde:ssh') => ({ ts, ip, portal, ua: 'tcp/22' });

test('veille des sondes', async () => {
  const fichier = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'sa-')), 'v.json');
  let heure = Date.parse('2027-01-01T10:00:00Z'), sondes = [sonde('2027-01-01T09:00:00Z')], panne = false;
  const envois = [];
  const passage = veilleSondes({ fichier, maintenant: () => heure, lire: async () => ({ sondes }),
    envoyer: async (m) => { if (panne) throw new Error('smtp'); envois.push(m); } });
  assert.equal(await passage(), 0); // historique
  sondes = [sonde('2027-01-01T10:01:00Z'), sonde('2027-01-01T10:01:01Z', '10.0.0.6'), ...sondes];
  panne = true;
  await assert.rejects(passage());
  panne = false;
  assert.equal(await passage(), 2); // réessayé, un seul courriel
  assert.equal(envois.length, 1);
  assert.match(envois[0].subject, /2 adresses/);
  sondes = [sonde('2027-01-01T10:05:00Z'), ...sondes];
  assert.equal(await passage(), 0); // même source, même service : pas de redite
  heure += 7 * 3600000;
  sondes = [sonde('2027-01-01T17:00:00Z'), ...sondes];
  assert.equal(await passage(), 1);
  assert.ok(!fs.readFileSync(fichier, 'utf8').includes('10.0.0'));
  assert.ok(!messageSondes([{ ...sonde('2027-01-01T10:00:00Z'), ua: '<img>' }]).html.includes('<img>'));
});
