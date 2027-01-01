import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { adresseClient, creerListe } from '../lib/clientip.js';
import { Debit, MapBornee } from '../lib/limites.js';
import { Store } from '../lib/store.js';

test('adresse source : une valeur ajoutée par le visiteur est ignorée', () => {
  const r = creerListe('10.77.');
  assert.equal(adresseClient('::ffff:10.77.0.1', '6.6.6.6, 203.0.113.9', r), '203.0.113.9');
  assert.equal(adresseClient('10.77.0.1', '6.6.6.6, 203.0.113.9, 10.77.0.2', r), '203.0.113.9');
  assert.equal(adresseClient('203.0.113.9', '6.6.6.6', r), '203.0.113.9');
  assert.equal(adresseClient('10.77.0.1', '203.0.113.9:4242', r), '203.0.113.9');
  assert.equal(adresseClient('10.77.0.1', '<script>', r), '10.77.0.1');
});
test('adresse source : sans relais déclaré, seul un pair privé est cru', () => {
  const r = creerListe('');
  assert.equal(adresseClient('198.51.100.1', '6.6.6.6', r), '198.51.100.1');
  assert.equal(adresseClient('172.18.0.1', '6.6.6.6, 203.0.113.9', r), '203.0.113.9');
});
test('relais : une adresse ne couvre pas ses voisines', () => {
  assert.equal(creerListe('10.0.0.1').contient('10.0.0.10'), false);
  assert.equal(creerListe('10.7').contient('10.70.0.1'), false);
  assert.equal(creerListe('10.0.0.0/24').contient('10.0.0.200'), true);
});
test('débit et caches bornés', () => {
  const d = new Debit(2, 60000);
  assert.deepEqual([d.prendre('a'), d.prendre('a'), d.prendre('a'), d.prendre('b')], [true, true, false, true]);
  const m = new MapBornee(2); m.set(1, 1).set(2, 2).set(3, 3);
  assert.deepEqual([...m.keys()], [2, 3]);
});
test('stockage : plafond, preuves gardées, expiration', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'st-'));
  const ts = (j) => new Date(Date.now() - j * 86400000).toISOString();
  const s = new Store(dir, { maxAttempts: 2, retentionDays: 90, passwordRetentionDays: 7 });
  s.add({ id: 'canari', ts: ts(1), canary: { kind: 'couple' } });
  s.add({ id: 'a', ts: ts(1) }); s.add({ id: 'b', ts: ts(1) });
  assert.deepEqual(s.all().map((a) => a.id), ['canari', 'b']);
  s.flush();
  const r = new Store(dir, { maxAttempts: 10, retentionDays: 90, passwordRetentionDays: 7 });
  r.add({ id: 'vieux', ts: ts(100), password: 'x' });
  r.add({ id: 'moyen', ts: ts(10), password: 'secret-moyen' });
  r.add({ id: 'neuf', ts: ts(1), password: 'secret-neuf' });
  assert.deepEqual(r.purge(), { tentatives: 1, motsDePasse: 1 });
  const f = fs.readFileSync(r.file, 'utf8');
  assert.ok(!f.includes('secret-moyen') && f.includes('secret-neuf') && !f.includes('vieux'));
});
