import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { construireResume, resumeDu } from '../lib/resume.js';
import { honeypot } from './outils.js';

test('résumé : sept jours, alertes non traitées, aucun mot de passe', () => {
  const maintenant = Date.parse('2027-01-11T09:00:00Z');
  const t = [
    { ts: '2027-01-10T10:00:00Z', ip: '1.1.1.1', email: 'a@ville.invalid', password: 'Secret-Essai-1', adValid: true },
    { ts: '2027-01-09T10:00:00Z', ip: '1.1.1.1', email: '<b>@ailleurs.invalid', adValid: true, traite: { par: 'x' } },
    { ts: '2026-12-01T10:00:00Z', ip: '2.2.2.2', email: 'b@ville.invalid' },
  ];
  const r = construireResume(t, { estInterne: (e) => e.endsWith('@ville.invalid'), urgent: (a) => a.adValid === true, maintenant });
  assert.match(r.subject, /2 tentative\(s\), 1 alerte/);
  assert.ok(r.html.includes('a@ville.invalid') && !r.html.includes('Secret-Essai-1') && !r.html.includes('<b>@'));
});

test('résumé : le lundi matin, une seule fois', () => {
  const memoire = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'hp-resume-')), 'r.json');
  const lundi = new Date(2027, 0, 11, 9).getTime();
  assert.equal(resumeDu(true, memoire, lundi), true);
  assert.equal(resumeDu(false, memoire, lundi), false);
  assert.equal(resumeDu(true, memoire, new Date(2027, 0, 11, 6).getTime()), false);
  assert.equal(resumeDu(true, memoire, new Date(2027, 0, 12, 9).getTime()), false);
  fs.writeFileSync(memoire, JSON.stringify({ le: lundi }));
  assert.equal(resumeDu(true, memoire, lundi + 3600e3), false);
});

test('synthèse : état des leurres, et alerte traitée gardée sur le serveur', async (t) => {
  const h = await honeypot(t);
  await fetch(`${h.url}/owa/auth.owa`, { method: 'POST', redirect: 'manual', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: 'username=essai&password=Essai-12345' });
  const lire = async (c) => (await h.admin(c)).json();
  const { etat } = await lire('/api/exec');
  assert.equal(etat.leurres[0].jour, 1);
  assert.deepEqual(etat.services.map((s) => s.etat), ['inactif', 'inactif']);
  const id = (await lire('/api/attempts')).attempts[0].id;
  const marquer = (corps) => h.admin('/api/attempts/traiter', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(corps) });
  assert.equal((await marquer({})).status, 400);
  assert.equal((await marquer({ ids: [id] })).status, 200);
  assert.equal((await lire('/api/attempts')).attempts[0].traite.par, 'admin');
  await marquer({ ids: [id], traite: false });
  assert.equal((await lire('/api/attempts')).attempts[0].traite, null);
});
