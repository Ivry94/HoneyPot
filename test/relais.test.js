import test from 'node:test';
import assert from 'node:assert/strict';
import { annuaire, relais } from './outils.js';

const BON = 'Bon-mot-de-passe1';
const actif = (c) => Object.assign(c.disable, { enabled: true, dryRun: false });

test('jeton du modèle et jeton faux refusés', async (t) => {
  const a = await annuaire(t);
  const r = await relais(t, a);
  assert.equal((await r.appel('/ad/lookup', { identifier: 'x' }, 'faux')).status, 401);
  const m = await relais(t, a, (c) => { c.brokerToken = 'REMPLACER_PAR_UN_SECRET_LONG_ALEATOIRE'; });
  assert.equal((await m.appel('/ad/lookup', { identifier: 'x' })).status, 401);
});

test('allowFrom : 127.0.0.10 n\'autorise pas 127.0.0.1, un préfixe si', async (t) => {
  const a = await annuaire(t);
  const non = await relais(t, a, (c) => { c.allowFrom = ['127.0.0.10']; });
  assert.equal((await non.appel('/ad/lookup', { identifier: 'x' })).status, 401);
  const oui = await relais(t, a, (c) => { c.allowFrom = ['127.0.0']; });
  assert.equal((await oui.appel('/ad/lookup', { identifier: 'x' })).status, 200);
});

test('verrouillage : des essais simultanés ne dépassent pas le plafond par compte', async (t) => {
  const a = await annuaire(t);
  const r = await relais(t, a);
  const l = await Promise.all(Array.from({ length: 10 }, (_, i) => r.appel('/ad/authenticate', { username: 'pmartin', password: 'faux' + i })));
  assert.equal(a.vus.auth.length, 2);
  assert.equal(l.filter((x) => x.skipped === 'account-rate-limited').length, 8);
  assert.equal((await r.appel('/ad/authenticate', { username: 'autre', password: BON })).valid, true);
});

test('désactivation : refusée sans mot de passe constaté valide par le relais', async (t) => {
  const a = await annuaire(t);
  const r = await relais(t, a, actif);
  assert.equal((await r.appel('/ad/disable', { username: 'pmartin' })).skipped, 'not-validated');
  await r.appel('/ad/authenticate', { username: 'pmartin', password: 'faux' });
  assert.equal((await r.appel('/ad/disable', { username: 'pmartin' })).skipped, 'not-validated');
  await r.appel('/ad/authenticate', { username: 'pmartin', password: BON });
  assert.equal((await r.appel('/ad/disable', { username: 'pmartin' })).disabled, true);
  assert.deepEqual(a.vus.desactives, ['pmartin']);
});

test('désactivation : éteinte ou en simulation, aucun compte touché', async (t) => {
  const a = await annuaire(t);
  for (const [enabled, cle, valeur] of [[false, 'skipped', 'feature-disabled'], [true, 'dryRun', true]]) {
    const r = await relais(t, a, (c) => { c.disable.enabled = enabled; });
    await r.appel('/ad/authenticate', { username: 'pmartin', password: BON });
    const d = await r.appel('/ad/disable', { username: 'pmartin' });
    assert.equal(d.disabled, false);
    assert.equal(d[cle], valeur);
  }
  assert.deepEqual(a.vus.desactives, []);
});

test('API qui répond 200 avec un refus : mot de passe non valide', async (t) => {
  const r = await relais(t, await annuaire(t, { echecEn200: true }));
  assert.equal((await r.appel('/ad/authenticate', { username: 'pmartin', password: 'faux' })).valid, false);
});

test('recherches plafonnées par minute', async (t) => {
  const r = await relais(t, await annuaire(t), (c) => { c.guards.maxLookupPerMinute = 2; });
  const s = [];
  for (let i = 0; i < 3; i++) s.push((await r.appel('/ad/lookup', { identifier: 'a' + i })).status);
  assert.deepEqual(s, [200, 200, 429]);
});
