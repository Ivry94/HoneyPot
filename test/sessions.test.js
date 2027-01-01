import test from 'node:test';
import assert from 'node:assert/strict';
import { grouperSessions } from '../lib/sessions.js';

// Petit jeu de tentatives couvrant tous les cas demandés.
const ex = [
  // IP 1.1.1.1 : deux sessions séparées par une longue inactivité (brute-force le matin).
  // Matin 10:00 → 10:20, même identifiant « admin », beaucoup de tentatives (12) → bruteforce.
  ...Array.from({ length: 12 }, (_, i) => ({
    ts: `2027-01-01T10:${String(i * 1).padStart(2, '0')}:00Z`,
    ip: '1.1.1.1', username: 'admin', email: 'admin@ville.fr', portal: 'owa',
    password: 'pass' + i, risk: { score: 40 + i, level: i > 8 ? 'critique' : 'élevé' },
    geo: { country: 'RU' },
  })),
  // Après-midi 16:00 : même IP, nouvelle session (écart > 30 min).
  { ts: '2027-01-01T16:00:00Z', ip: '1.1.1.1', username: 'admin', portal: 'owa', password: 'x', risk: { score: 20, level: 'modéré' } },

  // IP 2.2.2.2 : pulvérisation — 15 identifiants distincts, un seul mot de passe « Hiver2027! ».
  ...Array.from({ length: 15 }, (_, i) => ({
    ts: `2027-01-01T12:${String(i).padStart(2, '0')}:00Z`,
    ip: '2.2.2.2', username: 'agent' + i, portal: 'vpn',
    password: 'Hiver2027!', risk: { score: 30, level: 'modéré' },
  })),

  // IP 3.3.3.3 : compte compromis (adValid === true).
  { ts: '2027-01-01T09:00:00Z', ip: '3.3.3.3', username: 'dsi', password: 'Secret123', adValid: true, risk: { score: 90, level: 'critique' } },

  // IP 4.4.4.4 : canari rejoué.
  { ts: '2027-01-01T08:00:00Z', ip: '4.4.4.4', username: 'piege', canary: { id: 'k' }, risk: { score: 60, level: 'élevé' } },
];

test('découpage par inactivité : une IP peut produire plusieurs sessions', () => {
  const s = grouperSessions(ex);
  const pour111 = s.filter((e) => e.ip === '1.1.1.1');
  assert.equal(pour111.length, 2); // matin + après-midi
  const matin = pour111.find((e) => e.nb === 12);
  assert.ok(matin, 'la session du matin a 12 tentatives');
});

test('brute-force : beaucoup de tentatives sur un seul identifiant', () => {
  const s = grouperSessions(ex);
  const matin = s.find((e) => e.ip === '1.1.1.1' && e.nb === 12);
  assert.equal(matin.bruteforce, true);
  assert.equal(matin.pulverisation, false);
  assert.deepEqual(matin.identifiants, ['admin']); // dédupliqué
  assert.equal(matin.portails.length, 1);
  assert.equal(matin.motsDePasseDistincts, 12); // 12 mots de passe distincts comptés
  assert.equal(typeof matin.motsDePasseDistincts, 'number');
  assert.equal(matin.niveau, 'critique'); // niveau le plus élevé de la session
  assert.equal(matin.pays, 'RU');
});

test('pulvérisation : beaucoup d’identifiants, peu de mots de passe', () => {
  const s = grouperSessions(ex);
  const spray = s.find((e) => e.ip === '2.2.2.2');
  assert.equal(spray.pulverisation, true);
  assert.equal(spray.bruteforce, false);
  assert.equal(spray.identifiants.length, 15);
  assert.equal(spray.motsDePasseDistincts, 1);
});

test('compte compromis et canari détectés', () => {
  const s = grouperSessions(ex);
  assert.equal(s.find((e) => e.ip === '3.3.3.3').compromis, true);
  assert.equal(s.find((e) => e.ip === '4.4.4.4').canari, true);
});

test('tri par gravité : compromis en premier, puis canari', () => {
  const s = grouperSessions(ex);
  assert.equal(s[0].ip, '3.3.3.3'); // compromis d'abord
  assert.equal(s[0].compromis, true);
  const iCanari = s.findIndex((e) => e.canari === true);
  const iCompromis = s.findIndex((e) => e.compromis === true);
  assert.ok(iCompromis < iCanari); // compromis avant canari
});

test('aucun mot de passe en clair dans la sortie JSON', () => {
  const s = grouperSessions(ex);
  const json = JSON.stringify(s);
  assert.ok(!json.includes('Secret123'));
  assert.ok(!json.includes('Hiver2027!'));
  assert.ok(!json.includes('pass0'));
  // motsDePasseDistincts reste un nombre partout
  for (const e of s) assert.equal(typeof e.motsDePasseDistincts, 'number');
});

test('tableau vide et champs manquants ne lèvent pas', () => {
  assert.deepEqual(grouperSessions([]), []);
  assert.deepEqual(grouperSessions(null), []);
  const s = grouperSessions([{ ip: '5.5.5.5' }, { ts: 'rien', ip: '5.5.5.5' }, {}]);
  assert.equal(s.length, 1);
  assert.equal(s[0].nb, 2);
  assert.equal(s[0].motsDePasseDistincts, 0);
  assert.deepEqual(s[0].identifiants, []);
});

test('délai d’inactivité personnalisable', () => {
  const deux = [
    { ts: '2027-01-01T10:00:00Z', ip: '7.7.7.7', risk: { score: 10 } },
    { ts: '2027-01-01T10:10:00Z', ip: '7.7.7.7', risk: { score: 10 } },
  ];
  assert.equal(grouperSessions(deux).length, 1); // 10 min < 30 min défaut → une session
  assert.equal(grouperSessions(deux, { inactiviteMs: 5 * 60 * 1000 }).length, 2); // seuil 5 min → deux sessions
});
