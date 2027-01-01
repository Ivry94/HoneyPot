import test from 'node:test';
import assert from 'node:assert/strict';
import dgram from 'node:dgram';
import { iocs, blocklistTexte, iocCsv, stixBundle, ligneCef, envoyerSyslog } from '../lib/diffusion.js';
import { honeypot } from './outils.js';

const ex = [
  { ts: '2027-01-01T10:00:00Z', ip: '1.2.3.4', risk: { score: 80, level: 'critique' }, geo: { country: 'RU' }, username: 'a' },
  { ts: '2027-01-01T11:00:00Z', ip: '1.2.3.4', risk: { score: 50, level: 'élevé' } },
  { ts: '2027-01-01T12:00:00Z', ip: '9.9.9.9', risk: { score: 10, level: 'faible' } },
  { ts: '2027-01-01T13:00:00Z', ip: '5.5.5.5', risk: { score: 5 }, canary: { id: 'k' } },
  { ts: '2027-01-01T14:00:00Z', ip: '6.6.6.6', risk: { score: 0 }, adValid: true },
];

test('iocs : retient score≥seuil, canari et compte compromis ; agrège par IP', () => {
  const r = iocs(ex, { seuil: 45 });
  assert.deepEqual(r.map((e) => e.ip), ['1.2.3.4', '5.5.5.5', '6.6.6.6']); // 9.9.9.9 écarté
  const un = r.find((e) => e.ip === '1.2.3.4');
  assert.equal(un.nb, 2); assert.equal(un.scoreMax, 80); assert.equal(un.pays, 'RU');
  assert.equal(r.find((e) => e.ip === '5.5.5.5').canari, true);
  assert.equal(r.find((e) => e.ip === '6.6.6.6').compromis, true);
});

test('blocklist : une IP par ligne, commentaires #, pas de mot de passe', () => {
  const txt = blocklistTexte(ex, { seuil: 45, org: 'Ville' });
  const lignes = txt.trim().split('\n');
  assert.ok(lignes[0].startsWith('#'));
  const ips = lignes.filter((l) => !l.startsWith('#'));
  assert.deepEqual(ips, ['1.2.3.4', '5.5.5.5', '6.6.6.6']);
});

test('CSV et STIX : indicateurs d’IP, bundle STIX valide', () => {
  assert.match(iocCsv(ex, { seuil: 45 }), /1\.2\.3\.4;.*;RU/);
  const b = JSON.parse(stixBundle(ex, { seuil: 45, org: 'Ville' }));
  assert.equal(b.type, 'bundle');
  const ind = b.objects.filter((o) => o.type === 'indicator');
  assert.equal(ind.length, 3);
  assert.match(ind[0].pattern, /ipv4-addr:value = '1\.2\.3\.4'/);
  assert.ok(b.objects.some((o) => o.type === 'identity'));
});

test('CEF : échappe les séparateurs, porte le score, jamais le mot de passe', () => {
  const l = ligneCef({ ts: '2027-01-01T10:00:00Z', ip: '1.2.3.4', username: 'a|b', password: 'Secret1', risk: { score: 80, level: 'critique' }, adValid: true }, { version: '1.10.0', org: 'Ivry' });
  assert.ok(l.startsWith('CEF:0|Ivry|Honeypot|1.10.0|'));
  assert.match(l, /suser=a\|b/); // le « | » ne s'échappe pas dans l'extension CEF, seulement dans l'en-tête
  assert.match(l, /cn1=80/);
  assert.ok(!l.includes('Secret1'));
});

test('syslog UDP : la trame part vers le collecteur', async () => {
  const srv = dgram.createSocket('udp4');
  const recu = new Promise((ok) => srv.on('message', (m) => ok(m.toString())));
  await new Promise((ok) => srv.bind(0, '127.0.0.1', ok));
  const { port } = srv.address();
  assert.equal(await envoyerSyslog({ enabled: true, host: '127.0.0.1', port, proto: 'udp' }, 'CEF:0|x|y|1|a|b|5|src=1.1.1.1'), true);
  assert.match(await recu, /^<\d+>1 .* CEF:0\|x\|y/);
  srv.close();
  assert.equal(await envoyerSyslog({ enabled: false }, 'rien'), false);
});

test('blocklist servie seulement avec le bon jeton ; export IOC réservé à l’admin', async (t) => {
  const h = await honeypot(t, (c) => { c.diffusion = { blocklist: { enabled: true, seuil: 0, token: 'jeton-d-essai-123' }, siem: { enabled: false } }; });
  await fetch(`${h.url}/owa/auth.owa`, { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: 'username=x&password=y' });
  const base = h.console;
  assert.equal((await fetch(base + '/blocklist.txt')).status, 404);                 // sans jeton
  assert.equal((await fetch(base + '/blocklist.txt?cle=faux')).status, 404);        // mauvais jeton
  const bon = await fetch(base + '/blocklist.txt?cle=jeton-d-essai-123');
  assert.equal(bon.status, 200);
  assert.match(await bon.text(), /# Honeypot/);
  assert.equal((await h.admin('/api/ioc.csv')).status, 200);
  assert.match((await h.admin('/api/ioc.stix')).headers.get('content-type'), /json/);
});
