import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { honeypot, annuaire, relais, attendre, ADMIN } from './outils.js';

const SECRET = 'Tres-Secret-42!';

test('mot de passe : jamais écrit en clair par défaut, ni dans les journaux', async (t) => {
  const h = await honeypot(t);
  const r = await h.saisir('pmartin', SECRET);
  assert.equal(r.status, 302);
  const [a] = await h.tentatives();
  assert.equal(a.password, null);
  assert.equal(a.passwordLen, SECRET.length);
  assert.match(a.passwordHash, /^[0-9a-f]{8}$/);
  await attendre(() => h.fichier().includes('"reputation":{'), 20000); // après enrichissement
  assert.ok(!h.fichier().includes(SECRET));
  assert.ok(!h.sortie.texte.includes(SECRET));
});

test('conservation en clair demandée : réservée aux administrateurs', async (t) => {
  const h = await honeypot(t, (c) => { c.capture.storePlaintextPassword = true; });
  await h.saisir('=cmd|calc', SECRET);
  assert.equal((await h.tentatives())[0].password, SECRET);
  const json = { 'content-type': 'application/json' };
  await h.admin('/api/users', { method: 'POST', headers: json, body: JSON.stringify({ login: 'lecteur', password: 'abc', role: 'read' }) });
  const lecteur = { authorization: 'Basic ' + Buffer.from('lecteur:abc').toString('base64') };
  for (const c of ['/api/attempts', '/api/exec', '/api/export.csv']) {
    const r = await fetch(h.console + c, { headers: lecteur });
    assert.equal(r.status, 200, c);
    const texte = await r.text();
    assert.ok(!texte.includes(SECRET), c);
    assert.ok(texte.includes(SECRET.slice(0, 2) + '••••••'), c + ' : vue tronquée');
  }
  assert.equal((await fetch(h.console + '/api/test-mail', { headers: lecteur })).status, 403);
  const csv = await (await h.admin('/api/export.csv')).text();
  assert.ok(csv.includes(SECRET) && csv.includes(";'=cmd|calc;"), 'formule neutralisée');
});

test('repasser à « non conservé » efface les mots de passe déjà enregistrés', async (t) => {
  const h = await honeypot(t, () => {}, (dir) => fs.writeFileSync(path.join(dir, 'attempts.jsonl'),
    JSON.stringify({ id: '1', ts: new Date().toISOString(), password: SECRET, passwordLen: 15 }) + '\n'));
  assert.ok(!h.fichier().includes(SECRET));
  assert.equal((await h.tentatives()).length, 1);
});

test('console : absente du port leurre, en-têtes, CSRF, essais limités', async (t) => {
  const h = await honeypot(t);
  const surLeurre = await fetch(h.url + '/_secret/', { headers: { authorization: ADMIN } });
  assert.equal(surLeurre.status, 404);
  const surVpn = await fetch(h.vpn + '/_secret/api/attempts', { headers: { authorization: ADMIN } });
  assert.match(await surVpn.text(), /<form/); // page de connexion du leurre, pas la console
  const page = await h.admin('/detail');
  assert.equal(page.headers.get('x-frame-options'), 'DENY');
  assert.match(page.headers.get('content-security-policy'), /frame-ancestors 'none'/);
  const corps = JSON.stringify({ login: 'intrus', password: 'x', role: 'admin' });
  for (const headers of [{ origin: 'https://pirate.test' }, { origin: 'null' }]) {
    assert.equal((await h.admin('/api/users', { method: 'POST', body: corps, headers })).status, 403);
  }
  assert.equal((await h.admin('/api/users', { method: 'POST', body: corps, headers: { origin: new URL(h.console).origin } })).status, 200);
  const faux = { authorization: 'Basic ' + Buffer.from('admin:faux').toString('base64') };
  const codes = [];
  for (let i = 0; i < 11; i++) codes.push((await fetch(h.console + '/', { headers: faux })).status);
  assert.deepEqual(codes, [...Array(10).fill(401), 429]);
  assert.equal((await h.admin('/')).status, 429);
});

test('console : sans admin.port elle reste sur le port du leurre (compatibilité)', async (t) => {
  const h = await honeypot(t, (c) => { delete c.admin.port; });
  assert.equal((await h.admin('/api/me')).status, 200);
});

test('console : le mot de passe du modèle est refusé', async (t) => {
  const h = await honeypot(t, (c) => { c.admin.password = 'CHANGE-MOI-vraiment'; });
  const r = await fetch(h.console + '/', { headers: { authorization: 'Basic ' + Buffer.from('admin:CHANGE-MOI-vraiment').toString('base64') } });
  assert.equal(r.status, 401);
});

test('envoi massif : débit plafonné, champs tronqués, canari jamais masqué', async (t) => {
  const h = await honeypot(t, (c) => { c.capture.maxPerIpPerMinute = 5; });
  await h.admin('/api/canaries', { method: 'POST', body: JSON.stringify({ username: 'piege', password: 'Piege-Long-1234' }) });
  for (let i = 0; i < 12; i++) assert.equal((await h.saisir('u'.repeat(5000), SECRET)).status, 302);
  await h.saisir('piege', 'Piege-Long-1234');
  const l = await h.tentatives();
  assert.equal(l.length, 6);
  assert.ok(l.every((a) => a.username.length <= 256));
  assert.equal(l[0].canary.kind, 'couple');
});

test('saisies malformées : capturées, sans erreur ni ligne de journal forgée', async (t) => {
  const h = await honeypot(t);
  const r = await fetch(h.url + '/owa/auth.owa', { method: 'POST', redirect: 'manual', body: 'username=%zz&password=a&seul' });
  assert.equal(r.status, 302);
  await h.saisir('x\n[capture] FAUX', 'a');
  assert.ok(!/^\[capture\] FAUX/m.test(h.sortie.texte));
  await fetch(h.url + '/owa/auth.owa', { method: 'POST', redirect: 'manual', body: 'a'.repeat(200000) }).catch(() => {});
  assert.equal((await fetch(h.url + '/owa/healthcheck.htm')).status, 200);
});

test('X-Forwarded-For : la valeur falsifiée n\'est pas retenue', async (t) => {
  const h = await honeypot(t, (c) => { c.capture.trustedProxy = '127.0.0.1'; });
  await h.saisir('a', 'b', { 'x-forwarded-for': '6.6.6.6, 203.0.113.9' });
  assert.equal((await h.tentatives())[0].ip, '203.0.113.9');
});

test('habillage neutre : aucune marque, erreur affichée après saisie, sur les trois leurres', async (t) => {
  const h = await honeypot(t, (c) => { c.portals.mail.theme = 'neutre'; c.portals.vpn.theme = 'neutre'; });
  for (const u of [h.url + '/', h.vpn + '/', h.url + '/acces-distant/']) {
    const r = await fetch(u); const page = await r.text();
    assert.ok(page.includes('Mon organisation'), u);
    assert.ok(!/outlook|microsoft|sophos/i.test(page), u);
    assert.ok(!/IIS/.test(r.headers.get('server') || ''), u);
  }
  assert.equal((await fetch(h.url + '/favicon.ico')).status, 404);
  const r = await fetch(h.vpn + '/remote/logincheck', { method: 'POST', body: new URLSearchParams({ username: 'a', password: 'b' }) });
  assert.ok((await r.text()).includes('class="err" role="alert" style="display:block"'));
  assert.equal((await h.tentatives())[0].portal, 'vpn-ssl');
});

test('habillages existants : inchangés sans réglage « theme »', { skip: !fs.existsSync(new URL('../views/habillages/vpn/sophos/portail.html', import.meta.url)) }, async (t) => {
  const h = await honeypot(t, (c) => { delete c.portals.mail; delete c.portals.vpn.theme; });
  const r = await fetch(h.url + '/');
  assert.equal(r.headers.get('server'), 'Microsoft-IIS/10.0');
  assert.ok((await r.text()).includes('value="https://owa.essai.invalid/owa/"'));
  assert.ok((await (await fetch(h.vpn + '/')).text()).includes('SOPHOS'));
});

test('chaîne complète avec annuaire : un mot de passe faux ne désactive jamais, un bon une seule fois', async (t) => {
  const a = await annuaire(t);
  const r = await relais(t, a, (c) => { Object.assign(c.disable, { enabled: true, dryRun: false, excludeAccounts: ['admin.exclu'] }); });
  const h = await honeypot(t, (c) => {
    Object.assign(c.adCheck, { enabled: true, validate: true, autoDisable: true, brokerUrl: r.url, brokerToken: 'jeton-d-essai', autoDisableExclude: 'local.exclu' });
  });
  const fini = (n) => attendre(async () => { const l = await h.tentatives(); return l.length === n && l.every((x) => x.adAuth) && l; }, 30000);
  await h.saisir('pmartin', 'Mauvais-mot-de-passe1');
  await fini(1);
  assert.deepEqual(a.vus.desactives, []);               // un identifiant seul ne suffit jamais
  await h.saisir('pmartin', 'Bon-mot-de-passe1');
  await attendre(() => a.vus.desactives.length === 1, 30000);
  for (const u of ['admin.exclu', 'local.exclu']) await h.saisir(u, 'Bon-mot-de-passe1');
  const l = await fini(4);
  assert.deepEqual(a.vus.desactives, ['pmartin']);
  assert.equal(l.filter((x) => x.adValid).length, 3);
  assert.ok(!h.fichier().includes('Bon-mot-de-passe1'));
});
