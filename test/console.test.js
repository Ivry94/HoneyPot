import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { honeypot, RACINE } from './outils.js';
import { verifierPolitique } from '../lib/politique.js';
import { adresseRelaisAdmise } from '../lib/adcheck.js';

const J = { 'Content-Type': 'application/json' };
const regler = (h, o) => h.admin('/api/settings', { method: 'POST', headers: J, body: JSON.stringify(o) });
const journal = async (h) => (await (await h.admin('/api/journal')).json()).journal;

test('politique : longueur, types de caractères, identifiant et mots interdits', () => {
  const p = { enabled: true, minLength: 12, minCategories: 3, forbidUsername: true, forbiddenWords: 'mairie, été' };
  assert.equal(verifierPolitique({ ...p, enabled: false }, 'abc', 'x'), null);
  assert.equal(verifierPolitique(p, '', 'x'), null);
  assert.deepEqual(verifierPolitique(p, 'Trombone-42-violet', 'jdupont'), { conforme: true, manques: [] });
  assert.equal(verifierPolitique(p, 'court', 'jdupont').manques.length, 2);
  assert.match(verifierPolitique(p, 'Xx-DUPONT-2027-zz', 'VILLE\\jean.dupont').manques[0], /identifiant/);
  assert.match(verifierPolitique(p, 'Ete-a-la-plage-27', 'x').manques[0], /interdit/);
});

test('thèmes : changés depuis la console, sans redémarrage, et conservés', async (t) => {
  const h = await honeypot(t);
  const page = async () => (await fetch(h.url + '/owa/auth/logon.aspx')).text();
  assert.match(await page(), /Outlook/);
  assert.match(await (await fetch(h.vpn + '/')).text(), /Sophos/i);
  assert.equal((await regler(h, { mailTheme: 'neutre', vpnTheme: 'neutre' })).status, 200);
  assert.doesNotMatch(await page(), /Outlook|Microsoft/);
  assert.doesNotMatch(await (await fetch(h.vpn + '/remote/login')).text(), /Sophos/i);
  await regler(h, { mailTheme: 'inconnu' });
  const r = await (await h.admin('/api/settings')).json();
  assert.equal(r.settings.mailTheme, 'neutre');
  assert.ok(r.habillages.mail.some((t) => t.id === 'outlook')); assert.ok(r.habillages.vpn.some((t) => t.id === 'sophos'));
  assert.equal(JSON.parse(fs.readFileSync(path.join(h.dir, 'settings.json'), 'utf8')).vpnTheme, 'neutre');
  await regler(h, { mailTheme: 'outlook' }); assert.match(await page(), /Outlook/);
});

test('nom de la ville : changé depuis la console, échappé, affiché aussitôt', async (t) => {
  const h = await honeypot(t);
  await regler(h, { orgName: 'Ville <b>Essai</b>', mailTheme: 'neutre' });
  const page = await (await fetch(h.url + '/owa/auth/logon.aspx')).text();
  assert.match(page, /Ville &lt;b&gt;Essai/); assert.doesNotMatch(page, /Ville <b>/);
});

test('domaines : plusieurs, validés, utilisés aussitôt pour reconnaître les adresses internes', async (t) => {
  const h = await honeypot(t);
  assert.equal((await regler(h, { orgDomain: 'pas un domaine<', mailTheme: 'neutre' })).status, 400);
  assert.equal((await (await h.admin('/api/settings')).json()).settings.mailTheme, 'outlook', 'un refus n’enregistre rien');
  await regler(h, { orgDomain: '@Ville.invalid, ecole.invalid' });
  await h.saisir('jdupont', 'x'); await h.saisir('a@ecole.invalid', 'x'); await h.saisir('b@ailleurs.invalid', 'x');
  const [b, a, j] = await h.tentatives();
  const interne = (x) => x.risk.reasons.some((r) => /Cible une adresse/.test(r.label));
  assert.equal(j.email, 'jdupont@ville.invalid');
  assert.deepEqual([j, a, b].map(interne), [true, true, false]);
});

test('politique : le verdict est gardé, le mot de passe non, et le score en tient compte', async (t) => {
  const h = await honeypot(t);
  assert.equal((await regler(h, { mdpLongueur: 0 })).status, 400);
  await regler(h, { mdpControle: true, mdpLongueur: 14 });
  await h.saisir('jdupont', 'Trombone-42-violet'); await h.saisir('jdupont', 'Trombone-42');
  const [non, oui] = await h.tentatives();
  assert.equal(oui.politique.conforme, true); assert.deepEqual(non.politique.manques, ['moins de 14 caractères']);
  assert.ok(oui.risk.score > non.risk.score);
  assert.doesNotMatch(h.fichier(), /Trombone/);
});

test('journal : connexions et modifications, sans secret, réservé aux administrateurs', async (t) => {
  const h = await honeypot(t);
  await h.admin('/api/me'); await h.admin('/api/me');
  await h.admin('/api/me', { headers: { authorization: 'Basic ' + Buffer.from('admin:Faux-mot-de-passe').toString('base64') } });
  await regler(h, { mailTheme: 'neutre', hibpApiKey: 'cle-tres-secrete' });
  await regler(h, { mailTheme: 'neutre' }); // rien ne change : rien à noter
  await h.admin('/api/users', { method: 'POST', headers: J, body: JSON.stringify({ login: 'lecteur', password: 'Lecture-essai-2027', role: 'read', email: '' }) });
  await h.admin('/api/export.csv');
  const l = await journal(h);
  const actions = l.map((e) => e.action);
  for (const [a, n] of [['connexion', 1], ['connexion refusée', 1], ['réglages modifiés', 1], ['compte créé', 1], ['export des tentatives', 1]]) {
    assert.equal(actions.filter((x) => x === a).length, n, a);
  }
  const m = l.find((e) => e.action === 'réglages modifiés');
  assert.equal(m.qui, 'admin'); assert.match(m.detail, /mailTheme : outlook → neutre/); assert.match(m.detail, /hibpApiKey : remplacé/);
  assert.doesNotMatch(fs.readFileSync(path.join(h.dir, 'journal.jsonl'), 'utf8'), /secrete|Faux-mot|Lecture-essai/);
  const lecteur = { headers: { authorization: 'Basic ' + Buffer.from('lecteur:Lecture-essai-2027').toString('base64') } };
  assert.equal((await h.admin('/api/journal', lecteur)).status, 403);
});

test('indexation : leurres trouvables, console tenue hors des moteurs', async (t) => {
  const h = await honeypot(t);
  const robots = await fetch(h.url + '/robots.txt');
  assert.equal(robots.status, 200); assert.match(await robots.text(), /User-agent: \*/);
  assert.match(await robots.headers.get('content-type'), /text\/plain/);
  for (const [p, re] of [['/owa/auth/logon.aspx', /INDEX, FOLLOW/i], ['/acces-distant/', /index,follow/i]]) {
    assert.match(await (await fetch(h.url + p)).text(), re, p);
  }
  assert.match(await (await fetch(h.vpn + '/robots.txt')).text(), /User-agent/);
  assert.match(await (await fetch(h.vpn + '/remote/login')).text(), /index,follow/i);
  // La console porte l'en-tête qui l'exclut des moteurs, et ne se nomme jamais dans robots.txt.
  const c = await h.admin('/detail');
  assert.match(c.headers.get('x-robots-tag') || '', /noindex/);
  assert.doesNotMatch(await (await fetch(h.url + '/robots.txt')).text(), /_secret|console/i);
});

test('version : affichable, et ses nouveautés sont écrites', async (t) => {
  const h = await honeypot(t);
  const { version } = JSON.parse(fs.readFileSync(path.join(RACINE, 'package.json'), 'utf8'));
  const n = await (await h.admin('/api/nouveautes')).json();
  assert.equal(n.version, version); assert.equal(n.versions[0].version, version);
  assert.equal((await (await h.admin('/api/me')).json()).version, version);
});

test('capture : réglée depuis la console, appliquée aussitôt et conservée au redémarrage', async (t) => {
  const h = await honeypot(t);
  assert.equal((await regler(h, { capMax: 1 })).status, 400);
  await regler(h, { capEnClair: true, capParIp: 2 });
  for (let i = 0; i < 4; i++) await h.saisir('jdupont', 'Secret-a-garder-1');
  let l = await h.tentatives();
  assert.equal(l.length, 2, 'plafond par adresse appliqué');
  assert.equal(l[0].password, 'Secret-a-garder-1');
  await regler(h, { capEnClair: false });
  l = await h.tentatives();
  assert.equal(l[0].password, null); assert.doesNotMatch(h.fichier(), /Secret-a-garder/);
});

test('capture : le réglage de la console prime sur config.json dès le démarrage', async (t) => {
  const h = await honeypot(t, () => {}, (dir) => {
    fs.writeFileSync(path.join(dir, 'settings.json'), JSON.stringify({ capEnClair: true }));
    fs.writeFileSync(path.join(dir, 'attempts.jsonl'), JSON.stringify({ id: 'a', ts: new Date().toISOString(), username: 'x', password: 'Garde-moi-1', passwordLen: 11 }) + '\n');
  });
  assert.equal((await h.tentatives())[0].password, 'Garde-moi-1');
});

test('relais : https exigé, sauf essai sur la machine même', async (t) => {
  const h = await honeypot(t);
  assert.equal((await regler(h, { adBrokerUrl: 'http://10.0.0.20:8099' })).status, 400);
  assert.equal((await regler(h, { adBrokerUrl: 'https://10.0.0.20:8099' })).status, 200);
  assert.deepEqual(['https://r:8099', 'http://127.0.0.1:1', 'http://r:8099', 'n’importe quoi'].map(adresseRelaisAdmise), [true, true, false, false]);
});

test('à propos : licence, contact et lien du dépôt, en https seulement', async (t) => {
  const h = await honeypot(t);
  const moi = async () => (await h.admin('/api/me')).json();
  assert.equal((await moi()).contact, 'marc@fbc.fr');
  for (const faux of ['javascript:alert(1)', 'http://exemple.invalid', 'https://a b']) assert.equal((await regler(h, { depotUrl: faux })).status, 400, faux);
  await regler(h, { depotUrl: 'https://forge.invalid/nous/HoneyPot.git' });
  assert.equal((await moi()).depot, 'https://forge.invalid/nous/HoneyPot');
});
