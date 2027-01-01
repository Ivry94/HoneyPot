import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { MiseAJour, installerSiDisponible } from '../lib/maj.js';
import { honeypot, RACINE } from './outils.js';

const dossier = () => { const d = fs.mkdtempSync(path.join(os.tmpdir(), 'maj-')); for (const s of ['demandes', 'etat']) fs.mkdirSync(path.join(d, s)); return d; };
const poser = (d, o) => fs.writeFileSync(path.join(d, 'etat', 'etat.json'), JSON.stringify({ le: new Date().toISOString(), etape: 'disponible', retard: 2, nouveautes: ['a'], ...o }));

test('demande : refusée sans service, sans nouveauté, en double ou inconnue', () => {
  const d = dossier(); const m = new MiseAJour(d, '1.0.0');
  assert.throws(() => m.demander('verifier', 'x'), /pas installé/);
  poser(d, { le: new Date(Date.now() - 48 * 3600e3).toISOString() });
  assert.throws(() => m.demander('verifier', 'x'), /pas installé/);
  poser(d, { retard: 0 });
  assert.throws(() => m.demander('mettre-a-jour', 'x'), /aucune mise à jour/);
  poser(d, {});
  assert.throws(() => m.demander('rm -rf', 'x'), /inconnue/);
  m.demander('mettre-a-jour', 'x');
  assert.equal(JSON.parse(fs.readFileSync(path.join(d, 'demandes', 'demande.json'), 'utf8')).action, 'mettre-a-jour');
  assert.throws(() => m.demander('verifier', 'x'), /déjà en cours/);
});

test('automatique : seulement si activée et disponible, une tentative par jour', () => {
  const d = dossier(); const m = new MiseAJour(d, '1.0.0'); const memoire = path.join(d, 'auto.json');
  const demande = path.join(d, 'demandes', 'demande.json');
  poser(d, { retard: 0 });
  assert.equal(installerSiDisponible(m, true, memoire), null);
  poser(d, { disponible: '2.0.0' });
  assert.equal(installerSiDisponible(m, false, memoire), null);
  assert.equal(installerSiDisponible(m, true, memoire), '2.0.0');
  assert.equal(JSON.parse(fs.readFileSync(demande, 'utf8')).action, 'mettre-a-jour');
  fs.rmSync(demande); // le serveur l'a traitée, la version reste disponible (échec)
  assert.equal(installerSiDisponible(m, true, memoire), null);
  assert.equal(installerSiDisponible(m, true, memoire, Date.now() + 21 * 3600e3), '2.0.0');
});

test('console : mise à jour réservée à l’administrateur et à la même origine', async (t) => {
  const h = await honeypot(t, () => {}, (dir) => { process.env.HONEYPOT_MAJ = path.join(dir, 'maj'); for (const s of ['demandes', 'etat']) fs.mkdirSync(path.join(dir, 'maj', s), { recursive: true }); poser(path.join(dir, 'maj'), {}); });
  delete process.env.HONEYPOT_MAJ;
  const J = { 'Content-Type': 'application/json' };
  await h.admin('/api/users', { method: 'POST', headers: J, body: JSON.stringify({ login: 'lecteur', password: 'Lecture-essai-2027', role: 'read', email: '' }) });
  const lecteur = 'Basic ' + Buffer.from('lecteur:Lecture-essai-2027').toString('base64');
  const corps = JSON.stringify({ action: 'mettre-a-jour' });
  const moi = await (await h.admin('/api/me', { headers: { authorization: lecteur } })).json();
  assert.equal(moi.role, 'read');
  assert.equal((await h.admin('/api/maj', { headers: { authorization: lecteur } })).status, 403);
  assert.equal((await h.admin('/api/maj', { method: 'POST', headers: { ...J, authorization: lecteur }, body: corps })).status, 403);
  assert.equal((await h.admin('/api/maj', { method: 'POST', headers: { ...J, origin: 'https://ailleurs.invalid' }, body: corps })).status, 403);
  assert.equal((await fetch(h.console + '/api/maj')).status, 401);
  assert.equal((await (await h.admin('/api/maj')).json()).retard, 2);
  assert.equal((await h.admin('/api/maj', { method: 'POST', headers: J, body: corps })).status, 200);
  assert.equal((await h.admin('/api/maj', { method: 'POST', headers: J, body: corps })).status, 400);
});

// Le script du serveur, avec un vrai git et un faux Docker qui note ses appels.
const bash = spawnSync('bash', ['-c', 'git --version'], { encoding: 'utf8' }).status === 0;
function serveur() {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'srv-')).replace(/\\/g, '/');
  const sh = (c, env = {}) => spawnSync('bash', ['-c', c], { cwd: d, encoding: 'utf8', env: { ...process.env, GIT_CONFIG_GLOBAL: '/dev/null', ...env } });
  fs.mkdirSync(d + '/bin');
  fs.writeFileSync(d + '/bin/docker', `#!/bin/bash
echo "$*" >> "$D/appels"
case "$*" in *"ps -q"*) echo id ;; inspect*) grep -q casse "$D/srv/package.json" && echo unhealthy || echo healthy ;; esac
`, { mode: 0o755 });
  if (sh('command -v flock').status !== 0) fs.writeFileSync(d + '/bin/flock', '#!/bin/bash\nexit 0\n', { mode: 0o755 });
  const G = 'git -c user.name=e -c user.email=e@essai.invalid -c core.autocrlf=false';
  const publier = (v, sujet) => { const r = sh(`cd depot && printf '{"version": "${v}"}' > package.json && ${G} add -A && ${G} commit -qm '${sujet}'`); assert.equal(r.status, 0, r.stderr); };
  sh(`git init -q -b main depot && mkdir depot/outils && cp '${RACINE.replace(/\\/g, '/')}/outils/mise-a-jour.sh' depot/outils/ && printf 'maj/\\n' > depot/.gitignore`);
  publier('1.0.0', 'premiere');
  sh('git -c core.autocrlf=false clone -q depot srv && mkdir -p srv/maj/demandes srv/maj/etat');
  return {
    d, publier, sh,
    lancer: (mode, env = {}) => sh(`export D="$PWD"; PATH="$D/bin:$PATH" bash srv/outils/mise-a-jour.sh ${mode}`, { ESSAI_S: '6', ...env }),
    etat: () => JSON.parse(fs.readFileSync(d + '/srv/maj/etat/etat.json', 'utf8')),
    demande: (texte) => fs.writeFileSync(d + '/srv/maj/demandes/demande.json', texte),
    version: () => JSON.parse(fs.readFileSync(d + '/srv/package.json', 'utf8')).version,
    appels: () => (fs.existsSync(d + '/appels') ? fs.readFileSync(d + '/appels', 'utf8') : ''),
  };
}

test('serveur : vérifie, puis installe deux demandes de suite, sans délai imposé', { skip: !bash }, () => {
  const s = serveur();
  s.lancer('verifier'); assert.equal(s.etat().retard, 0);
  s.publier('1.1.0', 'ajoute "guillemets" et \\ barre ' + 'é'.repeat(200));
  s.lancer('verifier'); assert.equal(s.etat().retard, 1); assert.match(s.etat().nouveautes[0], /"guillemets"/);
  assert.equal(s.version(), '1.0.0');
  s.demande(JSON.stringify({ action: 'mettre-a-jour', par: 'x' }));
  const r = s.lancer('demande'); assert.equal(r.status, 0, r.stderr);
  assert.equal(s.version(), '1.1.0'); assert.equal(s.etat().etape, 'à jour');
  assert.ok(!fs.existsSync(s.d + '/srv/maj/demandes/demande.json'));
  s.publier('1.2.0', 'suite');
  s.lancer('appliquer'); assert.equal(s.version(), '1.2.0'); assert.equal(s.etat().etape, 'à jour');
});

test('serveur : une version qui ne démarre pas est retirée', { skip: !bash }, () => {
  const s = serveur(); s.publier('2.0.0-casse', 'casse');
  assert.equal(s.lancer('appliquer').status, 1);
  assert.equal(s.version(), '1.0.0'); assert.match(s.etat().message, /ancienne a été remise/);
});

test('serveur : des fichiers copiés à la main ne bloquent pas, et reviennent après un échec', { skip: !bash }, () => {
  const s = serveur(); const copie = s.d + '/srv/habillage.html';
  fs.writeFileSync(copie, 'copie locale');
  fs.writeFileSync(s.d + '/depot/habillage.html', 'du dépôt'); s.publier('2.0.0-casse', 'casse');
  assert.equal(s.lancer('appliquer').status, 1);
  assert.equal(s.version(), '1.0.0'); assert.equal(fs.readFileSync(copie, 'utf8'), 'copie locale');
  s.publier('2.0.1', 'bonne');
  const r = s.lancer('appliquer'); assert.equal(r.status, 0, r.stderr);
  assert.equal(s.version(), '2.0.1'); assert.equal(fs.readFileSync(copie, 'utf8'), 'du dépôt');
  assert.equal(fs.readFileSync(s.d + '/srv/maj/etat/ecartes/habillage.html', 'utf8'), 'copie locale');
});

test('serveur : demande piégée, fichiers modifiés ou historique réécrit, rien n’est installé', { skip: !bash }, () => {
  const s = serveur(); s.publier('1.1.0', 'suite');
  for (const t of ['{"action":"$(touch pirate)"}', '{"action":"mettre-a-jour; touch pirate"}', 'x'.repeat(5000), '']) { s.demande(t); s.lancer('demande'); }
  assert.equal(s.version(), '1.0.0'); assert.equal(s.appels(), ''); assert.ok(!fs.existsSync(s.d + '/srv/pirate') && !fs.existsSync(s.d + '/pirate'));
  s.lancer('appliquer', { SIGNATURE: 'oui' }); assert.equal(s.version(), '1.0.0'); assert.match(s.etat().message, /Signature/);
  fs.writeFileSync(s.d + '/srv/package.json', '{"version": "local"}');
  s.lancer('appliquer'); assert.equal(s.version(), 'local'); assert.match(s.etat().message, /modifiés/);
  s.sh('cd srv && git checkout -q -- . && cd ../depot && git -c user.name=e -c user.email=e@essai.invalid commit -q --amend -m autre && git checkout -q --orphan neuf && git -c user.name=e -c user.email=e@essai.invalid commit -qm neuf && git branch -M neuf main');
  s.lancer('appliquer'); assert.equal(s.version(), '1.0.0'); assert.match(s.etat().message, /historique/);
  assert.equal(s.appels(), '');
});
