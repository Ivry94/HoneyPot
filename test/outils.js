// Lance le honeypot et le relais sur des ports libres, dossiers temporaires, sans service externe.
import fs from 'node:fs';
import os from 'node:os';
import net from 'node:net';
import path from 'node:path';
import http from 'node:http';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

export const RACINE = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
export const ADMIN = 'Basic ' + Buffer.from('admin:mot-de-passe-d-essai').toString('base64');

export const portLibre = () => new Promise((ok) => {
  const s = net.createServer().listen(0, '127.0.0.1', () => { const { port } = s.address(); s.close(() => ok(port)); });
});
export const attendre = async (fn, ms = 8000) => {
  const fin = Date.now() + ms;
  for (;;) {
    try { const v = await fn(); if (v) return v; } catch { /* pas encore prêt */ }
    if (Date.now() > fin) throw new Error('délai dépassé');
    await new Promise((r) => setTimeout(r, 50));
  }
};

function lancer(t, script, env) {
  const p = spawn(process.execPath, [path.join(RACINE, script)], { env: { ...process.env, ...env } });
  const sortie = { texte: '' };
  for (const f of [p.stdout, p.stderr]) f.on('data', (d) => { sortie.texte += d; });
  t.after(() => { p.kill(); });
  return { p, sortie };
}

export async function honeypot(t, modif = () => {}, avant = () => {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hp-'));
  const cfg = JSON.parse(fs.readFileSync(path.join(RACINE, 'config.example.json'), 'utf8'));
  Object.assign(cfg, { port: await portLibre(), host: '127.0.0.1' });
  Object.assign(cfg.admin, { path: '/_secret', password: 'mot-de-passe-d-essai', mfa: false, port: await portLibre(), host: '127.0.0.1' });
  Object.assign(cfg.portals.vpn, { host: '127.0.0.1', port: await portLibre() });
  Object.assign(cfg.enrichment, { pwnedPasswords: false, geoip: false });
  cfg.branding.orgDomain = 'essai.invalid';
  modif(cfg);
  avant(dir);
  const fichier = path.join(dir, 'config.json');
  fs.writeFileSync(fichier, JSON.stringify(cfg));
  const { p, sortie } = lancer(t, 'server.js', { HONEYPOT_CONFIG: fichier, HONEYPOT_DATA: dir });
  const url = `http://127.0.0.1:${cfg.port}`;
  const console_ = `http://127.0.0.1:${cfg.admin.port || cfg.port}/_secret`;
  await attendre(async () => (await fetch(url + '/owa/healthcheck.htm')).ok);
  return {
    dir, cfg, url, p, sortie, console: console_, vpn: `http://127.0.0.1:${cfg.portals.vpn.port}`,
    saisir: (username, password, headers = {}) => fetch(url + '/owa/auth.owa', {
      method: 'POST', redirect: 'manual', headers, body: new URLSearchParams({ username, password }),
    }),
    admin: (chemin, o = {}) => fetch(console_ + chemin, { ...o, headers: { authorization: ADMIN, ...o.headers } }),
    tentatives: async () => (await (await fetch(console_ + '/api/attempts', { headers: { authorization: ADMIN } })).json()).attempts,
    fichier: () => fs.readFileSync(path.join(dir, 'attempts.jsonl'), 'utf8'),
  };
}

// Faux annuaire : un compte par identifiant demandé, mot de passe valide = « Bon-mot-de-passe1 ».
export async function annuaire(t, { echecEn200 = false } = {}) {
  const vus = { auth: [], desactives: [] };
  const srv = http.createServer((req, res) => {
    let b = ''; req.on('data', (c) => { b += c; }); req.on('end', () => {
      const u = new URL(req.url, 'http://x'); const json = b ? JSON.parse(b) : {};
      const rep = (s, o) => { res.writeHead(s, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(o)); };
      if (u.pathname === '/api/v1/ad/user') {
        const sam = u.searchParams.get('identifier').split('@')[0];
        return rep(200, [{ sAMAccountName: sam, userAccountControl: '512', badPwdCount: '0' }]);
      }
      if (u.pathname === '/api/v1/ad/authenticate') {
        vus.auth.push(json.username);
        const ok = json.password === 'Bon-mot-de-passe1';
        return rep(ok || echecEn200 ? 200 : 401, { success: ok });
      }
      vus.desactives.push(json.compte); return rep(200, { ok: true });
    });
  });
  await new Promise((ok) => srv.listen(0, '127.0.0.1', ok));
  t.after(() => srv.close());
  return { url: `http://127.0.0.1:${srv.address().port}`, vus };
}

export async function relais(t, amont, modif = () => {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'rel-'));
  const cfg = JSON.parse(fs.readFileSync(path.join(RACINE, 'ad-broker/config.example.json'), 'utf8'));
  Object.assign(cfg, { port: await portLibre(), host: '127.0.0.1', brokerToken: 'jeton-d-essai', allowFrom: ['127.0.0.1'], logFile: path.join(dir, 'audit.log') });
  cfg.apm.url = amont.url;
  cfg.https = { enabled: false };
  modif(cfg);
  const fichier = path.join(dir, 'config.json');
  fs.writeFileSync(fichier, JSON.stringify(cfg));
  const { sortie } = lancer(t, 'ad-broker/server.js', { BROKER_CONFIG: fichier });
  const url = `http://127.0.0.1:${cfg.port}`;
  await attendre(async () => (await fetch(url + '/healthz')).ok);
  const appel = async (route, corps, jeton = cfg.brokerToken) => {
    const r = await fetch(url + route, { method: 'POST', headers: { 'X-Broker-Token': jeton }, body: JSON.stringify(corps) });
    return { status: r.status, ...(await r.json()) };
  };
  return { url, appel, sortie };
}
