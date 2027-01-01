// Essais du capteur interne : parseurs de sondes (purs) + remontée TCP de bout en bout.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import http from 'node:http';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  analyserLLMNR, analyserNBTNS, analyserSSDP, evenementSonde, risqueSonde,
} from '../lib/sondes.js';
import { attendre } from './outils.js';

const RACINE = path.dirname(fileURLToPath(import.meta.url)) + '/..';

// --- Parseurs ----------------------------------------------------------------
test('analyserLLMNR décode le nom demandé d’une requête DNS', () => {
  // en-tête 12 octets, puis label « wpad », puis 0x00, puis qtype/qclass
  const buf = Buffer.concat([
    Buffer.alloc(12), Buffer.from([4]), Buffer.from('wpad'), Buffer.from([0, 0, 1, 0, 1]),
  ]);
  assert.equal(analyserLLMNR(buf), 'wpad');
  assert.equal(analyserLLMNR(Buffer.alloc(4)), null); // trop court → null, jamais d’exception
});

test('analyserNBTNS décode un nom NetBIOS encodé', () => {
  const nom = 'FILESERVER01  '.slice(0, 15).padEnd(15, ' ');
  const brut = Buffer.from(nom + '\x00', 'latin1'); // 16e octet = suffixe 0x00
  let enc = '';
  for (const o of brut) { enc += String.fromCharCode(0x41 + (o >> 4)) + String.fromCharCode(0x41 + (o & 0xf)); }
  const buf = Buffer.concat([Buffer.alloc(12), Buffer.from([0x20]), Buffer.from(enc, 'latin1'), Buffer.from([0])]);
  const r = analyserNBTNS(buf);
  assert.match(r, /^FILESERVER01/);
  assert.match(r, /<00>$/);
});

test('analyserSSDP extrait méthode et cible', () => {
  const m = analyserSSDP('M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nST: ssdp:all\r\n\r\n');
  assert.match(m, /M-SEARCH/);
  assert.match(m, /ssdp:all/);
  assert.equal(analyserSSDP('bonjour'), null);
});

test('evenementSonde : format capture, risque, aucun secret', () => {
  const ev = evenementSonde({ service: 'ssh', ip: '10.1.2.3', port: 22, detail: 'root\npassword', canal: 'tcp' });
  assert.equal(ev.portal, 'sonde:ssh');
  assert.equal(ev.ip, '10.1.2.3');
  assert.ok(ev.id && ev.ts && ev.risk && ev.risk.level);
  // rien qui ressemble à un champ mot de passe
  assert.ok(!('password' in ev) && !('passwordHash' in ev));
  // LLMNR/NBT-NS = critique ; service TCP = élevé
  assert.equal(risqueSonde('llmnr').level, 'critique');
  assert.equal(risqueSonde('ssh').level, 'élevé');
});

// --- Bout en bout : faux SSH → collecteur ------------------------------------
test('un faux service TCP remonte une sonde au collecteur, sans mot de passe', async (t) => {
  // faux collecteur : mémorise les ingestions
  const recu = [];
  const col = http.createServer((req, res) => {
    if (req.method === 'POST' && req.url === '/api/ingest') {
      let b = ''; req.on('data', (d) => (b += d)); req.on('end', () => {
        try { recu.push({ instance: req.headers['x-instance'], corps: JSON.parse(b) }); } catch { /* */ }
        res.writeHead(202); res.end();
      });
    } else { res.writeHead(404); res.end(); }
  });
  await new Promise((r) => col.listen(0, '127.0.0.1', r));
  const portCol = col.address().port;

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'capteur-'));
  const portSsh = 20000 + Math.floor(Math.random() * 20000);
  const conf = {
    instance: 'capteur-test', host: '127.0.0.1',
    collecteur: { url: `http://127.0.0.1:${portCol}`, token: 'jeton-essai', caFile: '' },
    tcp: { ssh: portSsh }, udp: { llmnr: false, nbtns: false, mdns: false, ssdp: false },
    antiReboundMs: 1, journalLocal: false,
  };
  fs.writeFileSync(path.join(dir, 'c.json'), JSON.stringify(conf));

  const enfant = spawn(process.execPath, [path.join(RACINE, 'capteur.js')],
    { env: { ...process.env, CAPTEUR_CONFIG: path.join(dir, 'c.json') } });
  let sortie = '';
  enfant.stdout.on('data', (d) => { sortie += d; });
  t.after(() => { enfant.kill(); col.close(); });

  await attendre(async () => sortie.includes('faux ssh à l')); // le faux service est ouvert

  // sonde : on se connecte au faux SSH et on envoie un secret qui ne doit JAMAIS ressortir
  const secret = 'motdepasse-ULTRASECRET-42';
  await new Promise((resolve) => {
    const s = net.connect(portSsh, '127.0.0.1', () => { s.write('root\n' + secret + '\r\n'); });
    s.on('data', () => {}); s.on('error', () => {});
    setTimeout(() => { s.destroy(); resolve(); }, 300);
  });

  await attendre(async () => recu.length > 0); // la remontée est arrivée

  assert.ok(recu.length >= 1, 'le collecteur doit recevoir au moins une sonde');
  const ev = recu[0];
  assert.equal(ev.instance, 'capteur-test');
  assert.equal(ev.corps.portal, 'sonde:ssh');
  assert.equal(ev.corps.ip, '127.0.0.1');
  // pas de champ mot de passe, ET le contenu brut reçu ne ressort nulle part
  assert.ok(!('password' in ev.corps) && !('passwordHash' in ev.corps));
  assert.ok(!JSON.stringify(ev.corps).includes(secret), 'aucun octet brut reçu ne doit être stocké');
  assert.ok(JSON.stringify(ev.corps).length < 2000);
});
