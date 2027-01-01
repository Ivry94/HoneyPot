// lib/mailer.js
// Envoi d'e-mails d'alerte, en direct, sans service intermédiaire.
//   - mode "smtp"  : client SMTP minimal, zéro dépendance (STARTTLS/SSL, AUTH LOGIN).
//   - mode "brevo" : API Brevo en HTTPS (443) — le seul qui passe depuis une DMZ qui ne
//                    laisse sortir que le 443 (le SMTP 587/465 y est souvent bloqué).
//
// Aucune donnée de l'organisation n'est envoyée ailleurs que vers le relais configuré.

import net from 'node:net';
import tls from 'node:tls';
import os from 'node:os';

function b64(s) { return Buffer.from(s, 'utf8').toString('base64'); }

// Encodage d'un en-tête non-ASCII (sujet, nom d'expéditeur) en MIME « encoded-word ».
function encodeHeader(s) {
  s = String(s).replace(/[\r\n]+/g, ' '); // pas d'en-tête supplémentaire glissé dans une saisie
  if (/^[\x00-\x7F]*$/.test(s)) return s;
  return '=?UTF-8?B?' + b64(s) + '?=';
}

// --- Client SMTP minimal ----------------------------------------------------
function smtpSend(cfg, msg) {
  const host = cfg.host;
  const port = parseInt(cfg.port, 10) || 587;
  const ssl = cfg.secure === 'ssl';            // 465 : TLS implicite
  // true = certificat vérifié (à privilégier) ; absent ou false = comportement d'origine, non vérifié.
  const verifier = cfg.rejectUnauthorized === true;
  const useStarttls = !ssl && cfg.secure !== 'none'; // 587/25 : STARTTLS

  return new Promise((resolve, reject) => {
    let socket = ssl
      ? tls.connect({ host, port, rejectUnauthorized: verifier, servername: host })
      : net.connect({ host, port });

    let buf = '';
    let queue = [];
    let done = false;
    const fail = (e) => { if (!done) { done = true; try { socket.destroy(); } catch {} reject(e instanceof Error ? e : new Error(String(e))); } };
    const timer = setTimeout(() => fail(new Error('timeout SMTP')), 20000);

    function expect(codes) {
      return new Promise((res, rej) => queue.push({ codes: [].concat(codes), res, rej }));
    }
    function pump() {
      let idx;
      while ((idx = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, idx + 1); buf = buf.slice(idx + 1);
        // fin d'une réponse multi-lignes : « 250 texte » (espace après le code)
        if (/^\d{3} /.test(line)) {
          const code = parseInt(line.slice(0, 3), 10);
          const w = queue.shift();
          if (w) { if (w.codes.includes(code)) w.res(code); else w.rej(new Error('SMTP ' + line.trim())); }
        }
      }
    }
    socket.setEncoding('utf8');
    socket.on('data', (d) => { buf += d; pump(); });
    socket.on('error', fail);
    socket.on('close', () => { if (!done) fail(new Error('connexion SMTP fermée')); });

    const send = (s) => socket.write(s + '\r\n');
    const me = os.hostname() || 'honeypot';

    (async () => {
      try {
        await expect(220);
        send('EHLO ' + me); await expect(250);
        if (useStarttls) {
          send('STARTTLS'); await expect(220);
          socket.removeAllListeners('data');
          buf = ''; // rien de ce qui précède TLS n'est cru ensuite
          socket = tls.connect({ socket, servername: host, rejectUnauthorized: verifier });
          socket.setEncoding('utf8');
          socket.on('data', (d) => { buf += d; pump(); });
          socket.on('error', fail);
          await new Promise((r, j) => { socket.once('secureConnect', r); socket.once('error', j); });
          send('EHLO ' + me); await expect(250);
        }
        if (cfg.user) {
          send('AUTH LOGIN'); await expect(334);
          send(b64(cfg.user)); await expect(334);
          send(b64(cfg.pass || '')); await expect(235);
        }
        send('MAIL FROM:<' + cfg.senderEmail + '>'); await expect(250);
        for (const rcpt of msg.to) { send('RCPT TO:<' + rcpt + '>'); await expect([250, 251]); }
        send('DATA'); await expect(354);
        socket.write(msg.raw.replace(/\n\./g, '\n..') + '\r\n.\r\n');
        await expect(250);
        send('QUIT');
        clearTimeout(timer); done = true; socket.end(); resolve({ ok: true, transport: 'smtp' });
      } catch (e) { clearTimeout(timer); fail(e); }
    })();
  });
}

// --- API Brevo (HTTPS) ------------------------------------------------------
async function brevoSend(cfg, msg) {
  const r = await fetch('https://api.brevo.com/v3/smtp/email', {
    method: 'POST',
    headers: { 'api-key': cfg.brevoApiKey, 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify({
      sender: { email: cfg.senderEmail, name: cfg.senderName || undefined },
      to: msg.to.map((email) => ({ email })),
      subject: msg.subject,
      htmlContent: msg.html,
    }),
  });
  if (!r.ok) throw new Error('Brevo HTTP ' + r.status + ' ' + (await r.text()).slice(0, 200));
  return { ok: true, transport: 'brevo' };
}

// --- Construction du message + aiguillage -----------------------------------
function buildRaw(cfg, { subject, html, to }) {
  const date = new Date().toUTCString();
  const id = '<' + Date.now() + '.' + Math.random().toString(36).slice(2) + '@' + (cfg.senderEmail.split('@')[1] || 'honeypot') + '>';
  const headers = [
    'From: ' + (cfg.senderName ? '"' + encodeHeader(cfg.senderName) + '" ' : '') + '<' + cfg.senderEmail + '>',
    'To: ' + to.join(', '),
    'Subject: ' + encodeHeader(subject),
    'Date: ' + date,
    'Message-ID: ' + id,
    'MIME-Version: 1.0',
    'Content-Type: text/html; charset=UTF-8',
    'Content-Transfer-Encoding: base64',
  ].join('\r\n');
  const body = b64(html).replace(/(.{76})/g, '$1\r\n');
  return headers + '\r\n\r\n' + body;
}

export async function sendMail(cfg, { subject, html }) {
  if (!cfg || !cfg.enabled) throw new Error('envoi d\'e-mail désactivé (mail.enabled=false)');
  const to = (cfg.to || []).filter(Boolean);
  if (!to.length) throw new Error('aucun destinataire (mail.to)');
  const msg = { subject, html, to, raw: buildRaw(cfg, { subject, html, to }) };
  if (cfg.mode === 'brevo') {
    if (!cfg.brevoApiKey) throw new Error('clé Brevo manquante (mail.brevoApiKey)');
    return brevoSend(cfg, msg);
  }
  if (!cfg.host) throw new Error('hôte SMTP manquant (mail.host)');
  return smtpSend(cfg, msg);
}
