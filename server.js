// server.js — Honeypot : faux portails de connexion
//
// Objectif : présenter une page de connexion crédible, capturer les
// tentatives d'authentification (adresse, mot de passe, IP, user-agent), les enrichir
// (mot de passe fuité ? réputation de l'adresse ? géoloc de l'IP ?) et les exposer dans
// une console protégée.
//
// Usage défensif uniquement : déception / détection d'attaques sur un domaine dont on est
// propriétaire. Aucune donnée n'est renvoyée à l'attaquant ; seuls des services publics
// (HIBP k-anonymat, ipwho.is…) sont interrogés pour l'enrichissement.

import http from 'node:http';
import https from 'node:https';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { Store } from './lib/store.js';
import { pwnedPasswordCount, emailReputation, geoLookup, ipReputation } from './lib/enrich.js';
import { assessRisk } from './lib/risk.js';
import { sendMail } from './lib/mailer.js';
import { adLookup, adAuthenticate, adDisable } from './lib/adcheck.js';
import { credLeakEnabled, credLeakGather, credLeakResult } from './lib/credleak.js';
import { ipIntelEnabled, ipIntel } from './lib/ipintel.js';
import { Users } from './lib/users.js';
import { Settings, listeDomaines } from './lib/settings.js';
import { Journal } from './lib/journal.js';
import { Mfa, DUREE_SESSION } from './lib/mfa.js';
import { qrSvg } from './lib/qr.js';
import { verifierPolitique } from './lib/politique.js';
import { Canaries } from './lib/canary.js';
import { MiseAJour, installerSiDisponible } from './lib/maj.js';
import { construireResume, resumeDu } from './lib/resume.js';
import { adSante, versRelais } from './lib/adcheck.js';
import { adresseClient, creerListe } from './lib/clientip.js';
import { Debit, MapBornee } from './lib/limites.js';
import { empreinte, estRealiste } from './lib/motdepasse.js';
import { chargerHabillages, listerHabillages } from './lib/habillages.js';
import { iocCsv, stixBundle, blocklistTexte, ligneCef, envoyerSyslog } from './lib/diffusion.js';
import { carteMondeSvg } from './lib/carte.js';
import { grouperSessions } from './lib/sessions.js';
import { veilleSondes } from './lib/sondes-alerte.js';
import { sondesActives, lireSondes, reglageSondes } from './lib/sondes-lecture.js';
import { pousserCapture } from './lib/collecteur-client.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

// --- Configuration ----------------------------------------------------------
function loadConfig() {
  const p = process.env.HONEYPOT_CONFIG || path.join(__dirname, 'config.json');
  if (!fs.existsSync(p)) {
    console.error('config.json manquant — copiez config.example.json vers config.json et éditez-le.');
    process.exit(1);
  }
  return JSON.parse(fs.readFileSync(p, 'utf8'));
}
const cfg = loadConfig();
cfg.capture = cfg.capture || {};
cfg.enrichment = cfg.enrichment || {};
cfg.branding = cfg.branding || {};
cfg.portals = cfg.portals || {};
const DATA_DIR = process.env.HONEYPOT_DATA || path.join(__dirname, 'data');
// Réglages de la console : ils surchargent config.json et s'appliquent à chaud. Lus avant le stockage, qui efface
// au démarrage les mots de passe qu'on ne doit plus conserver.
const settings = new Settings(DATA_DIR, cfg);
// Certificat du relais d'annuaire, s'il est auto-signé : data/relais.crt.
if (cfg.adCheck && !cfg.adCheck.caFile) cfg.adCheck.caFile = path.join(DATA_DIR, 'relais.crt');
// Le mot de passe saisi n'est écrit en clair que si la configuration le demande explicitement.
const enClair = () => cfg.capture.storePlaintextPassword === true;
const store = new Store(DATA_DIR, {
  maxAttempts: cfg.capture.maxAttempts,
  retentionDays: cfg.capture.retentionDays,
  passwordRetentionDays: cfg.capture.passwordRetentionDays,
  keepPlaintext: enClair(),
});
setInterval(() => {
  const p = store.purge();
  if (p.tentatives || p.motsDePasse) console.log(`[purge] ${p.tentatives} tentative(s) et ${p.motsDePasse} mot(s) de passe effacés`);
}, 3600000).unref();
const users = new Users(DATA_DIR);
const mfa = new Mfa(DATA_DIR);
// Double authentification des administrateurs, active sauf « admin.mfa: false ».
const MFA = !(cfg.admin && cfg.admin.mfa === false);
const journal = new Journal(DATA_DIR, { jours: Number(cfg.admin && cfg.admin.journalDays) || 365 });

const tpl = (name) => fs.readFileSync(path.join(__dirname, 'views', name), 'utf8');
const consoleTpl = tpl('console.html'); // une seule page : synthèse, tentatives, réglages…
const remoteTpl = tpl('portal-remote.html');
const neutralTpl = tpl('portal-neutre.html');

// Habillage de chaque leurre, relu À CHAQUE REQUÊTE pour être pilotable depuis la console (volet
// « Portails ») sans redémarrage : la valeur vit dans cfg.portals.*.theme, que les réglages surchargent.
// Chaque habillage est un dossier sous views/habillages/<type>/<id>/ (voir lib/habillages.js) :
// en ajouter un ne demande aucune modification de code, juste de le déposer puis le pousser dans Git.
const portails = cfg.portals;
const HAB = chargerHabillages(path.join(__dirname, 'views'));
const IDS_MAIL = Object.keys(HAB.mail), IDS_VPN = Object.keys(HAB.vpn);
const MAIL_PAR_DEFAUT = IDS_MAIL.includes('outlook') ? 'outlook' : IDS_MAIL[0];
const VPN_PAR_DEFAUT = IDS_VPN.includes('sophos') ? 'sophos' : IDS_VPN[0];
settings.brancherHabillages(HAB);
const themeMail = () => {
  const id = (portails.mail && portails.mail.theme) || MAIL_PAR_DEFAUT;
  return id !== 'neutre' && HAB.mail[id] ? id : 'neutre';
};
const themeVpn = () => {
  const id = (portails.vpn && portails.vpn.theme) || VPN_PAR_DEFAUT;
  return id !== 'neutre' && HAB.vpn[id] ? id : 'neutre';
};
// Domaines de l'organisation, relus à chaque usage car réglables depuis la console. Le premier est le principal.
const domaines = () => { const l = listeDomaines(cfg.branding.orgDomain); return l.length ? l : ['example.org']; };
const estInterne = (email) => !!email && domaines().some((d) => email.toLowerCase().endsWith('@' + d));
// Nom d'hôte affiché par le leurre de messagerie quand la requête n'en porte pas.
const MAIL_HOST = (portails.mail && portails.mail.host) || ('owa.' + domaines()[0]);

// reason0 = formulaire vierge ; reason2 = « identifiants incorrects ». Sur mobile, on active la classe
// « tnarrow » (téléphone) ou « twide » (tablette), ce que le vrai service (Outlook) fait selon le User-Agent ;
// un habillage qui ne porte pas ces marques n'est simplement pas modifié (remplacement sans effet).
const pageHabillage = (dossier, n) => fs.readFileSync(path.join(dossier, n), 'utf8')
  .replace(/(name="destination" value=")[^"]*"/, (_, d) => `${d}https://${esc(MAIL_HOST)}/owa/"`);
function toDeviceClass(html, cls) {
  return html
    .replace('<div id="mainLogonDiv" class="mouse">', `<div id="mainLogonDiv" class="${cls}">`)
    .replace("var mainLogonDivClassName = 'mouse';", `var mainLogonDivClassName = '${cls}';`);
}
const variantes = (html) => ({ mouse: html, tnarrow: toDeviceClass(html, 'tnarrow'), twide: toDeviceClass(html, 'twide') });
// Un jeu de variantes par habillage de messagerie découvert, construit une fois au démarrage.
const loginVariantsParTheme = Object.fromEntries(IDS_MAIL.map((id) => [id, {
  '0': variantes(pageHabillage(HAB.mail[id].dossier, 'reason0.html')),
  '2': variantes(pageHabillage(HAB.mail[id].dossier, 'reason2.html')),
}]));
const vpnTplParTheme = Object.fromEntries(IDS_VPN.map((id) => [id, fs.readFileSync(path.join(HAB.vpn[id].dossier, 'portail.html'), 'utf8')]));
// Classe de mise en page OWA selon le User-Agent (comme le vrai service).
function owaDeviceClass(ua) {
  ua = ua || '';
  const isTablet = /iPad|Tablet|PlayBook|Nexus (7|9|10)|SM-T|KFAPWI|Silk/i.test(ua)
    || (/Android/i.test(ua) && !/Mobile/i.test(ua));
  if (isTablet) return 'twide';
  const isPhone = /Mobi|iPhone|iPod|Android.*Mobile|Windows Phone|IEMobile|BlackBerry|BB10|Opera Mini/i.test(ua);
  return isPhone ? 'tnarrow' : 'mouse';
}

// Types MIME des ressources statiques du thème OWA.
const MIME = {
  '.ico': 'image/x-icon', '.ttf': 'font/ttf', '.eot': 'application/vnd.ms-fontobject',
  '.css': 'text/css', '.js': 'application/javascript', '.png': 'image/png', '.gif': 'image/gif',
  '.svg': 'image/svg+xml', '.woff': 'font/woff', '.woff2': 'font/woff2',
};
const PUBLIC_DIR = path.join(__dirname, 'public');
// Les leurres DOIVENT être indexés (se faire passer pour un vrai accès). La console ne l'est jamais :
// elle se protège par l'en-tête X-Robots-Tag, pas par robots.txt, qui révélerait son chemin secret.
const ROBOTS = 'User-agent: *\nDisallow:\n';

const adminPath = String((cfg.admin && cfg.admin.path) || '').replace(/\/+$/, '');
if (!/^\/[^/]/.test(adminPath)) {
  console.error('admin.path manquant ou invalide dans config.json : indiquez un chemin secret, par exemple /_console-xxxx.');
  process.exit(1);
}
// Port réservé à la console (facultatif) : les ports des leurres ne la servent alors plus du tout.
const ADMIN_PORT = Number(cfg.admin.port) || 0;
// Le mot de passe du modèle est public : il n'ouvre jamais la console.
const BOOTSTRAP_OK = !!cfg.admin.user && !!cfg.admin.password && !/^CHANGE-MOI/i.test(cfg.admin.password);
const canaries = new Canaries(DATA_DIR, domaines);
const { version: VERSION } = JSON.parse(fs.readFileSync(path.join(__dirname, 'package.json'), 'utf8'));
const DEPOT = 'https://github.com/Ivry94/HoneyPot';
// Lien affiché par la console : celui des réglages, sinon le dépôt d'origine. Il ne change pas la source des mises à jour.
const depot = () => (/^https:\/\//i.test(cfg.branding.repoUrl || '') ? cfg.branding.repoUrl : DEPOT).replace(/\/+$/, '').replace(/\.git$/, '');
// Mention exigée par la licence : elle n'est pas réglable.
const A_PROPOS = { licence: 'PolyForm Noncommercial 1.0.0', mention: 'Copyright Marc Chevalier', contact: 'marc@fbc.fr' };
const NOUVEAUTES = JSON.parse(fs.readFileSync(path.join(__dirname, 'nouveautes.json'), 'utf8'));
const maj = new MiseAJour(process.env.HONEYPOT_MAJ || path.join(__dirname, 'maj'), VERSION);
// --- Résumé hebdomadaire et état des leurres ---------------------------------
const urgent = (a) => a.adValid === true || !!a.canary || a.risk.score >= 70;
const destinataires = () => users.notifyRecipients();

// Sondes du réseau interne : un courriel aux comptes qui ont coché les notifications.
// « sondes.alerte: false » le coupe.
const passageSondes = veilleSondes({
  fichier: path.join(DATA_DIR, 'sondes-vues.json'),
  lire: () => lireSondes(reglageSondes(cfg)),
  envoyer: async (msg) => {
    const to = destinataires();
    if (!to.length) return;
    await sendMail({ ...cfg.mail, to }, msg);
    console.log(`[mail] alerte réseau envoyée (${to.length} destinataire(s))`);
  },
});
setInterval(() => {
  if (!cfg.mail?.enabled || cfg.sondes?.alerte === false || !sondesActives(reglageSondes(cfg))) return;
  passageSondes().catch((e) => console.error('[mail] alerte réseau :', e.message));
}, 60000).unref();
let dernierEnvoi = null; // { le, ok, detail } : dernier courriel tenté depuis le démarrage
async function envoyerResume() {
  const to = destinataires();
  const msg = construireResume(withRisk(store.all()), { org: cfg.branding.orgName, estInterne, urgent });
  try {
    await sendMail({ ...cfg.mail, to }, msg);
    dernierEnvoi = { le: new Date().toISOString(), ok: true };
    fs.writeFileSync(path.join(DATA_DIR, 'resume.json'), JSON.stringify({ le: Date.now() }), { mode: 0o600 });
    return to;
  } catch (e) {
    dernierEnvoi = { le: new Date().toISOString(), ok: false, detail: e.message };
    throw e;
  }
}
setInterval(() => {
  if (!resumeDu(!!(cfg.mail?.enabled && cfg.mail.weekly), path.join(DATA_DIR, 'resume.json'))) return;
  envoyerResume().then((to) => journal.noter({ qui: 'automatique', action: 'résumé hebdomadaire', detail: to.length + ' destinataire(s)' }))
    .catch((e) => console.error('[mail] résumé :', e.message));
}, 30 * 60000).unref();

let santeRelais = { a: 0, r: null };
async function etatLeurres() {
  const tout = store.all();
  const leurre = (nom, enLigne, du) => {
    const l = tout.filter(du);
    return { nom, enLigne, derniere: l.length ? l[l.length - 1].ts : null, jour: l.filter((a) => Date.now() - Date.parse(a.ts) < 86400000).length };
  };
  const services = [];
  if (cfg.adCheck && cfg.adCheck.enabled) {
    if (Date.now() - santeRelais.a > 60000) santeRelais = { a: Date.now(), r: await adSante(cfg.adCheck) };
    services.push({ nom: 'Vérification dans l’annuaire', etat: santeRelais.r.joint ? 'ok' : 'panne', detail: santeRelais.r.joint ? 'relais joint' : santeRelais.r.detail });
  } else services.push({ nom: 'Vérification dans l’annuaire', etat: 'inactif', detail: 'désactivée' });
  const n = destinataires().length;
  services.push(!cfg.mail?.enabled ? { nom: 'Courriels d’alerte', etat: 'inactif', detail: 'désactivés' }
    : dernierEnvoi && !dernierEnvoi.ok ? { nom: 'Courriels d’alerte', etat: 'panne', detail: 'dernier envoi refusé' }
    : { nom: 'Courriels d’alerte', etat: n ? 'ok' : 'panne', detail: n + ' destinataire(s)' });
  const leurres = [leurre('Messagerie', true, (a) => a.portal !== 'vpn-ssl' && a.portal !== 'acces-distant')];
  if (vpnServeur) leurres.push(leurre('VPN SSL', vpnServeur.listening, (a) => a.portal === 'vpn-ssl'));
  if (remoteHosts().length) leurres.push(leurre('Accès distant', true, (a) => a.portal === 'acces-distant'));
  return { leurres, services };
}

// Mise à jour automatique : on regarde toutes les dix minutes ce que le contrôle du serveur a trouvé.
setInterval(() => {
  try {
    const v = installerSiDisponible(maj, cfg.maj?.auto === true, path.join(DATA_DIR, 'maj-auto.json'));
    if (v) journal.noter({ qui: 'automatique', action: 'mise à jour', detail: `installation demandée : ${v}` });
  } catch (e) { console.error('[maj] automatique :', e.message); }
}, 10 * 60000).unref();

// --- Flux temps réel vers la console (Server-Sent Events) ---------------------
// Les consoles ouvertes reçoivent un petit événement à chaque capture : elles se rafraîchissent
// aussitôt et signalent une alerte, sans attendre le prochain sondage. Aucun mot de passe n'y circule.
const fluxClients = new Set();
function diffuserFlux(type, a) {
  if (!fluxClients.size) return;
  const charge = JSON.stringify({ type, id: a && a.id, ts: a && a.ts, urgent: a ? urgent(withRisk1(a)) : false });
  const ligne = `event: capture\ndata: ${charge}\n\n`;
  for (const res of fluxClients) { try { res.write(ligne); } catch { /* client parti */ } }
}
// Risque d'une seule tentative (pour l'urgence du flux), sans recalculer toute la liste.
function withRisk1(a) {
  if (a.risk) return a;
  const all = store.all();
  return { ...a, risk: assessRisk(a, { domaines: domaines(), sameEmailCount: a.email ? all.filter((x) => x.email === a.email).length : 1, sameIpCount: a.ip ? all.filter((x) => x.ip === a.ip).length : 1 }) };
}
setInterval(() => { for (const res of fluxClients) { try { res.write(': ping\n\n'); } catch { /* */ } } }, 25000).unref();
// Noms d'hôte qui servent le portail « accès distant » à la racine (sinon : /acces-distant/).
const remoteHosts = () => (portails.remoteHosts || ['acces.' + domaines()[0]]).map((h) => h.toLowerCase());
// Comptes jamais désactivés automatiquement (admins, comptes de test…), même si validate+autoDisable sont actifs.
const AUTODISABLE_EXCLUDE = new Set();
const disabledOnce = new MapBornee(1000); // compte → résultat du 1er essai (le relais déduplique aussi)
const ECHECS_CODE = new Debit(5, 15 * 60000);      // codes refusés, par compte
const ECHECS_CONSOLE = new Debit(10, 15 * 60000);  // mots de passe refusés, par adresse
const DEBIT_IP = new Debit(Number(cfg.capture.maxPerIpPerMinute) || 30, 60000);
const DEBIT_TOTAL = new Debit(Number(cfg.capture.maxPerMinute) || 300, 60000);
const DEBIT_JOURNAL = new Debit(1, 60000);         // une ligne par minute au plus quand on ignore

// Calcule le risque de chaque tentative en tenant compte des agrégats (nb de tentatives
// par adresse / par IP), puis renvoie une copie enrichie du champ `risk`.
function withRisk(list) {
  const liste = domaines();
  const byEmail = new Map();
  const byIp = new Map();
  for (const a of list) {
    if (a.email) byEmail.set(a.email, (byEmail.get(a.email) || 0) + 1);
    if (a.ip) byIp.set(a.ip, (byIp.get(a.ip) || 0) + 1);
  }
  return list.map((a) => ({
    ...a,
    risk: assessRisk(a, {
      domaines: liste,
      sameEmailCount: a.email ? byEmail.get(a.email) : 1,
      sameIpCount: a.ip ? byIp.get(a.ip) : 1,
    }),
  }));
}

// Agrégats pour la VUE EXÉCUTIVE (synthèse direction) : KPI, courbe temporelle, répartition
// du risque, top pays, top identifiants/mots de passe (tous vs ciblés @orgDomain).
// Hors administrateurs, un mot de passe conservé ne se voit que tronqué : ses deux premiers caractères, suivis
// de points en nombre fixe. Trop court, il est entièrement masqué.
function tronquer(mdp) {
  const c = [...String(mdp)];
  return c.length < 6 ? '••••••' : c.slice(0, 2).join('') + '••••••';
}

function execStats(voirMotsDePasse) {
  const list = withRisk(store.all());
  const mdp = (a) => a.password || (a.passwordLen
    ? `${a.passwordHash ? 'empreinte ' + a.passwordHash : 'masqué'} (${a.passwordLen} car.)` : null);
  const isOrg = (a) => estInterne(a.email);
  const targeted = list.filter(isOrg);

  const uniq = (arr, f) => new Set(arr.map(f).filter(Boolean)).size;
  const topBy = (arr, f, n = 8) => {
    const m = new Map();
    for (const a of arr) { const v = f(a); if (v) m.set(v, (m.get(v) || 0) + 1); }
    return [...m.entries()].sort((x, y) => y[1] - x[1]).slice(0, n).map(([value, count]) => ({ value, count }));
  };

  // Les mots de passe sont comptés entiers, puis tronqués à l'affichage pour qui n'est pas administrateur.
  const conserves = new Set(list.map((a) => a.password).filter(Boolean));
  const topMdp = (arr) => topBy(arr, mdp, 8).map((e) => (!voirMotsDePasse && conserves.has(e.value) ? { ...e, value: tronquer(e.value) } : e));

  // Courbe : tentatives par jour (ordre chronologique)
  const byDay = new Map();
  for (const a of list) { const d = (a.ts || '').slice(0, 10); if (d) byDay.set(d, (byDay.get(d) || 0) + 1); }
  const timeline = [...byDay.entries()].sort((x, y) => (x[0] < y[0] ? -1 : 1)).map(([date, count]) => ({ date, count }));

  // Répartition par niveau de risque
  const riskDist = { faible: 0, moyen: 0, 'élevé': 0, critique: 0 };
  for (const a of list) if (riskDist[a.risk.level] != null) riskDist[a.risk.level]++;

  return {
    org: (cfg.branding && cfg.branding.orgName) || '',
    orgDomain: domaines().join(', '),
    generatedAt: new Date().toISOString(),
    kpi: {
      total: list.length,
      targetedAttempts: targeted.length,
      uniqueTargetedUsers: uniq(targeted, (a) => a.email),
      uniqueIps: uniq(list, (a) => a.ip),
      uniquePasswords: uniq(list, (a) => a.password || a.passwordHash),
      pwnedPasswords: list.filter((a) => (a.pwnedCount || 0) > 0).length,
      critical: list.filter((a) => a.risk.score >= 70).length,
      high: list.filter((a) => a.risk.score >= 45 && a.risk.score < 70).length,
      adFound: uniq(list.filter((a) => a.adAccount && a.adAccount.found), (a) => a.email),
      compromised: list.filter((a) => a.adValid === true).length,
      canaryHits: list.filter((a) => a.canary).length,
    },
    timeline,
    riskDist,
    topCountries: topBy(list, (a) => (a.geo && a.geo.country) || null, 7),
    carteMonde: carteMondeSvg(topBy(list, (a) => (a.geo && a.geo.country) || null, 300).map((e) => ({ country: e.value, count: e.count }))),
    topLoginsAll: topBy(list, (a) => a.username, 8),
    topLoginsTargeted: topBy(targeted, (a) => a.email, 8),
    topPasswordsAll: topMdp(list),
    topPasswordsTargeted: topMdp(targeted),
    gauge: { targeted: targeted.length, targetedLeaked: targeted.filter((a) => (a.pwnedCount || 0) > 0).length },
  };
}

// --- Utilitaires ------------------------------------------------------------
// Relais de confiance : X-Forwarded-For n'est cru que s'il vient d'eux (voir lib/clientip.js).
let RELAIS = creerListe(cfg.capture.trustedProxy);
// Reporte les réglages de capture sur ce qui les a lus au démarrage, et applique aussitôt les durées.
function appliquerCapture() {
  const c = cfg.capture;
  store.keepPlaintext = enClair();
  store.retentionDays = Number(c.retentionDays) || 0;
  store.passwordRetentionDays = Number(c.passwordRetentionDays) || 0;
  store.maxAttempts = Math.max(Number(c.maxAttempts) || 20000, store.all().length);
  DEBIT_IP.max = Number(c.maxPerIpPerMinute) || 30;
  DEBIT_TOTAL.max = Number(c.maxPerMinute) || 300;
  RELAIS = creerListe(c.trustedProxy);
  store.purge();
}
const clientIp = (req) => adresseClient(req.socket.remoteAddress, req.headers['x-forwarded-for'], RELAIS);

function send(res, status, body, headers = {}) {
  res.writeHead(status, {
    ...((HAB.mail[themeMail()] || {}).entetes || { 'Server': 'nginx' }),
    ...headers,
  });
  res.end(body);
}

function render(tplStr, vars) {
  return tplStr.replace(/\{\{(\w+)\}\}/g, (_, k) => (vars[k] != null ? String(vars[k]) : ''));
}

function esc(s) {
  return String(s == null ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

function readBody(req, limit = 64 * 1024) {
  return new Promise((resolve) => {
    let data = ''; let size = 0;
    req.on('data', (c) => {
      size += c.length;
      if (size > limit) { req.destroy(); return; }
      data += c;
    });
    req.on('end', () => resolve(data));
    req.on('error', () => resolve(data));
    req.on('close', () => resolve(data)); // corps trop long ou connexion coupée
  });
}

// Un encodage invalide (« %zz ») est gardé tel quel : il ne doit pas faire échouer la capture.
function decoder(s) {
  const t = s.replace(/\+/g, ' ');
  try { return decodeURIComponent(t); } catch { return t; }
}
function parseForm(body) {
  const out = Object.create(null);
  for (const pair of body.split('&')) {
    if (!pair) continue;
    const i = pair.indexOf('=');
    if (i < 0) continue;
    const k = decoder(pair.slice(0, i));
    const v = decoder(pair.slice(i + 1));
    out[k] = v;
  }
  return out;
}

function timingSafeEqual(a, b) {
  const ba = Buffer.from(String(a)); const bb = Buffer.from(String(b));
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}

// Résout l'utilisateur de la console à partir de l'en-tête Basic.
// Renvoie { user, role } ('admin' = accès complet, 'read' = lecture + notifications) ou null.
// Le compte de config.json est le superadmin « bootstrap » (toujours admin).
function resolveUser(req) {
  const h = req.headers['authorization'] || '';
  const m = /^Basic (.+)$/.exec(h);
  if (!m) return null;
  const dec = Buffer.from(m[1], 'base64').toString('utf8');
  const i = dec.indexOf(':');
  const u = i < 0 ? dec : dec.slice(0, i);
  const p = i < 0 ? '' : dec.slice(i + 1);
  if (BOOTSTRAP_OK && timingSafeEqual(u, cfg.admin.user) && timingSafeEqual(p, cfg.admin.password)) {
    return { user: cfg.admin.user, role: 'admin', builtin: true };
  }
  const au = users.authenticate(u, p);
  return au ? { user: au.login, role: au.role } : null;
}

// --- Enrichissement asynchrone d'une tentative ------------------------------
// Garde-fou : aucune source externe ne doit pouvoir bloquer l'enrichissement.
// Si la promesse ne se résout pas dans `ms`, on rend `fallback` (mur temporel dur,
// même quand un socket reste ouvert sans terminer la réponse — cas où le timeout
// socket natif ne se déclenche jamais).
function withTimeout(promise, ms, fallback) {
  return Promise.race([
    Promise.resolve(promise).catch(() => fallback),
    new Promise((resolve) => setTimeout(() => resolve(fallback), ms)),
  ]);
}

// `password` = saisie en clair, transmise en mémoire le temps des contrôles (jamais écrite ici).
async function enrich(attempt, password) {
  const patch = {};
  // Chaque source est ISOLÉE : son échec (ou son blocage) n'empêche jamais les autres
  // d'aboutir ni l'alerte de partir. On applique l'enrichissement rapide d'abord (visible
  // tout de suite dans la console), puis l'AD (borné), puis le mail — APRÈS tous les tests.
  const run = async (name, cond, fn) => {
    if (!cond) return;
    try { await fn(); } catch (e) { console.error(`[enrich:${name}]`, e.message); }
  };

  // Mot de passe fuité ? (compteur HIBP, gratuit, k-anonymat)
  await run('pwned', cfg.enrichment.pwnedPasswords && password, async () => {
    const cle = empreinte(password);
    patch.pwnedCount = store.pwCache.has(cle)
      ? store.pwCache.get(cle).count
      : (await withTimeout(pwnedPasswordCount(password), 12000, { count: null })).count;
    if (patch.pwnedCount != null) store.pwCache.set(cle, { count: patch.pwnedCount });
  });

  // Réputation de l'adresse (MX, jetable, fuites HIBP si clé)
  await run('reputation', !!attempt.email, async () => {
    patch.reputation = store.emailCache.has(attempt.email)
      ? store.emailCache.get(attempt.email)
      : await withTimeout(emailReputation(attempt.email, {
          hibpBreaches: cfg.enrichment.hibpBreaches, hibpApiKey: cfg.enrichment.hibpApiKey,
        }), 15000, null);
  });

  // Géoloc / ASN de l'IP
  await run('geo', cfg.enrichment.geoip && attempt.ip, async () => {
    patch.geo = store.geoCache.has(attempt.ip)
      ? store.geoCache.get(attempt.ip)
      : await withTimeout(geoLookup(attempt.ip), 12000, null);
  });

  // Réputation IP en direct (AbuseIPDB)
  await run('abuseipdb', cfg.enrichment.abuseipdb && cfg.enrichment.abuseipdbKey && attempt.ip, async () => {
    patch.ipRep = (store.ipRepCache && store.ipRepCache.has(attempt.ip))
      ? store.ipRepCache.get(attempt.ip)
      : await withTimeout(ipReputation(attempt.ip, { abuseKey: cfg.enrichment.abuseipdbKey }), 12000, null);
    if (store.ipRepCache && patch.ipRep) store.ipRepCache.set(attempt.ip, patch.ipRep);
  });

  // Réputation IP multi-sources GRATUITE (DNSBL, Tor, GreyNoise, StopForumSpam, VirusTotal, OTX).
  await run('ipintel', ipIntelEnabled(cfg.ipIntel) && attempt.ip, async () => {
    patch.ipIntel = store.ipIntelCache.has(attempt.ip)
      ? store.ipIntelCache.get(attempt.ip)
      : await withTimeout(ipIntel(cfg.ipIntel, attempt.ip), 15000, { checked: false });
    if (patch.ipIntel && patch.ipIntel.checked) store.ipIntelCache.set(attempt.ip, patch.ipIntel);
  });

  // Fuites par PAIRE identifiant↔mot de passe (multi-sources). Limité aux adresses INTERNES
  // (@orgDomain) ; une requête par adresse (cache mémoire), puis comparaison locale du mot de
  // passe capturé à l'ensemble des mots de passe fuités du compte.
  await run('credleak', !attempt.canary && credLeakEnabled(cfg.credLeak) && estInterne(attempt.email), async () => {
    let gathered = store.credLeakCache.get(attempt.email);
    if (!gathered) {
      gathered = await withTimeout(credLeakGather(cfg.credLeak, attempt.email), 20000, { checked: false });
      if (gathered.checked) store.credLeakCache.set(attempt.email, gathered);
    }
    patch.credLeak = credLeakResult(gathered, password);
    if (patch.credLeak.pairMatch) console.log(`[credleak] match de paire : ${JSON.stringify(attempt.email)} (mot de passe capturé présent dans une fuite connue de ce compte)`);
  });

  // Enrichissement rapide disponible tout de suite dans la console (l'AD, plus lent, suit).
  store.update(attempt.id, patch);

  // Validation annuaire via le RELAIS AD (le honeypot ne parle qu'au broker, jamais à l'API annuaire).
  // 1) lookup = le compte existe-t-il ? (lecture seule). 2) bind seulement si le compte est éligible
  // et que `validate` est activé — garde-fous anti-lockout côté broker. Chaque appel est BORNÉ par
  // un mur temporel dur : un relais qui ne répond pas ne doit jamais bloquer l'alerte.
  const adcfg = cfg.adCheck;
  await run('ad', !attempt.canary && !!(adcfg && adcfg.enabled), async () => {
    const ident = attempt.email || attempt.username;
    const look = await withTimeout(adLookup(adcfg, ident), 12000, { checked: false, found: false, error: 'timeout' });
    patch.adAccount = look;
    if (adcfg.validate && look.found && look.enabled !== false && !look.locked && password) {
      const r = await withTimeout(adAuthenticate(adcfg, look.sAMAccountName || attempt.username, password), 12000, { valid: null, skipped: 'timeout' });
      patch.adValid = r.valid === true;
      // Contrôle non effectué (garde-fou du relais) ≠ mot de passe invalide.
      patch.adAuth = { valid: r.skipped ? null : r.valid, skipped: r.skipped || null };
      if (r.valid === true) {
        console.log(`[ad] COMPTE COMPROMIS confirmé : ${look.sAMAccountName} (mot de passe valide)`);
        // Désactivation automatique — option admin, DÉSACTIVÉE par défaut. Double garde-fou :
        // liste d'exclusion locale (texte admin) + le relais a lui-même son propre mode "dryRun"
        // (simulation, aucun appel réel à l'API annuaire tant qu'il n'est pas explicitement levé).
        if (adcfg.autoDisable) {
          const sam = String(look.sAMAccountName || '').toLowerCase();
          const excl = String(adcfg.autoDisableExclude || '').toLowerCase().split(',').map((s) => s.trim()).filter(Boolean);
          if (excl.includes(sam) || AUTODISABLE_EXCLUDE.has(sam)) {
            console.log(`[ad] auto-désactivation IGNORÉE (compte exclu) : ${look.sAMAccountName}`);
            patch.adDisabled = { disabled: false, skipped: 'excluded' };
          } else if (disabledOnce.has(sam)) {
            // Pas de nouvel essai : on rappelle le résultat du premier, qui a pu être une simulation ou un échec.
            patch.adDisabled = { ...disabledOnce.get(sam), cached: true };
          } else {
            disabledOnce.set(sam, { disabled: false, skipped: 'en cours' });
            const dr = await withTimeout(adDisable(adcfg, look.sAMAccountName), 12000, { disabled: false, skipped: 'timeout' });
            patch.adDisabled = dr;
            disabledOnce.set(sam, dr);
            console.log(`[ad] ==== ${dr.dryRun ? 'SIMULATION désactivation (dryRun côté relais)' : (dr.disabled ? 'COMPTE DÉSACTIVÉ' : 'échec désactivation')} : ${look.sAMAccountName} ====`, JSON.stringify(dr));
          }
        }
      }
    }
    store.update(attempt.id, patch);
  });

  // Tous les tests sont terminés → l'alerte e-mail part maintenant, complète.
  maybeAlert(attempt).catch((e) => console.error('[mail] alerte', e.message));
  diffuserSiem(attempt);
  diffuserFlux('maj', attempt);
  // Remontée au collecteur central (non bloquante, jamais de mot de passe transmis ; le client gère « désactivé »).
  pousserCapture(cfg.collecteur, store.all().findLast((x) => x.id === attempt.id) || attempt)
    .then((r) => { if (cfg.collecteur && cfg.collecteur.enabled && r && !r.envoye) console.warn('[collecteur]', r.raison); });
}

// Envoi d'une capture au SIEM (CEF/syslog), sans bloquer ni faire échouer la capture.
function diffuserSiem(a) {
  const c = cfg.diffusion && cfg.diffusion.siem;
  if (!c || !c.enabled || !(c.relais || c.host)) return;
  const all = store.all();
  const risk = assessRisk(a, { domaines: domaines(), sameEmailCount: a.email ? all.filter((x) => x.email === a.email).length : 1, sameIpCount: a.ip ? all.filter((x) => x.ip === a.ip).length : 1 });
  const ligne = ligneCef({ ...a, risk }, { version: VERSION, org: cfg.branding.orgName || 'Honeypot' });
  // « relais » : la ligne part par le relais d'annuaire, qui la remet au SIEM sur le réseau interne.
  (c.relais ? versRelais(cfg.adCheck, '/siem', { ligne }) : envoyerSyslog(c, ligne)).catch(() => {});
}

// --- Alerte e-mail sur tentative à risque -----------------------------------
const lastAlert = new MapBornee(5000); // clé (email|ip) -> timestamp, pour limiter le flux
async function maybeAlert(a) {
  const m = cfg.mail;
  if (!m || !m.enabled) return;
  const all = store.all();
  const sameEmail = a.email ? all.filter((x) => x.email === a.email).length : 1;
  const sameIp = a.ip ? all.filter((x) => x.ip === a.ip).length : 1;
  const risk = assessRisk(a, { domaines: domaines(), sameEmailCount: sameEmail, sameIpCount: sameIp });
  if (!a.canary && risk.score < (m.alertMinRisk != null ? m.alertMinRisk : 70)) return;
  const key = a.canary ? `canari:${a.canary.id}:${a.ip}` : (a.email || a.ip || 'x');
  const now = Date.now();
  if (now - (lastAlert.get(key) || 0) < (m.throttleMinutes || 15) * 60000) return;
  lastAlert.set(key, now);
  // Destinataires = liste fixe mail.to + comptes console « notifications activées ».
  const to = users.notifyRecipients();
  try {
    await sendMail({ ...m, to }, { subject: a.canary
      ? `[Honeypot] PIÈGE DÉCLENCHÉ — identifiant canari rejoué depuis ${a.ip}`
      : `[Honeypot ${NOM_PORTAIL[a.portal] || 'Messagerie'}] Tentative à risque ${risk.score}/100 — ${a.email || a.ip}`, html: alertHtml(a, risk) });
    dernierEnvoi = { le: new Date().toISOString(), ok: true };
    console.log(`[mail] alerte envoyée (${key}, risque ${risk.score}, ${to.length} destinataire(s))`);
  } catch (e) {
    dernierEnvoi = { le: new Date().toISOString(), ok: false, detail: e.message };
    console.error('[mail] échec envoi :', e.message);
  }
}

const NOM_PORTAIL = { 'acces-distant': 'Accès distant', 'vpn-ssl': 'VPN SSL' };

// Le mot de passe saisi ne part jamais par courriel : il se consulte dans la console, s'il est conservé.
function alertHtml(a, risk) {
  const g = a.geo || {}; const rep = a.reputation || {};
  const li = risk.reasons.map((r) => `<li><b>+${r.pts}</b> ${esc(r.label)}</li>`).join('');
  const breaches = (rep.breaches || []).map((b) => (typeof b === 'string' ? b : `${b.name}${b.date ? ' (' + b.date + ')' : ''}`)).join(', ');
  return `<div style="font-family:Segoe UI,Arial,sans-serif;max-width:640px">
    <h2 style="color:#c1272d;margin:0 0 4px">⚠️ Honeypot — risque ${risk.score}/100 (${esc(risk.level)})</h2>
    <p style="margin:0 0 12px;color:#444">${esc(risk.verdict || '')}</p>
    ${a.canary ? `<p style="background:#fdecec;padding:8px 10px"><b>Identifiant canari rejoué</b> (${esc(a.canary.kind)}). Emplacement semé : ${esc(a.canary.location || 'non renseigné')}</p>` : ''}
    ${a.adDisabled && a.adDisabled.disabled ? '<p style="background:#fdecec;padding:8px 10px"><b>Compte désactivé automatiquement</b> par le honeypot (option admin).</p>' : ''}
    ${a.adDisabled && a.adDisabled.dryRun ? '<p style="background:#fff6e0;padding:8px 10px"><b>Simulation</b> : le compte AURAIT été désactivé (mode simulation du relais, aucune action réelle).</p>' : ''}
    <p style="margin:0 0 8px">Portail : ${NOM_PORTAIL[a.portal] || 'Messagerie'}</p>
    <table style="border-collapse:collapse;font-size:14px">
      <tr><td style="color:#666;padding:2px 10px 2px 0">Date</td><td>${esc((a.ts || '').replace('T', ' ').slice(0, 19))} UTC</td></tr>
      <tr><td style="color:#666;padding:2px 10px 2px 0">Identifiant</td><td>${esc(a.username || '')} → <b>${esc(a.email || '')}</b></td></tr>
      <tr><td style="color:#666;padding:2px 10px 2px 0">Mot de passe</td><td>${a.passwordLen || 0} caractères ${a.pwnedCount > 0 ? '<b style="color:#c1272d">(fuité ×' + a.pwnedCount.toLocaleString('fr') + ')</b>' : ''}</td></tr>
      <tr><td style="color:#666;padding:2px 10px 2px 0">Source</td><td>${esc(a.ip || '')} — ${esc([g.city, g.country].filter(Boolean).join(', ') || '?')} ${esc(g.as || '')}</td></tr>
      ${breaches ? `<tr><td style="color:#666;padding:2px 10px 2px 0">Fuites adresse</td><td>${esc(breaches)}</td></tr>` : ''}
    </table>
    <p style="color:#666;font-size:13px;margin:12px 0 4px"><b>Pourquoi ce score</b></p>
    <ul style="margin:0;padding-left:18px;font-size:13px;color:#333">${li}</ul>
  </div>`;
}

// --- Normalisation de l'identifiant saisi -----------------------------------
// Les attaquants saisissent « DOMAINE\user », « user », ou « user@domaine ».
function extractEmail(username, orgDomain) {
  const u = String(username || '').trim();
  if (/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(u)) return u.toLowerCase();
  const bare = u.includes('\\') ? u.split('\\').pop() : u;
  if (orgDomain && bare && !bare.includes('@')) return (bare + '@' + orgDomain).toLowerCase();
  return null;
}

// --- Routeur ----------------------------------------------------------------
const estConsole = (p) => p === adminPath || p.startsWith(adminPath + '/');

async function handle(req, res) {
  const url = new URL(req.url, 'http://localhost');
  const p = url.pathname;

  // Console d'administration (404 ici si elle a son propre port)
  if (!ADMIN_PORT && estConsole(p)) {
    return handleAdmin(req, res, p);
  }

  // Second leurre : portail « accès distant » au nom de l'organisation.
  const onRemoteHost = remoteHosts().includes(String(req.headers.host || '').split(':')[0].toLowerCase());
  if (p === '/acces-distant' || p === '/acces-distant/' || (onRemoteHost && p === '/')) {
    return serveRemote(res, url.searchParams.get('erreur') === '1');
  }
  if (p === '/acces-distant/auth' && req.method === 'POST') {
    return handleLogin(req, res, 'acces-distant');
  }

  // Ressources statiques du thème OWA (polices, favicon…), servies depuis public/ à
  // l'identique du vrai service. Protégé contre la traversée de répertoire.
  if ((p.startsWith('/owa/auth/') && p !== '/owa/auth/logon.aspx') || p === '/favicon.ico') {
    return serveStatic(req, res, p);
  }

  if (p === '/robots.txt') {
    return send(res, 200, ROBOTS, { 'Content-Type': 'text/plain; charset=utf-8' });
  }

  // Healthcheck (comme le vrai OWA)
  if (p === '/owa/healthcheck.htm') {
    return send(res, 200, (HAB.mail[themeMail()] || {}).sonde || 'OK', { 'Content-Type': 'text/html' });
  }

  // Racine → /owa/
  if (p === '/' || p === '/owa' ) {
    return send(res, 302, '', { 'Location': '/owa/' });
  }

  // /owa/ → logon
  if (p === '/owa/' || p === '/ecp/' || p === '/ecp') {
    const dest = 'https://' + (req.headers.host || MAIL_HOST) + p;
    return send(res, 302, '', {
      'Location': `/owa/auth/logon.aspx?url=${encodeURIComponent(dest)}&reason=0`,
    });
  }

  // Page de connexion
  if (p === '/owa/auth/logon.aspx') {
    const reason = url.searchParams.get('reason') || '0';
    return serveLogin(req, res, reason);
  }

  // Soumission du formulaire
  if (p === '/owa/auth.owa' && req.method === 'POST') {
    return handleLogin(req, res);
  }

  // Tout le reste ressemble à IIS
  return send(res, 404, '', { 'Content-Type': 'text/html' });
}

function pageNeutre(titre, action, error) {
  return render(neutralTpl, {
    titre: esc(titre), action, org: esc(cfg.branding.orgName || ''), errorAttr: error ? 'style="display:block"' : '',
  });
}

function serveLogin(req, res, reason) {
  if (themeMail() === 'neutre') {
    return send(res, 200, pageNeutre((portails.mail && portails.mail.title) || 'Messagerie', '/owa/auth.owa', reason === '2'), {
      'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-cache, no-store', 'X-Frame-Options': 'SAMEORIGIN',
    });
  }
  // Copie exacte de la vraie page ; reason=2 affiche l'erreur d'identifiants native.
  // La classe de mise en page est choisie selon l'appareil (poste/tablette/téléphone).
  const set = loginVariantsParTheme[themeMail()][reason === '2' ? '2' : '0'];
  const body = set[owaDeviceClass(req.headers['user-agent'])] || set.mouse;
  send(res, 200, body, {
    'Content-Type': 'text/html; charset=utf-8',
    'Cache-Control': 'no-cache, no-store',
    'Expires': '-1',
    'Pragma': 'no-cache',
    'X-Frame-Options': 'SAMEORIGIN',
    'X-AspNet-Version': '4.0.30319',
    'X-OWA-Version': '15.2.2562.57',
  });
}

function serveRemote(res, error) {
  send(res, 200, render(remoteTpl, { org: esc(cfg.branding.orgName || ''), errorAttr: error ? 'style="display:block"' : '' }), {
    'Content-Type': 'text/html; charset=utf-8',
    'Cache-Control': 'no-cache, no-store',
    'X-Frame-Options': 'SAMEORIGIN',
  });
}

function serveStatic(req, res, p) {
  if (themeMail() === 'neutre') return send(res, 404, '');
  const rel = p.replace(/^\/+/, '').split('?')[0];
  const full = path.normalize(path.join(PUBLIC_DIR, rel));
  if (!full.startsWith(PUBLIC_DIR + path.sep)) return send(res, 404, '');
  fs.readFile(full, (err, buf) => {
    if (err) return send(res, 404, '');
    const ext = path.extname(full).toLowerCase();
    send(res, 200, buf, {
      'Content-Type': MIME[ext] || 'application/octet-stream',
      'Cache-Control': 'public,max-age=2592000',
    });
  });
}

async function handleLogin(req, res, portal = 'owa', preParsed = null) {
  const body = preParsed ? '' : await readBody(req);
  const form = preParsed ? { username: preParsed.username, password: preParsed.password } : parseForm(body);
  const ip = clientIp(req);
  const coupe = (v, n) => (v == null ? null : String(v).slice(0, n)); // un champ ne remplit pas le disque
  const saisi = String(form.password || form.passwordText || '');
  const password = coupe(saisi, 256);

  const attempt = {
    id: crypto.randomUUID(),
    ts: new Date().toISOString(),
    portal,
    ip,
    xff: coupe(req.headers['x-forwarded-for'] || null, 512),
    ua: coupe(req.headers['user-agent'] || null, 512),
    username: coupe(form.username || form.userName || '', 256),
    password: enClair() ? password : null,
    passwordLen: saisi.length,
    passwordHash: saisi ? empreinte(saisi).slice(0, 8) : null,
    passwordStrong: estRealiste(password),
    politique: verifierPolitique(cfg.passwordPolicy, saisi, form.username || form.userName),
    email: null,
    destination: coupe(form.destination || null, 512),
    pwnedCount: null,
    reputation: null,
    geo: null,
  };
  attempt.email = extractEmail(attempt.username, domaines()[0]);
  if (portal !== 'owa') attempt.portal = portal;
  // Comparaison faite ici, sur la saisie brute : elle vaut même si le mot de passe n'est pas stocké.
  attempt.canary = canaries.match(attempt.username, saisi);
  if (attempt.canary) console.log(`[canari] identifiant piège rejoué (${attempt.canary.kind}) depuis ${ip}`);

  // Au-delà du débit admis, la tentative reçoit la même réponse mais n'est ni enregistrée ni contrôlée.
  // Un canari a ses propres compteurs : le bruit ne peut pas le masquer.
  const file = attempt.canary ? 'canari' : 'courant';
  if (DEBIT_IP.prendre(`${file}:${ip}`) && DEBIT_TOTAL.prendre(file)) {
    store.add(attempt);
    diffuserFlux('capture', attempt);
    // Enrichissement en tâche de fond : ne bloque pas la réponse à l'attaquant.
    enrich(attempt, password).catch((e) => console.error('enrich error', e));
    // JSON.stringify : un retour à la ligne saisi ne peut pas forger une ligne de journal.
    console.log(`[capture] ${attempt.ts} ip=${ip} user=${JSON.stringify(attempt.username)} len=${attempt.passwordLen}`);
  } else if (DEBIT_JOURNAL.prendre('ignore')) {
    console.warn(`[capture] débit dépassé (dernière adresse : ${ip}) : tentatives ignorées`);
  }

  // On renvoie une erreur de connexion crédible → l'attaquant réessaie (= plus de capture).
  if (portal === 'acces-distant') return send(res, 302, '', { 'Location': '/acces-distant/?erreur=1' });
  if (portal === 'vpn-ssl' && themeVpn() === 'neutre') return send(res, 302, '', { 'Location': '/remote/login?erreur=1' });
  if (portal === 'vpn-ssl') {
    // Réponse texte façon protocole SSL VPN (indicatif) : échec systématique → l'attaquant retente,
    // donc davantage de captures. Aucune donnée utile n'est jamais renvoyée.
    return send(res, 200, 'ret=1,reason=-1,err=1', { 'Content-Type': 'text/plain; charset=utf-8' });
  }
  send(res, 302, '', {
    'Location': `/owa/auth/logon.aspx?url=${encodeURIComponent('https://' + (req.headers.host || MAIL_HOST) + '/owa/')}&reason=2`,
  });
}

// --- Console d'administration ------------------------------------------------
// Une page tierce ouverte par un administrateur ne doit pas pouvoir agir à sa place (CSRF).
function memeOrigine(req) {
  const site = req.headers['sec-fetch-site'];
  if (site) return site === 'same-origin' || site === 'none';
  if (!req.headers.origin) return true; // hors navigateur (curl, script)
  try {
    const hote = new URL(req.headers.origin).host;
    return hote === req.headers.host || hote === req.headers['x-forwarded-host'];
  } catch { return false; }
}

const PROTECTION_CONSOLE = {
  'X-Frame-Options': 'DENY',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer', // le chemin secret ne fuit pas par les liens
  'X-Robots-Tag': 'noindex, nofollow, noarchive, nosnippet', // jamais indexée (son chemin n'est pas dans robots.txt)
  'Content-Security-Policy': "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
};

const mfaTpl = tpl('mfa.html');
const cookie = (req, nom) => (String(req.headers.cookie || '').split(';').map((c) => c.trim()).find((c) => c.startsWith(nom + '=')) || '').slice(nom.length + 1);

// Vrai si la session a déjà donné son code. Sinon répond ici : page de saisie (et d'inscription la première fois).
function secondFacteur(req, res, sub, { auth, ip, body }) {
  const login = auth.user;
  if (sub !== '/mfa' && mfa.sessionValide(login, cookie(req, 'hp_mfa'))) return true;
  if (sub.startsWith('/api/')) {
    send(res, 401, JSON.stringify({ error: 'code de vérification demandé', mfa: true }), { 'Content-Type': 'application/json; charset=utf-8' });
    return false;
  }
  let erreur = '';
  if (sub === '/mfa' && req.method === 'POST') {
    const qui = { qui: login, role: auth.role, ip };
    if (ECHECS_CODE.atteint(login)) erreur = 'Trop de codes refusés. Réessayez dans 15 minutes.';
    else {
      const nouveau = !mfa.actif(login);
      if (mfa.verifier(login, parseForm(body).code)) {
        ECHECS_CODE.oublier(login);
        if (nouveau) journal.noter({ ...qui, action: 'double authentification activée' });
        const sur = cfg.https?.enabled || req.headers['x-forwarded-proto'] === 'https' ? '; Secure' : '';
        send(res, 303, '', { 'Location': adminPath + '/', 'Set-Cookie': `hp_mfa=${mfa.session(login)}; Path=${adminPath}; Max-Age=${DUREE_SESSION}; HttpOnly; SameSite=Strict${sur}` });
        return false;
      }
      ECHECS_CODE.prendre(login);
      journal.noter({ ...qui, action: 'code refusé', ok: false });
      erreur = 'Code refusé. Vérifiez l’heure de votre téléphone et saisissez le code affiché.';
    }
  }
  let inscription = '';
  if (!mfa.actif(login)) {
    const secret = mfa.inscription(login);
    const emetteur = encodeURIComponent(`Honeypot ${cfg.branding.orgName || ''}`.trim());
    const lien = `otpauth://totp/${emetteur}:${encodeURIComponent(login)}?secret=${secret}&issuer=${emetteur}`;
    inscription = `<p>Première connexion : ajoutez ce compte dans une application d’authentification (Microsoft Authenticator, Google Authenticator…) en scannant ce QR code.</p>${qrSvg(lien, 'QR code à scanner avec l’application d’authentification')}<p>Vous consultez cette page sur le téléphone ? <a href="${esc(lien)}">Ouvrez l’application</a>, ou saisissez cette clé :</p><code>${secret.match(/.{1,4}/g).join(' ')}</code>`;
  }
  send(res, 200, render(mfaTpl, { base: esc(adminPath), erreur: esc(erreur), inscription }), { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', 'Referrer-Policy': 'same-origin' });
  return false;
}

async function handleAdmin(req, res, p) {
  for (const [k, v] of Object.entries(PROTECTION_CONSOLE)) res.setHeader(k, v);
  const ip = clientIp(req);
  if (ECHECS_CONSOLE.atteint(ip)) {
    return send(res, 429, 'Trop de tentatives. Réessayez dans 15 minutes.', { 'Content-Type': 'text/plain; charset=utf-8', 'Retry-After': '900' });
  }
  // Liste de blocage pour le pare-feu : jetée par URL, protégée par un jeton, jamais indexée, sans session console.
  const sousChemin = p.slice(adminPath.length) || '/';
  if (sousChemin === '/blocklist.txt') return serveBlocklist(req, res);

  const auth = resolveUser(req);
  if (!auth && req.headers.authorization) {
    ECHECS_CONSOLE.prendre(ip);
    journal.noter({ ip, action: 'connexion refusée', ok: false });
    console.warn(`[console] connexion refusée depuis ${ip}`);
  }
  if (!auth) {
    return send(res, 401, 'Authentification requise', {
      'WWW-Authenticate': 'Basic realm="Restricted"',
      'Content-Type': 'text/plain; charset=utf-8',
    });
  }
  const isAdmin = auth.role === 'admin';
  const qui = { qui: auth.user, role: auth.role, ip };
  const noter = (action, detail) => journal.noter({ ...qui, action, detail });
  const json = { 'Content-Type': 'application/json; charset=utf-8' };
  const forbid = () => send(res, 403, JSON.stringify({ error: 'forbidden', need: 'admin' }), json);

  const sub = p.slice(adminPath.length) || '/';
  if ((req.method !== 'GET' || sub === '/api/test-mail') && !memeOrigine(req)) {
    return send(res, 403, JSON.stringify({ error: 'origine refusée' }), json);
  }

  if (MFA && isAdmin && !secondFacteur(req, res, sub, { auth, ip, body: sub === '/mfa' && req.method === 'POST' ? await readBody(req) : '' })) return;
  journal.acces(qui);

  // Identité de l'utilisateur courant (l'UI s'adapte au rôle)
  if (sub === '/api/me') return send(res, 200, JSON.stringify({ user: auth.user, role: auth.role, version: VERSION, depot: depot(), sondes: sondesActives(reglageSondes(cfg)), ...A_PROPOS }), json);
  if (sub === '/api/nouveautes') return send(res, 200, JSON.stringify({ version: VERSION, versions: NOUVEAUTES }), json);

  // Flux temps réel : la console s'abonne ici (Server-Sent Events). Connexion longue, gérée à part de send().
  if (sub === '/api/flux') {
    res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-store', 'Connection': 'keep-alive', 'X-Accel-Buffering': 'no' });
    res.write('retry: 10000\n\n');
    fluxClients.add(res);
    req.on('close', () => fluxClients.delete(res));
    return;
  }

  // Sessions d'attaque : tentatives regroupées par IP et par rafale.
  // Sondes du réseau interne, lues à la demande au collecteur (jamais enregistrées ici).
  if (sub === '/api/sondes') return send(res, 200, JSON.stringify(await lireSondes(reglageSondes(cfg))), json);
  if (sub === '/api/sessions') return send(res, 200, JSON.stringify({ sessions: grouperSessions(withRisk(store.all())) }), json);

  // --- Vue exécutive (synthèse direction) — accessible à tout compte authentifié ---
  if (sub === '/api/exec') {
    return send(res, 200, JSON.stringify({ ...execStats(isAdmin), etat: await etatLeurres() }), { ...json, 'Cache-Control': 'no-store' });
  }

  // --- Clés & intégrations (réservé à l'admin complet) ---
  // Les secrets ne sont jamais renvoyés en clair (aperçu masqué uniquement).
  if (sub === '/api/settings' && req.method === 'GET') {
    if (!isAdmin) return forbid();
    return send(res, 200, JSON.stringify({ settings: settings.view(), habillages: listerHabillages(HAB) }), { ...json, 'Cache-Control': 'no-store' });
  }
  if (sub === '/api/settings' && req.method === 'POST') {
    if (!isAdmin) return forbid();
    let d = {};
    const body = await readBody(req);
    try { d = JSON.parse(body) || {}; } catch { d = parseForm(body); }
    try {
      const view = settings.update(d, (c) => noter('réglages modifiés', c.join(' ; ')));
      appliquerCapture();
      return send(res, 200, JSON.stringify({ ok: true, settings: view }), json);
    } catch (e) {
      return send(res, 400, JSON.stringify({ ok: false, error: e.message }), json);
    }
  }
  // --- Alertes traitées : gardé sur le serveur, avec qui et quand (réservé à l'admin complet) ---
  if (sub === '/api/attempts/traiter' && req.method === 'POST') {
    if (!isAdmin) return forbid();
    let d = {};
    try { d = JSON.parse(await readBody(req)) || {}; } catch { /* refusé plus bas */ }
    if (!Array.isArray(d.ids) || !d.ids.length || d.ids.length > 500) return send(res, 400, JSON.stringify({ ok: false, error: 'liste attendue' }), json);
    const voulus = new Set(d.ids);
    const traite = d.traite === false ? null : { par: auth.user, le: new Date().toISOString() };
    const ids = store.all().filter((a) => voulus.has(a.id)).map((a) => a.id);
    for (const id of ids) store.update(id, { traite });
    if (ids.length) noter(traite ? 'alerte traitée' : 'alerte rouverte', ids.length > 5 ? ids.length + ' alertes' : ids.join(', '));
    return send(res, 200, JSON.stringify({ ok: true, n: ids.length, traite }), json);
  }
  if (sub === '/api/resume' && req.method === 'POST') {
    if (!isAdmin) return forbid();
    try {
      const to = await envoyerResume();
      noter('résumé envoyé', to.length + ' destinataire(s)');
      return send(res, 200, JSON.stringify({ ok: true, to: to.join(', ') }), json);
    } catch (e) {
      return send(res, 400, JSON.stringify({ ok: false, error: e.message }), json);
    }
  }
  // --- Aperçu d'un habillage (réservé à l'admin complet) ---
  if (sub.startsWith('/api/habillages/apercu/')) {
    if (!isAdmin) return forbid();
    const [, , , , type, id] = sub.split('/');
    const hab = (type === 'mail' || type === 'vpn') && HAB[type][id];
    const f = hab && ['apercu.png', 'apercu.jpg'].map((n) => path.join(hab.dossier, n)).find((p) => fs.existsSync(p));
    if (!f) return send(res, 404, '');
    return send(res, 200, fs.readFileSync(f), { 'Content-Type': f.endsWith('.png') ? 'image/png' : 'image/jpeg', 'Cache-Control': 'private, max-age=3600' });
  }
  // --- Journal des accès et des modifications (réservé à l'admin complet, en lecture seule) ---
  if (sub === '/api/journal' && req.method === 'GET') {
    if (!isAdmin) return forbid();
    return send(res, 200, JSON.stringify({ journal: journal.lire(), jours: journal.jours }), { ...json, 'Cache-Control': 'no-store' });
  }
  // --- Mise à jour (réservé à l'admin complet) : la console dépose une demande, le serveur la traite (lib/maj.js) ---
  if (sub === '/api/maj' && req.method === 'GET') {
    if (!isAdmin) return forbid();
    return send(res, 200, JSON.stringify(maj.etat()), { ...json, 'Cache-Control': 'no-store' });
  }
  if (sub === '/api/maj' && req.method === 'POST') {
    if (!isAdmin) return forbid();
    let d = {};
    try { d = JSON.parse(await readBody(req)) || {}; } catch { /* refusé plus bas */ }
    try { maj.demander(d.action, auth.user); } catch (e) { return send(res, 400, JSON.stringify({ ok: false, error: e.message }), json); }
    console.log(`[console] ${d.action} demandé par ${String(auth.user).replace(/[^\w.@-]/g, '_')}`);
    noter('mise à jour', d.action);
    return send(res, 200, JSON.stringify({ ok: true }), json);
  }
  // --- Identifiants canari (réservé à l'admin complet) ---
  if (sub === '/api/canaries' && req.method === 'GET') {
    if (!isAdmin) return forbid();
    return send(res, 200, JSON.stringify({ canaries: canaries.list(), suggestion: canaries.suggest() }), { ...json, 'Cache-Control': 'no-store' });
  }
  if (sub === '/api/canaries' && req.method === 'POST') {
    if (!isAdmin) return forbid();
    let d = {};
    const body = await readBody(req);
    try { d = JSON.parse(body) || {}; } catch { d = parseForm(body); }
    try {
      // Un canari ne doit pas porter l'identifiant d'un vrai agent.
      const look = await withTimeout(adLookup(cfg.adCheck, extractEmail(d.username, domaines()[0]) || d.username), 8000, { checked: false });
      if (look.found && !d.force) throw new Error(`« ${d.username} » correspond à un compte réel de l'AD : choisir un autre identifiant`);
      canaries.create(d);
      noter('canari créé', d.username);
      return send(res, 200, JSON.stringify({ ok: true, canaries: canaries.list() }), json);
    } catch (e) {
      return send(res, 400, JSON.stringify({ ok: false, error: e.message }), json);
    }
  }
  if (req.method === 'POST' && sub.startsWith('/api/canaries/') && sub.endsWith('/delete')) {
    if (!isAdmin) return forbid();
    const id = decodeURIComponent(sub.slice('/api/canaries/'.length, -'/delete'.length));
    const cible = canaries.list().find((c) => c.id === id);
    const ok = canaries.remove(id);
    if (ok) noter('canari supprimé', cible.username);
    return send(res, ok ? 200 : 404, JSON.stringify({ ok, canaries: canaries.list() }), json);
  }

  if (sub === '/exec' || sub === '/exec/') {
    return send(res, 200, render(consoleTpl, {
      base: esc(adminPath), jbase: JSON.stringify(adminPath), org: esc(cfg.branding.orgName || ''),
    }), { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
  }

  // Console détaillée (tableau des tentatives) — désormais sous /detail ;
  // la racine de la console affiche la vue exécutive par défaut (voir le catch-all plus bas).
  if (sub === '/detail' || sub === '/detail/') {
    return send(res, 200, render(consoleTpl, {
      base: esc(adminPath), jbase: JSON.stringify(adminPath), org: esc(cfg.branding.orgName || ''), domaine: esc(domaines().join(', ')),
    }), { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
  }

  // --- Gestion des comptes console (réservée à l'admin complet) ---
  if (sub === '/api/users' && req.method === 'GET') {
    if (!isAdmin) return forbid();
    return send(res, 200, JSON.stringify({ users: users.list() }), json);
  }
  if (sub === '/api/users' && req.method === 'POST') {
    if (!isAdmin) return forbid();
    let d = {};
    const body = await readBody(req);
    try { d = JSON.parse(body) || {}; } catch { d = parseForm(body); }
    try {
      users.create({ login: d.login, password: d.password, email: d.email, role: d.role,
        notify: d.notify === true || d.notify === 'on' || d.notify === 'true' });
      noter('compte créé', `${d.login} (${d.role === 'admin' ? 'administrateur' : 'lecture'})`);
      return send(res, 200, JSON.stringify({ ok: true, users: users.list() }), json);
    } catch (e) {
      return send(res, 400, JSON.stringify({ ok: false, error: e.message }), json);
    }
  }
  if (req.method === 'POST' && sub.startsWith('/api/users/') && sub.endsWith('/delete')) {
    if (!isAdmin) return forbid();
    const login = decodeURIComponent(sub.slice('/api/users/'.length, -'/delete'.length));
    const ok = users.remove(login);
    if (ok) { mfa.retirer(login); noter('compte supprimé', login); }
    return send(res, ok ? 200 : 404, JSON.stringify({ ok, login, users: users.list() }), json);
  }

  // Suppression d'une tentative — réservée aux admins (un compte « lecture » ne supprime pas).
  // Deux formes : DELETE /api/attempts/:id (direct) ET POST /api/attempts/:id/delete
  // — car derrière un WAF/reverse-proxy , la méthode DELETE est souvent bloquée.
  if (req.method === 'DELETE' && sub.startsWith('/api/attempts/')) {
    if (!isAdmin) return forbid();
    const id = decodeURIComponent(sub.slice('/api/attempts/'.length));
    const ok = store.remove(id);
    if (ok) noter('tentative supprimée', id);
    return send(res, ok ? 200 : 404, JSON.stringify({ ok, id }), json);
  }
  if (req.method === 'POST' && sub.startsWith('/api/attempts/') && sub.endsWith('/delete')) {
    if (!isAdmin) return forbid();
    const id = decodeURIComponent(sub.slice('/api/attempts/'.length, -'/delete'.length));
    const ok = store.remove(id);
    if (ok) noter('tentative supprimée', id);
    return send(res, ok ? 200 : 404, JSON.stringify({ ok, id }), json);
  }

  if (sub === '/api/attempts' || sub === '/api/attempts/') {
    // Plus récent d'abord, avec score de risque. Le mot de passe en clair est réservé aux administrateurs.
    const tout = withRisk(store.all()).reverse().map((a) => (isAdmin || a.password == null ? a : { ...a, password: tronquer(a.password) }));
    const stats = store.stats();
    stats.highRisk = tout.filter((a) => a.risk.score >= 45).length;
    const data = tout.slice(0, 5000); // la page reste utilisable après un envoi massif ; l'export donne tout
    return send(res, 200, JSON.stringify({ stats, attempts: data }), {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
    });
  }

  if (sub === '/api/test-mail') {
    if (!isAdmin) return forbid();
    noter('courriel d’essai');
    const m = cfg.mail || {};
    const to = (m.to || []).join(', ') || '(aucun destinataire configuré)';
    sendMail(m, {
      subject: '[Honeypot] E-mail de test',
      html: '<div style="font-family:Segoe UI,Arial,sans-serif"><h2>✅ Honeypot</h2>'
        + '<p>E-mail de test envoyé par le honeypot. Si vous le recevez, le relais SMTP est opérationnel.</p>'
        + '<p style="color:#666;font-size:13px">Les alertes « tentative à risque » emprunteront ce même relais.</p></div>',
    }).then((r) => send(res, 200, JSON.stringify({ ok: true, transport: r.transport, to }), { 'Content-Type': 'application/json; charset=utf-8' }))
      .catch((e) => send(res, 500, JSON.stringify({ ok: false, error: e.message, to }), { 'Content-Type': 'application/json; charset=utf-8' }));
    return;
  }

  if (sub === '/api/export.csv') {
    noter('export des tentatives');
    const rows = [['date', 'ip', 'pays', 'asn', 'ip_abus_score', 'ip_signalements', 'ip_tor',
      'username', 'email', 'mot_de_passe', 'longueur',
      'pwned_count', 'mx_valide', 'jetable', 'fuites_email',
      'risque_score', 'risque_niveau', 'risque_verdict', 'user_agent', 'portail', 'canari', 'politique_mdp']];
    for (const a of withRisk(store.all())) {
      const r = a.reputation || {};
      const g = a.geo || {};
      const ir = a.ipRep || {};
      rows.push([
        a.ts, a.ip, g.country || '', g.as || '',
        ir.abuseScore == null ? '' : ir.abuseScore, ir.totalReports == null ? '' : ir.totalReports,
        ir.isTor == null ? '' : ir.isTor,
        a.username, a.email || '',
        a.password == null ? '' : isAdmin ? a.password : tronquer(a.password), a.passwordLen,
        a.pwnedCount == null ? '' : a.pwnedCount,
        r.mxValid == null ? '' : r.mxValid, r.disposable == null ? '' : r.disposable,
        (r.breaches || []).map((b) => (typeof b === 'string' ? b : `${b.name} (${b.date || '?'})`)).join('|'),
        a.risk.score, a.risk.level, a.risk.verdict,
        (a.ua || '').replace(/[\r\n]/g, ' '),
        a.portal || 'owa', a.canary ? a.canary.kind : '',
        !a.politique ? '' : a.politique.conforme ? 'conforme' : a.politique.manques.join(' | '),
      ]);
    }
    const csv = rows.map((row) => row.map((c) => {
      let s = String(c);
      // Une saisie commençant par = + - @ serait exécutée comme formule par le tableur.
      if (typeof c === 'string' && /^[=+\-@\t\r]/.test(s)) s = "'" + s;
      return /[",;\r\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
    }).join(';')).join('\r\n');
    return send(res, 200, '\uFEFF' + csv, {
      'Content-Type': 'text/csv; charset=utf-8',
      'Content-Disposition': 'attachment; filename="honeypot.csv"',
    });
  }

  if (sub === '/api/ioc.csv' || sub === '/api/ioc.stix') {
    const seuil = Number((cfg.diffusion && cfg.diffusion.blocklist && cfg.diffusion.blocklist.seuil)) || 45;
    noter('export des indicateurs', sub.endsWith('stix') ? 'STIX' : 'CSV');
    const stix = sub.endsWith('stix');
    const corps = stix ? stixBundle(withRisk(store.all()), { seuil, org: cfg.branding.orgName || 'Honeypot' })
      : iocCsv(withRisk(store.all()), { seuil });
    return send(res, 200, corps, {
      'Content-Type': stix ? 'application/json; charset=utf-8' : 'text/csv; charset=utf-8',
      'Content-Disposition': 'attachment; filename="honeypot-ioc.' + (stix ? 'json' : 'csv') + '"',
    });
  }

  // Page d'accueil par défaut de la console = VUE EXÉCUTIVE (synthèse direction).
  // La console détaillée reste accessible sous {adminPath}/detail.
  return send(res, 200, render(consoleTpl, {
    base: esc(adminPath),
    jbase: JSON.stringify(adminPath),
    org: esc(cfg.branding.orgName || ''),
  }), {
    'Content-Type': 'text/html; charset=utf-8',
    'Cache-Control': 'no-store',
  });
}

function serveVpn(res, error) {
  if (themeVpn() === 'neutre') {
    return send(res, 200, pageNeutre((portails.vpn && portails.vpn.title) || 'Accès distant', '/remote/logincheck', error), {
      'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-cache, no-store', 'Server': 'nginx',
    });
  }
  send(res, 200, render(vpnTplParTheme[themeVpn()], { errorAttr: error ? 'style="display:block"' : '' }), {
    'Content-Type': 'text/html; charset=utf-8',
    'Cache-Control': 'no-cache, no-store',
    'Server': 'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx',
  });
}
// Sert la liste de blocage si le jeton correspond ; sinon 404 (on ne révèle rien).
function serveBlocklist(req, res) {
  const d = cfg.diffusion && cfg.diffusion.blocklist;
  const attendu = d && d.token;
  const fourni = new URL(req.url, 'http://x').searchParams.get('cle') || req.headers['x-blocklist-token'] || '';
  const ok = d && d.enabled && attendu && timingSafeEqual(fourni, String(attendu));
  if (!ok) return send(res, 404, '', { 'Content-Type': 'text/plain; charset=utf-8' });
  const seuil = Number(d.seuil) || 45;
  const txt = blocklistTexte(withRisk(store.all()), { seuil, org: cfg.branding.orgName || '' });
  return send(res, 200, txt, { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' });
}

async function handleVpn(req, res) {
  const url = new URL(req.url, 'http://localhost');
  const p = url.pathname;
  if (p === '/robots.txt') return send(res, 200, ROBOTS, { 'Content-Type': 'text/plain; charset=utf-8' });
  if (p === '/remote/logincheck' && req.method === 'POST') {
    const body = await readBody(req);
    const form = parseForm(body);
    let password = form.password_plain || form.password || '';
    if (!password && form.credential) {
      try { password = Buffer.from(form.credential, 'base64').toString('utf8'); } catch { /* */ }
    }
    return handleLogin(req, res, 'vpn-ssl', { username: form.username || '', password });
  }
  // /remote/login, /remote/fgt_lang et la racine : page de connexion (toutes les URL
  // connues des scanners spécialisés renvoient la même page, comme le ferait le vrai service).
  return serveVpn(res, url.searchParams.get('erreur') === '1');
}

// --- Démarrage --------------------------------------------------------------
function onReq(req, res) {
  handle(req, res).catch((e) => {
    console.error('handler error', e);
    try { send(res, 500, ''); } catch { /* */ }
  });
}

const TLS = cfg.https && cfg.https.enabled
  ? { key: fs.readFileSync(cfg.https.key), cert: fs.readFileSync(cfg.https.cert) } : null;

// Un client qui n'envoie sa requête qu'au compte-gouttes ne doit pas garder une connexion ouverte.
function creerServeur(ecouteur, tlsOpts) {
  const srv = tlsOpts ? https.createServer(tlsOpts, ecouteur) : http.createServer(ecouteur);
  srv.headersTimeout = 10000;
  srv.requestTimeout = 20000;
  srv.maxConnections = 500;
  return srv;
}

const proto = TLS ? 'https' : 'http';
creerServeur(onReq, TLS).listen(cfg.port, cfg.host, () => {
  console.log(`Leurre messagerie (habillage ${themeMail()}) à l'écoute sur ${proto}://${cfg.host}:${cfg.port}`);
  if (!ADMIN_PORT) console.log(`Console  : ${proto}://${cfg.host}:${cfg.port}${adminPath}  (user: ${cfg.admin.user})`);
  console.log(`Capture  : plaintext=${enClair()}  |  conservation=${store.retentionDays || 'illimitée'} j  |  HIBP-pwd=${!!cfg.enrichment.pwnedPasswords}  geoip=${!!cfg.enrichment.geoip}  hibp-breaches=${!!cfg.enrichment.hibpBreaches}`);
});

if (ADMIN_PORT) {
  const hote = cfg.admin.host || '127.0.0.1';
  creerServeur((req, res) => {
    (async () => {
      const p = new URL(req.url, 'http://localhost').pathname;
      return estConsole(p) ? handleAdmin(req, res, p) : send(res, 404, '');
    })().catch((e) => { console.error('console error', e); try { send(res, 500, ''); } catch { /* */ } });
  }, TLS).listen(ADMIN_PORT, hote, () => console.log(`Console  : ${proto}://${hote}:${ADMIN_PORT}${adminPath}  (user: ${cfg.admin.user}), absente des ports leurres`));
}

// Second leurre « VPN SSL » : SON PROPRE port (pas de routage par Host), publié séparément
// par le pare-feu/reverse-proxy, plus crédible qu'une simple page web.
const vpnCfg = portails.vpn || {};
let vpnServeur = null;
if (vpnCfg.enabled !== false && vpnCfg.port) {
  vpnServeur = creerServeur((req, res) => {
    handleVpn(req, res).catch((e) => { console.error('vpn handler error', e); try { send(res, 500, ''); } catch { /* */ } });
  }).listen(vpnCfg.port, vpnCfg.host || cfg.host, () => {
    console.log(`Leurre VPN (habillage ${themeVpn()}) à l'écoute sur http://${vpnCfg.host || cfg.host}:${vpnCfg.port}`);
  });
}

// Réglages à risque : signalés à chaque démarrage, sans rien changer d'office.
const avertir = (cond, texte) => { if (cond) console.warn('[sécurité] ' + texte); };
avertir(!BOOTSTRAP_OK, 'admin.password est vide ou vaut celui du modèle : ce compte ne peut pas ouvrir la console.');
avertir(enClair(), 'capture.storePlaintextPassword=true : les mots de passe saisis sont conservés en clair.');
avertir(!store.retentionDays, 'capture.retentionDays absent : les captures ne sont jamais purgées.');
avertir(RELAIS.vide, 'capture.trustedProxy vide : X-Forwarded-For n\'est lu que depuis une adresse privée.');
avertir(RELAIS.tous, 'capture.trustedProxy="*" : l\'adresse source peut être falsifiée par le visiteur.');
avertir(!ADMIN_PORT, 'admin.port absent : la console est servie sur le même port que le leurre.');
avertir(cfg.mail && cfg.mail.enabled && cfg.mail.mode !== 'brevo' && cfg.mail.rejectUnauthorized !== true, 'mail.rejectUnauthorized n\'est pas à true : le certificat du serveur SMTP n\'est pas vérifié.');
avertir(cfg.adCheck && cfg.adCheck.enabled && !/^https:/i.test(cfg.adCheck.brokerUrl || ''), 'adCheck.brokerUrl en http : la vérification dans l\'annuaire est refusée tant que l\'adresse n\'est pas en https.');
avertir(cfg.adCheck && cfg.adCheck.enabled && /^https:/i.test(cfg.adCheck.brokerUrl || '') && cfg.adCheck.rejectUnauthorized === false, 'adCheck.rejectUnauthorized=false : le certificat du relais n\'est pas vérifié.');

// Arrêt du conteneur : écrire ce qui attend, puis sortir sans délai.
for (const sig of ['SIGTERM', 'SIGINT']) {
  process.on(sig, () => { try { store.flush(); } catch (e) { console.error('[stockage]', e.message); } process.exit(0); });
}
