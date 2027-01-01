// lib/credleak.js
// Détection de fuites par PAIRE identifiant↔mot de passe, MULTI-SOURCES.
//
// Aucune base de fuites n'est exhaustive : on interroge donc plusieurs fournisseurs et on
// agrège. Pour une adresse donnée, on récupère les sources où elle apparaît et l'ensemble des
// mots de passe déjà fuités pour CE compte, puis on teste si le mot de passe CAPTURÉ en fait
// partie (« match de paire » = signal très fort de credential-stuffing).
//
// Zéro dépendance (node:https). Chaque fournisseur est un adaptateur isolé et défensif : une
// erreur, un quota dépassé ou une clé absente n'empêchent pas les autres de répondre.
// Ajouter une source = ajouter un adaptateur à PROVIDERS.
//
// Confidentialité : on NE conserve JAMAIS les mots de passe fuités d'autres comptes. L'ensemble
// des mots de passe d'un compte ne vit qu'en mémoire (cache runtime) le temps de comparer ; ce
// qui est stocké sur la tentative se limite à des agrégats (sources, nombre, match oui/non).

import https from 'node:https';

function httpJson(opts, body) {
  return new Promise((resolve) => {
    const data = body ? Buffer.from(JSON.stringify(body)) : null;
    if (data) { opts.headers = { ...opts.headers, 'Content-Length': data.length }; }
    const req = https.request(opts, (res) => {
      let buf = '';
      res.on('data', (c) => { buf += c; });
      res.on('end', () => { let j = null; try { j = JSON.parse(buf); } catch { /* */ } resolve({ status: res.statusCode, json: j }); });
    });
    req.on('error', () => resolve({ status: 0, json: null }));
    req.setTimeout(12000, () => { req.destroy(); resolve({ status: 0, json: null }); });
    if (data) req.write(data);
    req.end();
  });
}

// --- Adaptateurs ------------------------------------------------------------
// Chacun renvoie { sources:[noms], passwords:[clairs], records:int, stealer:bool } ou null.
// NB : les endpoints/champs suivent la doc publique des fournisseurs ; à confirmer par un test
// en direct dès qu'une clé est disponible (les API évoluent).

async function leakcheck(email, key) {
  const r = await httpJson({
    method: 'GET', hostname: 'leakcheck.io',
    path: '/api/v2/query/' + encodeURIComponent(email) + '?type=email',
    headers: { 'Accept': 'application/json', 'X-API-Key': key },
  });
  if (!r.json || r.json.success === false) return null;
  const rows = Array.isArray(r.json.result) ? r.json.result : [];
  return {
    sources: rows.map((x) => x.source && x.source.name).filter(Boolean),
    passwords: rows.map((x) => x.password).filter(Boolean),
    records: r.json.found != null ? r.json.found : rows.length,
    stealer: false,
  };
}

async function dehashed(email, key) {
  const r = await httpJson({
    method: 'POST', hostname: 'api.dehashed.com', path: '/v2/search',
    headers: { 'Accept': 'application/json', 'Content-Type': 'application/json', 'Dehashed-Api-Key': key },
  }, { query: 'email:' + email, page: 1, size: 100 });
  if (!r.json) return null;
  const rows = Array.isArray(r.json.entries) ? r.json.entries : [];
  return {
    sources: [...new Set(rows.map((x) => x.database_name).filter(Boolean))],
    passwords: rows.map((x) => x.password).filter(Boolean),
    records: r.json.total != null ? r.json.total : rows.length,
    stealer: false,
  };
}

async function hudson(email) {
  // Gratuit, sans clé : indique si l'adresse apparaît dans des logs d'infostealer.
  const r = await httpJson({
    method: 'GET', hostname: 'cavalier.hudsonrock.com',
    path: '/api/json/v2/osint-tools/search-by-email?email=' + encodeURIComponent(email),
    headers: { 'Accept': 'application/json' },
  });
  if (!r.json) return null;
  const stealers = Array.isArray(r.json.stealers) ? r.json.stealers
    : (Array.isArray(r.json.data) ? r.json.data : []);
  const n = stealers.length;
  return { sources: n ? ['Hudson Rock (infostealer)'] : [], passwords: [], records: n, stealer: n > 0 };
}

async function proxynova(email) {
  // Gratuit, sans clé : combolists publiques (lignes « email:motdepasse »).
  const r = await httpJson({
    method: 'GET', hostname: 'api.proxynova.com',
    path: '/comb?query=' + encodeURIComponent(email) + '&start=0&limit=100',
    headers: { 'Accept': 'application/json' },
  });
  if (!r.json || !Array.isArray(r.json.lines)) return null;
  const el = String(email).toLowerCase();
  const pw = [];
  for (const line of r.json.lines) {
    const s = String(line);
    const i = s.indexOf(':');
    if (i > 0 && s.slice(0, i).toLowerCase() === el) { const p = s.slice(i + 1); if (p) pw.push(p); }
  }
  return { sources: pw.length ? ['ProxyNova (combolist)'] : [], passwords: pw, records: (r.json.count != null ? r.json.count : r.json.lines.length), stealer: false };
}

async function leakcheckPublic(email) {
  // Gratuit, sans clé : endpoint public LeakCheck (sources & nombre uniquement, pas de mots de passe).
  const r = await httpJson({
    method: 'GET', hostname: 'leakcheck.io',
    path: '/api/public?check=' + encodeURIComponent(email),
    headers: { 'Accept': 'application/json' },
  });
  if (!r.json || r.json.success === false) return null;
  const srcs = Array.isArray(r.json.sources)
    ? r.json.sources.map((x) => (typeof x === 'string' ? x : (x && x.name))).filter(Boolean) : [];
  return { sources: srcs, passwords: [], records: r.json.found != null ? r.json.found : srcs.length, stealer: false };
}

async function xposedornot(email) {
  // Gratuit, sans clé : fuites par adresse (noms de fuites, pas de mots de passe).
  const r = await httpJson({
    method: 'GET', hostname: 'api.xposedornot.com',
    path: '/v1/check-email/' + encodeURIComponent(email),
    headers: { 'Accept': 'application/json' },
  });
  if (!r.json) return null;
  const names = [];
  if (Array.isArray(r.json.breaches)) {
    for (const grp of r.json.breaches) {
      if (Array.isArray(grp)) names.push(...grp);
      else if (grp) names.push(String(grp));
    }
  }
  const clean = names.filter(Boolean);
  return { sources: clean, passwords: [], records: clean.length, stealer: false };
}

const PROVIDERS = [
  // Gratuits (sans clé)
  { id: 'hudson',          needsKey: false, run: hudson },
  { id: 'proxynova',       needsKey: false, run: proxynova },
  { id: 'leakcheckpublic', needsKey: false, run: leakcheckPublic },
  { id: 'xposedornot',     needsKey: false, run: xposedornot },
  // Payants (clé requise)
  { id: 'leakcheck',       needsKey: true,  run: leakcheck },
  { id: 'dehashed',        needsKey: true,  run: dehashed },
];

// Y a-t-il au moins une source activée (et correctement clé) ? `cfg` = cfg.credLeak.
export function credLeakEnabled(cfg) {
  if (!cfg) return false;
  return PROVIDERS.some((p) => cfg[p.id] && (!p.needsKey || cfg[p.id + 'Key']));
}

// Interroge toutes les sources activées pour une adresse et agrège.
// Renvoie { checked, providers:[ids], sources:[noms], records, stealer, leakedPwCount, _leaked:Set }.
// `_leaked` (ensemble des mots de passe fuités du compte) sert à comparer EN MÉMOIRE ; il ne doit
// pas être persisté — l'appelant construit un patch sans ce champ.
export async function credLeakGather(cfg, email) {
  if (!credLeakEnabled(cfg) || !email) return { checked: false };
  const tasks = [];
  for (const p of PROVIDERS) {
    if (!cfg[p.id]) continue;
    const key = cfg[p.id + 'Key'];
    if (p.needsKey && !key) continue;
    tasks.push(Promise.resolve().then(() => p.run(email, key)).then((r) => (r ? { id: p.id, ...r } : null)).catch(() => null));
  }
  if (!tasks.length) return { checked: false };
  const results = (await Promise.all(tasks)).filter(Boolean);
  const leaked = new Set();
  const sources = [];
  let records = 0; let stealer = false;
  for (const r of results) {
    for (const pw of r.passwords) leaked.add(pw);
    for (const s of r.sources) if (!sources.includes(s)) sources.push(s);
    records += Number(r.records) || 0; // valeur d'un tiers : jamais affichée telle quelle
    stealer = stealer || r.stealer;
  }
  return {
    checked: true,
    providers: results.map((r) => r.id),
    sources, records, stealer,
    leakedPwCount: leaked.size,
    _leaked: leaked,
  };
}

// Construit l'agrégat À STOCKER sur la tentative (sans l'ensemble des mots de passe), en
// calculant le match de paire pour le mot de passe capturé.
export function credLeakResult(gathered, password) {
  if (!gathered || !gathered.checked) return { checked: false };
  const pairMatch = password != null && gathered._leaked ? gathered._leaked.has(password) : false;
  return {
    checked: true,
    providers: gathered.providers,
    sources: (gathered.sources || []).slice(0, 12), // liste plafonnée (certaines API en renvoient des centaines)
    sourceCount: (gathered.sources || []).length,
    records: gathered.records,
    stealer: gathered.stealer,
    leakedPwCount: gathered.leakedPwCount,
    pairMatch,
  };
}
