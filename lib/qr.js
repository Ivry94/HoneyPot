// lib/qr.js
// QR code sans dépendance (ISO/IEC 18004) : octets, correction « M », versions 1 à 20 (666 octets).
// Sert à inscrire la double authentification : la clé ne quitte pas le serveur.

// Par version : octets de correction par bloc, puis nombre de blocs (niveau M).
const CORRECTION = [10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26];
const BLOCS = [1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16];

// Multiplication dans GF(256), polynôme 0x11D.
function fois(x, y) {
  let z = 0;
  for (let i = 7; i >= 0; i--) { z = (z << 1) ^ ((z >>> 7) * 0x11d); z ^= ((y >>> i) & 1) * x; }
  return z;
}
// Reed-Solomon : reste de la division des données par le polynôme générateur.
function correction(donnees, n) {
  const gen = new Array(n).fill(0); gen[n - 1] = 1;
  let racine = 1;
  for (let i = 0; i < n; i++) {
    for (let j = 0; j < n; j++) { gen[j] = fois(gen[j], racine); if (j + 1 < n) gen[j] ^= gen[j + 1]; }
    racine = fois(racine, 2);
  }
  const reste = new Array(n).fill(0);
  for (const o of donnees) {
    const f = o ^ reste.shift(); reste.push(0);
    for (let i = 0; i < n; i++) reste[i] ^= fois(gen[i], f);
  }
  return reste;
}
// Nombre de modules disponibles pour les octets d'une version.
function modulesLibres(v) {
  let n = (16 * v + 128) * v + 64;
  if (v >= 2) { const a = Math.floor(v / 7) + 2; n -= (25 * a - 10) * a - 55; if (v >= 7) n -= 36; }
  return n;
}
const capacite = (v) => Math.floor(modulesLibres(v) / 8) - CORRECTION[v - 1] * BLOCS[v - 1];

// Données, complétées, découpées en blocs, corrigées puis entrelacées.
function octets(texte, v) {
  const data = Buffer.from(texte, 'utf8');
  const bits = [];
  const ecrire = (val, n) => { for (let i = n - 1; i >= 0; i--) bits.push((val >>> i) & 1); };
  ecrire(4, 4); ecrire(data.length, v < 10 ? 8 : 16);
  for (const o of data) ecrire(o, 8);
  const cap = capacite(v);
  ecrire(0, Math.min(4, cap * 8 - bits.length));
  ecrire(0, (8 - (bits.length % 8)) % 8);
  const d = [];
  for (let i = 0; i < bits.length; i += 8) d.push(parseInt(bits.slice(i, i + 8).join(''), 2));
  for (let p = 0xec; d.length < cap; p ^= 0xec ^ 0x11) d.push(p);

  const nb = BLOCS[v - 1], nc = CORRECTION[v - 1], total = Math.floor(modulesLibres(v) / 8);
  const courts = nb - (total % nb), court = Math.floor(total / nb) - nc;
  const blocs = [];
  for (let i = 0, k = 0; i < nb; i++) {
    const bloc = d.slice(k, k += court + (i < courts ? 0 : 1));
    blocs.push({ d: bloc, c: correction(bloc, nc) });
  }
  const sortie = [];
  for (let i = 0; i <= court; i++) for (const b of blocs) if (i < b.d.length) sortie.push(b.d[i]);
  for (let i = 0; i < nc; i++) for (const b of blocs) sortie.push(b.c[i]);
  return sortie;
}

const MASQUES = [
  (x, y) => (x + y) % 2, (x, y) => y % 2, (x) => x % 3, (x, y) => (x + y) % 3,
  (x, y) => (Math.floor(x / 3) + Math.floor(y / 2)) % 2, (x, y) => ((x * y) % 2) + ((x * y) % 3),
  (x, y) => (((x * y) % 2) + ((x * y) % 3)) % 2, (x, y) => (((x + y) % 2) + ((x * y) % 3)) % 2,
];

// Grille de base : motifs fixes, et la carte des cases réservées.
function grille(v) {
  const n = v * 4 + 17;
  const m = Array.from({ length: n }, () => new Array(n).fill(false));
  const fixe = Array.from({ length: n }, () => new Array(n).fill(false));
  const poser = (x, y, noir) => { if (x >= 0 && y >= 0 && x < n && y < n) { m[y][x] = !!noir; fixe[y][x] = true; } };
  for (let i = 0; i < n; i++) { poser(6, i, i % 2 === 0); poser(i, 6, i % 2 === 0); }
  for (const [cx, cy] of [[3, 3], [n - 4, 3], [3, n - 4]]) {
    for (let dy = -4; dy <= 4; dy++) for (let dx = -4; dx <= 4; dx++) {
      const d = Math.max(Math.abs(dx), Math.abs(dy));
      poser(cx + dx, cy + dy, d !== 2 && d !== 4);
    }
  }
  if (v >= 2) {
    const a = Math.floor(v / 7) + 2;
    const pas = Math.ceil((v * 4 + 4) / (a * 2 - 2)) * 2;
    const pos = [6];
    for (let p = n - 7; pos.length < a; p -= pas) pos.splice(1, 0, p);
    pos.forEach((x, i) => pos.forEach((y, j) => {
      if ((i === 0 && j === 0) || (i === 0 && j === a - 1) || (i === a - 1 && j === 0)) return;
      for (let dy = -2; dy <= 2; dy++) for (let dx = -2; dx <= 2; dx++) poser(x + dx, y + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1);
    }));
  }
  if (v >= 7) {
    let r = v;
    for (let i = 0; i < 12; i++) r = (r << 1) ^ ((r >>> 11) * 0x1f25);
    const info = (v << 12) | r;
    for (let i = 0; i < 18; i++) {
      const a = n - 11 + (i % 3), b = Math.floor(i / 3);
      poser(a, b, (info >>> i) & 1); poser(b, a, (info >>> i) & 1);
    }
  }
  return { n, m, fixe, poser };
}
// Format : niveau M (00) et numéro de masque, protégés par un code BCH.
function format(g, masque) {
  let r = masque;
  for (let i = 0; i < 10; i++) r = (r << 1) ^ ((r >>> 9) * 0x537);
  const f = ((masque << 10) | r) ^ 0x5412, bit = (i) => (f >>> i) & 1, n = g.n;
  for (let i = 0; i <= 5; i++) g.poser(8, i, bit(i));
  g.poser(8, 7, bit(6)); g.poser(8, 8, bit(7)); g.poser(7, 8, bit(8));
  for (let i = 9; i < 15; i++) g.poser(14 - i, 8, bit(i));
  for (let i = 0; i < 8; i++) g.poser(n - 1 - i, 8, bit(i));
  for (let i = 8; i < 15; i++) g.poser(8, n - 15 + i, bit(i));
  g.poser(8, n - 8, true);
}
// Défauts de lisibilité : longues suites, carrés pleins, déséquilibre.
function penalite(m) {
  const n = m.length;
  let p = 0, noirs = 0;
  for (let a = 0; a < 2; a++) for (let i = 0; i < n; i++) {
    let suite = 1;
    for (let j = 1; j <= n; j++) {
      const ici = j < n && (a ? m[j][i] : m[i][j]), avant = a ? m[j - 1][i] : m[i][j - 1];
      if (j < n && ici === avant) suite++; else { if (suite >= 5) p += suite - 2; suite = 1; }
    }
  }
  for (let y = 0; y < n; y++) for (let x = 0; x < n; x++) {
    if (m[y][x]) noirs++;
    if (x + 1 < n && y + 1 < n && m[y][x] === m[y][x + 1] && m[y][x] === m[y + 1][x] && m[y][x] === m[y + 1][x + 1]) p += 3;
  }
  return p + Math.floor(Math.abs((noirs * 20) / (n * n) - 10)) * 10;
}

// Tableau de lignes de booléens (vrai = noir).
export function matrice(texte) {
  const longueur = Buffer.byteLength(texte, 'utf8');
  let v = 1;
  while (v <= 20 && 4 + (v < 10 ? 8 : 16) + longueur * 8 > capacite(v) * 8) v++;
  if (v > 20) throw new Error('texte trop long pour un QR code');
  const d = octets(texte, v);
  const g = grille(v);
  format(g, 0); // réserve les cases avant de poser les données
  let k = 0;
  for (let droite = g.n - 1; droite >= 1; droite -= 2) {
    if (droite === 6) droite = 5;
    for (let i = 0; i < g.n; i++) for (let j = 0; j < 2; j++) {
      const x = droite - j, y = ((droite + 1) & 2) === 0 ? g.n - 1 - i : i;
      if (!g.fixe[y][x] && k < d.length * 8) { g.m[y][x] = ((d[k >>> 3] >>> (7 - (k & 7))) & 1) === 1; k++; }
    }
  }
  const masquer = (num) => {
    for (let y = 0; y < g.n; y++) for (let x = 0; x < g.n; x++) if (!g.fixe[y][x] && MASQUES[num](x, y) === 0) g.m[y][x] = !g.m[y][x];
    format(g, num);
  };
  let meilleur = 0, score = Infinity;
  for (let num = 0; num < 8; num++) {
    masquer(num);
    const s = penalite(g.m);
    if (s < score) { score = s; meilleur = num; }
    masquer(num); // retire le masque
  }
  masquer(meilleur);
  return g.m;
}

// Image SVG, toujours noir sur blanc (lisible aussi en thème sombre), avec sa marge.
export function qrSvg(texte, titre = 'QR code') {
  const m = matrice(texte), n = m.length + 8;
  let d = '';
  m.forEach((ligne, y) => ligne.forEach((noir, x) => { if (noir) d += `M${x + 4} ${y + 4}h1v1h-1z`; }));
  return `<svg class="qr" viewBox="0 0 ${n} ${n}" role="img" aria-label="${titre}" shape-rendering="crispEdges"><rect width="${n}" height="${n}" fill="#fff"/><path d="${d}" fill="#000"/></svg>`;
}
