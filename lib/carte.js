// lib/carte.js — carte du monde à bulles des origines géographiques des attaques.
//
// Fonction pure, sans dépendance : à partir d'un décompte par pays, elle renvoie une chaîne SVG
// inline (fond transparent, couleurs via currentColor / variables CSS) à insérer directement dans
// la console. Chaque pays connu devient un cercle projeté à sa position (projection équirectangulaire
// simple), dont le rayon croît avec le nombre de captures. Une silhouette très simplifiée des
// continents sert de repère. Un pays inconnu est ignoré silencieusement ; aucune donnée → SVG neutre.
//
//   import { carteMondeSvg } from './lib/carte.js';
//   const svg = carteMondeSvg([{ country: 'RU', count: 120 }, { country: 'France', count: 30 }]);

// --- Correspondance nom anglais → code ISO-3166-1 alpha-2 (sources d'attaques les plus probables) ---
const NOMS = {
  russia: 'RU', 'russian federation': 'RU', china: 'CN', 'united states': 'US', usa: 'US',
  'united states of america': 'US', india: 'IN', brazil: 'BR', vietnam: 'VN', 'viet nam': 'VN',
  iran: 'IR', 'north korea': 'KP', 'south korea': 'KR', korea: 'KR', germany: 'DE',
  netherlands: 'NL', france: 'FR', 'united kingdom': 'GB', 'great britain': 'GB', uk: 'GB',
  england: 'GB', ukraine: 'UA', turkey: 'TR', 'turkiye': 'TR', indonesia: 'ID', nigeria: 'NG',
  canada: 'CA', mexico: 'MX', argentina: 'AR', colombia: 'CO', japan: 'JP', thailand: 'TH',
  pakistan: 'PK', bangladesh: 'BD', egypt: 'EG', 'south africa': 'ZA', 'saudi arabia': 'SA',
  iraq: 'IQ', israel: 'IL', poland: 'PL', romania: 'RO', italy: 'IT', spain: 'ES',
  portugal: 'PT', sweden: 'SE', norway: 'NO', finland: 'FI', belgium: 'BE', switzerland: 'CH',
  austria: 'AT', 'czech republic': 'CZ', czechia: 'CZ', hungary: 'HU', bulgaria: 'BG',
  greece: 'GR', belarus: 'BY', kazakhstan: 'KZ', uzbekistan: 'UZ', taiwan: 'TW',
  'hong kong': 'HK', singapore: 'SG', malaysia: 'MY', philippines: 'PH', australia: 'AU',
  'new zealand': 'NZ', 'united arab emirates': 'AE', uae: 'AE', morocco: 'MA', algeria: 'DZ',
  tunisia: 'TN', kenya: 'KE', ethiopia: 'ET', ghana: 'GH', "cote d'ivoire": 'CI',
  'ivory coast': 'CI', moldova: 'MD', serbia: 'RS', croatia: 'HR', ireland: 'IE',
  denmark: 'DK', lithuania: 'LT', latvia: 'LV', estonia: 'EE', chile: 'CL', peru: 'PE',
};

// --- Centroïdes approximatifs [latitude, longitude] par code ISO2 -----------------------------------
const CENTROIDES = {
  RU: [61, 100], CN: [35, 105], US: [39, -98], IN: [22, 79], BR: [-10, -52], VN: [16, 106],
  IR: [32, 53], KP: [40, 127], KR: [36, 128], DE: [51, 10], NL: [52.2, 5.3], FR: [46, 2],
  GB: [54, -2], UA: [49, 32], TR: [39, 35], ID: [-2, 118], NG: [9, 8], CA: [56, -106],
  MX: [23, -102], AR: [-38, -63], CO: [4, -73], JP: [36, 138], TH: [15, 101], PK: [30, 69],
  BD: [24, 90], EG: [26, 30], ZA: [-29, 24], SA: [24, 45], IQ: [33, 44], IL: [31, 35],
  PL: [52, 19], RO: [46, 25], IT: [42, 13], ES: [40, -4], PT: [39.5, -8], SE: [62, 15],
  NO: [62, 10], FI: [64, 26], BE: [50.6, 4.5], CH: [47, 8], AT: [47.5, 14], CZ: [49.8, 15.5],
  HU: [47, 20], BG: [43, 25], GR: [39, 22], BY: [53, 28], KZ: [48, 67], UZ: [41, 64],
  TW: [24, 121], HK: [22.3, 114.2], SG: [1.35, 103.8], MY: [4, 102], PH: [13, 122],
  AU: [-25, 133], NZ: [-41, 174], AE: [24, 54], MA: [32, -6], DZ: [28, 3], TN: [34, 9],
  KE: [0.5, 38], ET: [9, 40], GH: [8, -1], CI: [8, -5], MD: [47, 28.5], RS: [44, 21],
  HR: [45.5, 16], IE: [53, -8], DK: [56, 10], LT: [55, 24], LV: [57, 25], EE: [59, 26],
  CL: [-35, -71], PE: [-10, -76],
};

// --- Silhouette très simplifiée des continents (polygones en [longitude, latitude]) -----------------
// Low-poly : juste reconnaissable, projeté avec la même projection que les bulles pour un bon calage.
const CONTINENTS = [
  // Amérique du Nord
  [[-168, 66], [-160, 70], [-128, 70], [-95, 70], [-82, 73], [-60, 60], [-70, 47], [-80, 42],
   [-75, 35], [-81, 25], [-97, 26], [-107, 23], [-117, 31], [-125, 40], [-125, 48], [-135, 58],
   [-150, 60], [-168, 66]],
  // Amérique du Sud
  [[-80, 8], [-60, 10], [-52, 5], [-35, -6], [-40, -22], [-48, -25], [-58, -35], [-66, -45],
   [-72, -52], [-75, -45], [-71, -30], [-70, -18], [-80, -5], [-80, 8]],
  // Afrique
  [[-16, 14], [-10, 28], [10, 34], [24, 32], [35, 31], [43, 12], [51, 12], [40, -5], [40, -16],
   [35, -26], [20, -35], [15, -28], [12, -16], [8, 4], [-8, 5], [-16, 14]],
  // Europe
  [[-10, 36], [-9, 44], [-2, 48], [2, 51], [-5, 58], [5, 62], [12, 65], [28, 70], [40, 64],
   [40, 50], [30, 45], [28, 41], [20, 40], [15, 38], [8, 44], [3, 42], [-3, 36], [-10, 36]],
  // Asie
  [[40, 50], [40, 64], [60, 70], [90, 75], [110, 73], [140, 72], [160, 68], [178, 66], [170, 60],
   [155, 52], [142, 48], [135, 35], [120, 32], [122, 24], [108, 20], [100, 8], [95, 5], [80, 8],
   [68, 24], [60, 25], [50, 28], [45, 40], [40, 50]],
  // Océanie (Australie)
  [[113, -22], [122, -18], [130, -12], [137, -12], [145, -15], [153, -25], [150, -37], [143, -39],
   [135, -35], [129, -32], [115, -34], [114, -28], [113, -22]],
];

// Échappe tout texte injecté dans le SVG (codes pays, nombres, titre).
function echap(s) {
  return String(s == null ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

// Arrondi court pour alléger le SVG.
const r2 = (n) => Math.round(n * 10) / 10;

export function carteMondeSvg(parPays, options = {}) {
  const largeur = Number(options.largeur) > 0 ? Number(options.largeur) : 1000;
  const hauteur = Number(options.hauteur) > 0 ? Number(options.hauteur) : 500;
  const titre = options.titre ? String(options.titre) : '';

  // lat/lon → x/y (projection équirectangulaire simple)
  const projX = (lon) => (lon + 180) / 360 * largeur;
  const projY = (lat) => (90 - lat) / 180 * hauteur;

  // Agrège les comptes par code ISO2 (gère doublons ISO2 + nom, ex. 'RU' et 'Russia').
  const parIso = new Map();
  for (const e of Array.isArray(parPays) ? parPays : []) {
    if (!e || e.country == null) continue;
    const brut = String(e.country).trim();
    let iso = null;
    if (/^[A-Za-z]{2}$/.test(brut)) iso = brut.toUpperCase();
    else iso = NOMS[brut.toLowerCase()] || null;
    if (!iso || !CENTROIDES[iso]) continue; // pays inconnu : ignoré silencieusement
    const n = Number(e.count) || 0;
    if (n <= 0) continue;
    parIso.set(iso, (parIso.get(iso) || 0) + n);
  }

  const points = [...parIso.entries()].map(([iso, count]) => {
    const [lat, lon] = CENTROIDES[iso];
    return { iso, count, x: projX(lon), y: projY(lat) };
  });

  // Cas vide : petit SVG neutre.
  if (points.length === 0) {
    return `<svg viewBox="0 0 ${largeur} ${hauteur}" xmlns="http://www.w3.org/2000/svg" ` +
      `role="img" aria-label="Aucune origine géographique" style="background:transparent">` +
      `<text x="${r2(largeur / 2)}" y="${r2(hauteur / 2)}" text-anchor="middle" ` +
      `dominant-baseline="middle" fill="currentColor" opacity="0.5" ` +
      `font-family="system-ui,sans-serif" font-size="${Math.round(hauteur / 20)}">` +
      `Aucune origine géographique</text></svg>`;
  }

  // Tri décroissant : on dessine les gros cercles d'abord (derrière), les petits par-dessus.
  points.sort((a, b) => b.count - a.count || (a.iso < b.iso ? -1 : 1));
  const maxCount = points[0].count;

  // Rayon ∝ racine carrée du compte, borné.
  const base = Math.min(largeur, hauteur * 2) / 1000; // échelle selon la taille demandée
  const rMin = 4 * base, rMax = 28 * base;
  const rayon = (c) => rMin + (rMax - rMin) * Math.sqrt(c / maxCount);

  // N'étiqueter que les plus gros (code + nombre) pour ne pas surcharger.
  const seuilLabel = points[Math.min(points.length, 8) - 1].count;

  const morceaux = [];
  morceaux.push(`<svg viewBox="0 0 ${largeur} ${hauteur}" xmlns="http://www.w3.org/2000/svg" ` +
    `role="img" aria-label="${echap(titre || 'Origines géographiques des attaques')}" ` +
    `style="background:transparent" font-family="system-ui,sans-serif">`);

  // Graticule léger (repères méridiens / parallèles).
  const grat = [];
  for (let lon = -120; lon <= 120; lon += 60) grat.push(`M${r2(projX(lon))} 0V${hauteur}`);
  for (let lat = -60; lat <= 60; lat += 30) grat.push(`M0 ${r2(projY(lat))}H${largeur}`);
  morceaux.push(`<path d="${grat.join('')}" fill="none" stroke="var(--trait,currentColor)" ` +
    `stroke-width="0.5" opacity="0.12"/>`);

  // Silhouette des continents.
  const conts = CONTINENTS.map((poly) =>
    'M' + poly.map(([lon, lat]) => `${r2(projX(lon))} ${r2(projY(lat))}`).join('L') + 'Z').join('');
  morceaux.push(`<path d="${conts}" fill="var(--doux,currentColor)" fill-opacity="0.10" ` +
    `stroke="var(--trait,currentColor)" stroke-width="0.8" stroke-opacity="0.35"/>`);

  // Titre éventuel.
  if (titre) {
    morceaux.push(`<text x="${r2(largeur / 2)}" y="${Math.round(hauteur / 16)}" ` +
      `text-anchor="middle" fill="currentColor" opacity="0.8" ` +
      `font-size="${Math.round(hauteur / 22)}" font-weight="600">${echap(titre)}</text>`);
  }

  // Bulles.
  for (const p of points) {
    const r = rayon(p.count);
    morceaux.push(`<circle cx="${r2(p.x)}" cy="${r2(p.y)}" r="${r2(r)}" ` +
      `fill="var(--accent,currentColor)" fill-opacity="0.55" ` +
      `stroke="var(--accent,currentColor)" stroke-width="1"><title>${echap(p.iso)} : ` +
      `${echap(p.count)}</title></circle>`);
    if (p.count >= seuilLabel) {
      const fs = Math.max(9, Math.round(r * 0.8));
      morceaux.push(`<text x="${r2(p.x)}" y="${r2(p.y)}" text-anchor="middle" ` +
        `dominant-baseline="middle" fill="currentColor" font-size="${fs}" font-weight="600" ` +
        `paint-order="stroke" stroke="var(--fond,transparent)" stroke-width="2">` +
        `${echap(p.iso)}</text>`);
      morceaux.push(`<text x="${r2(p.x)}" y="${r2(p.y + r + fs * 0.9)}" text-anchor="middle" ` +
        `fill="currentColor" opacity="0.75" font-size="${Math.round(fs * 0.85)}">` +
        `${echap(p.count)}</text>`);
    }
  }

  morceaux.push('</svg>');
  return morceaux.join('');
}
