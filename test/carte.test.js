import test from 'node:test';
import assert from 'node:assert/strict';
import { carteMondeSvg } from '../lib/carte.js';

// Compte les occurrences d'une sous-chaîne.
const compter = (s, sous) => s.split(sous).length - 1;

test('carte : mélange ISO2 et noms, un cercle par pays connu', () => {
  const svg = carteMondeSvg([
    { country: 'RU', count: 120 },
    { country: 'France', count: 30 },
    { country: 'China', count: 80 },
    { country: 'US', count: 10 },
  ]);
  assert.ok(svg.startsWith('<svg'), 'commence par <svg');
  assert.ok(svg.includes('</svg>'), 'SVG fermé');
  assert.equal(compter(svg, '<circle'), 4); // quatre pays connus
  // Les codes ISO2 apparaissent comme étiquette / titre.
  assert.ok(svg.includes('>RU<') || svg.includes('RU :'));
  assert.ok(svg.includes('China') === false); // le nom est converti, pas recopié tel quel
});

test('carte : le plus gros count a le plus grand rayon', () => {
  const svg = carteMondeSvg([
    { country: 'RU', count: 500 },
    { country: 'FR', count: 5 },
  ]);
  // Extrait les rayons des cercles.
  const rayons = [...svg.matchAll(/<circle[^>]*\br="([\d.]+)"/g)].map((m) => Number(m[1]));
  assert.equal(rayons.length, 2);
  // Le premier cercle dessiné est le plus gros compte (dessiné derrière) → plus grand rayon.
  assert.ok(rayons[0] > rayons[1], 'le plus gros compte a le plus grand rayon');
});

test('carte : un pays inconnu est ignoré silencieusement', () => {
  const svg = carteMondeSvg([
    { country: 'RU', count: 10 },
    { country: 'Atlantide', count: 999 },
    { country: 'ZZ', count: 50 },
  ]);
  assert.equal(compter(svg, '<circle'), 1); // seul RU est connu
});

test('carte : agrège ISO2 et nom du même pays', () => {
  const svg = carteMondeSvg([
    { country: 'RU', count: 100 },
    { country: 'Russia', count: 50 },
  ]);
  assert.equal(compter(svg, '<circle'), 1);
  assert.ok(svg.includes('RU : 150'), 'comptes cumulés dans le titre');
});

test('carte : cas vide → SVG neutre', () => {
  const svg = carteMondeSvg([]);
  assert.ok(svg.startsWith('<svg'));
  assert.ok(svg.includes('Aucune origine géographique'));
  assert.equal(compter(svg, '<circle'), 0);
});

test('carte : échappe le texte injecté (titre)', () => {
  const svg = carteMondeSvg([{ country: 'RU', count: 1 }], { titre: '<script>&"x' });
  assert.ok(!svg.includes('<script>'));
  assert.ok(svg.includes('&lt;script&gt;'));
});
