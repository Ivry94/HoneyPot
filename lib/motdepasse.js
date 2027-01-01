// lib/motdepasse.js
// Ce que l'on garde d'un mot de passe saisi dans le leurre quand il n'est pas conservé en clair.
//
// L'empreinte permet seulement de voir que deux tentatives utilisent le même mot de passe. Sa clé
// est tirée au démarrage et ne vit qu'en mémoire : avec le seul fichier des captures, on ne peut pas
// retrouver le mot de passe par essais successifs. Contrepartie : l'empreinte change au redémarrage.

import crypto from 'node:crypto';

const CLE = crypto.randomBytes(32);

export function empreinte(motDePasse) {
  return crypto.createHmac('sha256', CLE).update(String(motDePasse)).digest('hex');
}

export function estRealiste(pw) {
  if (!pw) return false;
  return [/[a-z]/, /[A-Z]/, /[0-9]/, /[^a-zA-Z0-9]/].filter((r) => r.test(pw)).length >= 3;
}
