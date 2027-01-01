// lib/limites.js
// Garde-fous de volume : un leurre exposé à Internet doit survivre à un envoi massif.

// Compteur par clé sur une fenêtre fixe ; la mémoire est bornée (remise à zéro à chaque fenêtre).
export class Debit {
  constructor(max, fenetreMs, maxCles = 20000) {
    this.max = max; this.fenetreMs = fenetreMs; this.maxCles = maxCles;
    this.debut = Date.now(); this.n = new Map();
  }
  _tourner() {
    if (Date.now() - this.debut >= this.fenetreMs || this.n.size > this.maxCles) {
      this.debut = Date.now(); this.n.clear();
    }
  }
  // Compte un passage ; faux si le plafond est dépassé.
  prendre(cle) {
    this._tourner();
    const v = (this.n.get(cle) || 0) + 1;
    this.n.set(cle, v);
    return v <= this.max;
  }
  atteint(cle) { this._tourner(); return (this.n.get(cle) || 0) >= this.max; }
  oublier(cle) { this.n.delete(cle); }
}

// Map dont les entrées les plus anciennes sont oubliées au-delà de `max`.
export class MapBornee extends Map {
  constructor(max) { super(); this.max = max; }
  set(k, v) {
    super.delete(k);
    super.set(k, v);
    if (this.max && this.size > this.max) super.delete(this.keys().next().value);
    return this;
  }
}
