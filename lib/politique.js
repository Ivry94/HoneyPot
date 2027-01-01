// lib/politique.js
// Le mot de passe saisi respecte-t-il la politique de l'organisation ? S'il ne la respecte pas, il ne
// peut pas être le mot de passe actuel d'un compte soumis à cette politique ; s'il la respecte, la saisie
// mérite plus d'attention. Le contrôle a lieu à la capture, seul son résultat est conservé.

const sansAccent = (s) => String(s || '').normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase();
const CATEGORIES = [/\p{Ll}/u, /\p{Lu}/u, /[0-9]/, /[^\p{L}0-9]/u];

export function verifierPolitique(politique, motDePasse, identifiant) {
  const p = politique || {};
  if (p.enabled !== true || !motDePasse) return null;
  const mdp = String(motDePasse);
  const manques = [];

  const longueur = Number(p.minLength) || 0;
  if ([...mdp].length < longueur) manques.push(`moins de ${longueur} caractères`);

  const categories = Number(p.minCategories) || 0;
  if (CATEGORIES.filter((r) => r.test(mdp)).length < categories) {
    manques.push(`moins de ${categories} types de caractères`);
  }

  const plat = sansAccent(mdp);
  if (p.forbidUsername === true) {
    const local = sansAccent(identifiant).split('\\').pop().split('@')[0];
    if (local.split(/[.\-_]/).concat(local).some((m) => m.length >= 3 && plat.includes(m))) manques.push('contient l’identifiant');
  }
  const interdits = String(p.forbiddenWords || '').split(',').map((m) => sansAccent(m.trim())).filter(Boolean);
  if (interdits.some((m) => plat.includes(m))) manques.push('contient un mot interdit');

  return { conforme: manques.length === 0, manques };
}
