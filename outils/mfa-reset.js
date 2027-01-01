// Retire la double authentification d'un compte (téléphone perdu). Le compte la recrée à sa prochaine connexion.
//   docker compose exec honeypot node outils/mfa-reset.js <compte>
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Mfa } from '../lib/mfa.js';

const login = process.argv[2];
if (!login) { console.error('usage : node outils/mfa-reset.js <compte>'); process.exit(2); }
const dir = process.env.HONEYPOT_DATA || path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'data');
console.log(new Mfa(dir).retirer(login) ? `Double authentification retirée pour ${login}.` : `Aucune double authentification pour ${login}.`);
