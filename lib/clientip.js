// lib/clientip.js
// Adresse réelle du visiteur derrière un ou plusieurs relais (reverse-proxy).
//
// X-Forwarded-For se lit de DROITE à GAUCHE : chaque relais ajoute à droite l'adresse qu'il a vue.
// Tout ce qui est à gauche du dernier relais de confiance a pu être écrit par l'attaquant.

import net from 'node:net';

// « 1.2.3.4:5678 », « [2001:db8::1]:443 » et « ::ffff:1.2.3.4 » → adresse nue, ou null.
export function nettoyerIp(v) {
  let s = String(v == null ? '' : v).trim();
  const crochets = /^\[([^\]]+)\](?::\d+)?$/.exec(s);
  if (crochets) s = crochets[1];
  else if (/^\d+\.\d+\.\d+\.\d+:\d+$/.test(s)) s = s.slice(0, s.lastIndexOf(':'));
  s = s.replace(/^::ffff:(?=\d+\.)/i, '');
  return net.isIP(s) ? s : null;
}

export function estPrivee(ip) {
  return /^(10\.|127\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.)/.test(ip)
    || /^(::1$|f[cd][0-9a-f]{2}:|fe80:)/i.test(ip);
}

// Liste séparée par des virgules : adresse (10.0.0.5), réseau (10.0.0.0/24) ou préfixe (10.0.0.).
// Un préfixe s'arrête toujours sur un point : « 10.7 » ne couvre pas 10.70.x.x.
export function creerListe(texte) {
  const entrees = (Array.isArray(texte) ? texte : String(texte || '').split(','))
    .map((s) => String(s).trim()).filter(Boolean);
  const bloc = new net.BlockList();
  const prefixes = [];
  let tous = false;
  for (const e of entrees) {
    const [base, masque] = e.split('/');
    const type = net.isIP(base);
    if (e === '*') tous = true;
    else if (type && masque !== undefined) bloc.addSubnet(base, Number(masque), type === 6 ? 'ipv6' : 'ipv4');
    else if (type) bloc.addAddress(base, type === 6 ? 'ipv6' : 'ipv4');
    else prefixes.push(/[.:]$/.test(e) ? e : e + '.');
  }
  return {
    vide: entrees.length === 0,
    tous,
    contient: (ip) => tous || prefixes.some((p) => ip.startsWith(p))
      || (net.isIP(ip) !== 0 && bloc.check(ip, net.isIP(ip) === 6 ? 'ipv6' : 'ipv4')),
  };
}

// - relais déclarés : on remonte la chaîne tant que l'adresse est celle d'un relais de confiance ;
// - aucun relais déclaré : X-Forwarded-For n'est lu que si la connexion vient d'une adresse privée,
//   et seule sa dernière valeur (écrite par ce relais) est retenue.
export function adresseClient(pair, xff, relais) {
  let ip = nettoyerIp(pair) || '';
  if (!xff) return ip;
  const chaine = String(xff).split(',');
  if (relais.vide) return (estPrivee(ip) && nettoyerIp(chaine.at(-1))) || ip;
  while (chaine.length && relais.contient(ip)) {
    const suivante = nettoyerIp(chaine.pop());
    if (!suivante) break;
    ip = suivante;
  }
  return ip;
}
