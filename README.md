# Honeypot de portails de connexion

Faux portails de connexion (messagerie, accès distant, VPN) destinés à la **détection** : ils
enregistrent les tentatives d'authentification, les enrichissent et les présentent dans une console
protégée. Aucun vrai service ne se trouve derrière, et aucune saisie n'est jamais acceptée.

**Pour installer le projet, suivez le [guide de déploiement](docs/GUIDE.md)** : principes, schéma,
installation pas à pas, réglages, lecture des alertes, annuaire, mise à jour, cadre légal.

> Usage **défensif uniquement**, sur un nom de domaine et un réseau dont vous avez la charge.

## Ce que ça fait

- **Trois leurres** : messagerie, « accès distant », VPN sur son propre port. Ils
  imitent une page Outlook et une page Sophos ; une page neutre, sans marque, se choisit dans la console.
  Ces marques appartiennent à leurs éditeurs : lisez l'avertissement du guide avant d'exposer le leurre.
- **Capture** de chaque saisie : identifiant, longueur et empreinte du mot de passe, adresse source,
  navigateur, date. Le mot de passe n'est **pas conservé en clair**, sauf réglage explicite.
- **Enrichissement**, source par source et au choix : mot de passe déjà vu dans une fuite, réputation
  et origine de l'adresse IP, fuites connues de l'adresse e-mail.
- **Score de risque** de 0 à 100, avec le détail des raisons (`lib/risk.js`).
- **Identifiants canari** : de faux identifiants à semer ; les voir saisis révèle une intrusion.
- **Politique de mot de passe** : chaque saisie est comparée à vos règles.
- **Alertes par courriel**, tableau de bord de synthèse, export CSV, journal des accès à la console.
- **Seul en DMZ, ou relié à l'annuaire.** Le leurre fonctionne sans aucune liaison avec le réseau interne ; les
  mots de passe saisis ne sont alors pas vérifiés.
- **Annuaire (facultatif)** : vérifier si un compte visé existe, si le mot de passe saisi est valide,
  voire désactiver le compte, par un relais séparé (`ad-broker/`) éteint et en simulation par défaut.

Node.js ≥ 20, **aucune dépendance npm**, Docker conseillé.

## Essai rapide

```bash
cp config.example.json config.json   # changer admin.path et admin.password
node server.js                       # leurres sur 8080 et 10443, console sur 9090
npm test                             # essais automatiques, sans service externe
```

## Fichiers

```
server.js              serveur HTTP, routeur, capture, console
lib/                   stockage, enrichissement, score, courriel, garde-fous de débit
views/                 pages des leurres et de la console
ad-broker/             relais facultatif vers l'annuaire, à installer sur un serveur interne
config.example.json    modèle de configuration
docs/GUIDE.md          guide de déploiement
test/                  essais automatiques
```

## Licence et contact

[PolyForm Noncommercial 1.0.0](LICENSE). Une collectivité, un service public, une association ou un
établissement d'enseignement peut utiliser, modifier et redistribuer le projet gratuitement, en
joignant la licence et sa mention de copyright. L'usage commercial est exclu. Le code est lisible par
tous, mais **ce n'est pas une licence open source**, puisqu'elle restreint les usages.

Questions, signalement d'une faille, demande d'usage commercial : Marc Chevalier, <marc@fbc.fr>.
Pour une faille, écrivez en privé plutôt que d'ouvrir un ticket public.
