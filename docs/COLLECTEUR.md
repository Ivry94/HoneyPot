# Collecteur central

Aujourd'hui chaque honeypot est une instance isolée avec sa propre console. Le **collecteur** est un
serveur central unique vers lequel plusieurs instances (DMZ, réseau interne…) **poussent leurs captures**.
Il offre une **vue consolidée** de toutes les attaques : compteurs globaux, répartition par pays, IP les
plus actives, comptes compromis, canaris rejoués, et la liste des dernières captures de toutes les instances.

C'est la pièce qui manquait face à T-Pot / HoneyWire : une supervision d'ensemble plutôt qu'une console par leurre.

## Sécurité — les deux règles

1. **HTTPS + jeton partagé.** L'ingestion n'accepte que le protocole HTTPS (sauf `localhost` pour un essai),
   et chaque requête porte l'en-tête `X-Collecteur-Token`, comparé à temps constant.
2. **Jamais de mot de passe.** L'instance ne transmet qu'une **liste blanche** de champs non sensibles ;
   le collecteur refuse d'en stocker d'autres. Un mot de passe envoyé par erreur est **écarté**, jamais
   stocké ni renvoyé. Champs transmis : `id, ts, ip, username, email, portal, ua, risk, canary, adValid,
   geo, passwordLen, passwordHash`.

La console est en **lecture seule**, protégée par authentification (Basic auth) sur un chemin secret, et
n'est jamais indexée (`X-Robots-Tag: noindex`).

## Lancer le collecteur

1. Copier le modèle de configuration et l'éditer :

   ```bash
   cp collecteur.config.example.json collecteur.config.json
   ```

   Renseigner au minimum :
   - `token` : un jeton long et aléatoire (le même côté instances) ;
   - `admin.user` / `admin.password` / `admin.path` : accès et chemin secret de la console ;
   - `https.key` / `https.cert` : certificat du collecteur (HTTPS en production) ;
   - `instances` : l'identifiant et le nom lisible de chaque instance attendue (purement indicatif pour l'affichage).

2. Démarrer :

   ```bash
   node collecteur.js
   # ou, configuration ailleurs :
   COLLECTEUR_CONFIG=/chemin/collecteur.config.json COLLECTEUR_DATA=/chemin/data node collecteur.js
   ```

### En Docker (recommandé)

Le collecteur réutilise la même image que le honeypot. Sur le serveur interne :

```sh
cp collecteur.config.example.json collecteur.config.json         # token, admin, path
bash outils/creer-certificat-collecteur.sh collecteur.interne    # (+ IP) → certs/collecteur.*
docker compose -f docker-compose.collecteur.yml up -d --build
```

Le compose publie le port `8443` (HTTPS), monte la configuration et le dossier `certs`, garde les
captures dans le volume `collecteur-data`, tourne durci (rootfs en lecture seule, `cap_drop: ALL`,
`no-new-privileges`) et surveille `/healthz`. Le certificat `certs/collecteur.crt` est à copier sur
chaque capteur/leurre et déclaré dans leur champ `caFile` ; la clé `certs/collecteur.key` ne quitte
jamais ce serveur. Aucune dépendance npm (Node ≥ 20).

### Réglages de configuration

| Clé | Rôle |
|---|---|
| `port`, `host` | écoute du serveur |
| `https.enabled/key/cert` | TLS ; obligatoire en production |
| `token` | jeton partagé attendu dans `X-Collecteur-Token` |
| `admin.user/password/path` | console de lecture seule (Basic auth, chemin secret) |
| `dataDir` | dossier de stockage (un fichier JSONL par instance) |
| `instances` | `[{ id, nom }]` des instances attendues (affichage) |
| `maxParInstance` | plafond de captures conservées par instance (défaut 20000) |
| `maxBodyKo` | taille maximale d'un corps reçu (défaut 64 Ko) |
| `maxParInstanceParMinute` | débit d'ingestion par instance (défaut 600/min) |
| `fraicheurMinutes` | au-delà, une instance est affichée « hors ligne » (défaut 15) |

## Configurer une instance honeypot pour pousser

Ajouter un bloc `collecteur` au `config.json` de l'instance (quatre champs) :

```json
"collecteur": {
  "enabled": true,
  "url": "https://collecteur.exemple.lan:8443",
  "token": "le-meme-jeton-que-le-collecteur",
  "instance": "dmz",
  "caFile": ""
}
```

- `url` : adresse HTTPS du collecteur (l'instance poste sur `url + /api/ingest`) ;
- `token` : le jeton partagé ;
- `instance` : nom court de cette instance (`dmz`, `interne`…), repris dans la vue consolidée ;
- `caFile` : chemin d'un certificat si le collecteur est auto-signé (sinon vide). Le certificat du
  collecteur est **toujours** vérifié ; on ne contourne jamais la vérification TLS.

L'envoi est **non bloquant** : une panne réseau du collecteur ne perturbe ni la capture ni la réponse au
leurre. L'instance continue de tenir sa propre console ; le collecteur n'est qu'une remontée en plus.

## Points d'entrée

| Route | Auth | Usage |
|---|---|---|
| `POST /api/ingest` | `X-Collecteur-Token` + `X-Instance` | une instance pousse une capture |
| `GET <path>/` | Basic auth | console HTML consolidée |
| `GET <path>/api/apercu` | Basic auth | compteurs globaux (JSON) |
| `GET <path>/api/captures?instance=&limite=` | Basic auth | captures consolidées, récentes d'abord (JSON) |
| `GET /healthz` | — | sonde de disponibilité |

## Tests

```bash
node --test test/collecteur.test.js
```

## Voir les sondes dans la console d'un leurre

La rubrique « Réseau » montre les connexions aux faux services (pas la découverte Windows). La console
les lit à la demande et n'enregistre rien.

1. Collecteur : ajouter `"tokenLecture"` (16 caractères au moins, différent de `token`), puis redémarrer.
2. Leurre (`config.json`) : `"sondes": { "url": "https://<collecteur>:8500", "token": "<tokenLecture>", "caFile": "<certificat>" }`,
   le certificat devant être monté dans le conteneur.
3. Pare-feu : autoriser le leurre vers le collecteur, port 8500 seulement.

**Sans nouveau flux**, si le leurre utilise déjà le relais d'annuaire : renseigner dans la config du relais
`"collecteur": { "url", "tokenLecture", "caFile" }`, et côté leurre seulement `"sondes": { "relais": true }`.

Si le leurre est exposé sur Internet, pesez ceci : sa compromission donnerait la lecture de ces sondes,
donc d'adresses internes.

Un courriel part (vérification chaque minute) aux comptes de la console qui ont coché les notifications,
si l'envoi de courriel est activé. Une même adresse sur un même service n'est pas redite avant 6 heures.
`"sondes": { "alerte": false }` le coupe. Le message contient des adresses internes.

## Envoyer au SIEM depuis le réseau interne

`./outils/siem.sh <adresse> <port> <udp|tcp>` sur le serveur interne : le collecteur envoie les connexions
aux faux services, le relais d'annuaire transmet les tentatives des faux portails. Aucun flux à ouvrir
depuis la DMZ. Côté leurre : `"diffusion": { "siem": { "enabled": true, "relais": true } }`.
