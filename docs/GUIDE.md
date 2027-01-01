# Guide de déploiement

Pour un administrateur système qui découvre le projet. Comptez une demi-journée, hors validations
internes (voir [Cadre légal](#11-cadre-légal-en-france--points-à-faire-valider), à lancer en premier).

1. [Ce qu'est un honeypot](#1-ce-quest-un-honeypot)
2. [Trois principes à ne jamais enfreindre](#2-trois-principes-à-ne-jamais-enfreindre)
3. [Fonctionnement](#3-fonctionnement)
4. [Prérequis](#4-prérequis)
5. [Installation](#5-installation)
6. [Réglages](#6-réglages)
7. [Lire les alertes et réagir](#7-lire-les-alertes-et-réagir)
8. [Brancher un annuaire (facultatif)](#8-brancher-un-annuaire-facultatif)
9. [Mettre à jour, sauvegarder, désinstaller](#9-mettre-à-jour-sauvegarder-désinstaller)
10. [En cas de problème](#10-en-cas-de-problème)
11. [Cadre légal en France](#11-cadre-légal-en-france--points-à-faire-valider)
12. [Licence et contact](#12-licence-et-contact)

## 1. Ce qu'est un honeypot

Un honeypot (« pot de miel ») est un faux service. Personne n'a de raison légitime de s'y connecter :
toute tentative est donc un signal. Celui-ci imite des pages de connexion et répond toujours
« identifiant ou mot de passe incorrect ».

Il vous apprend **quels comptes sont visés, avec quels types de mots de passe et depuis où**. Il peut
révéler qu'un mot de passe réel circule, ou qu'un document contenant un identifiant piégé a été lu.

Ses limites :

- il ne bloque rien et ne protège pas vos vrais services ; il complète le filtrage, la double
  authentification et la supervision, sans les remplacer ;
- il ne voit que ce qui vient à lui : l'absence d'alerte ne prouve pas l'absence d'attaque ;
- un attaquant averti peut le reconnaître ;
- un agent peut s'y tromper et saisir son vrai mot de passe. Ne lui donnez jamais l'adresse d'un
  service que vos agents utilisent, ni une adresse qu'ils pourraient deviner.

## 2. Trois principes à ne jamais enfreindre

1. **L'isoler.** Considérez la machine comme perdue d'avance. Elle vit dans une zone séparée (DMZ) et
   ne peut ouvrir aucune connexion vers le réseau interne, sauf vers le relais d'annuaire si vous
   l'utilisez.
2. **Ne rien y mettre de réel.** Ni compte, ni document, ni clé d'un autre système, ni mot de passe
   réutilisé. Son mot de passe de console ne sert nulle part ailleurs.
3. **Ne jamais riposter.** Ni balayage, ni connexion, ni « test » de l'adresse qui vous attaque. C'est
   souvent la machine d'une autre victime, et c'est illégal. On observe, on protège, on signale.

## 3. Fonctionnement

```
  Internet
     │
     ▼
┌──────────────┐  X-Forwarded-For   ┌─────────────── DMZ ───────────────┐
│ Pare-feu /   │ ─────────────────► │ Honeypot                          │
│ reverse-proxy│                    │  8080   messagerie, accès distant │
│ (certificat) │                    │  10443  VPN                       │
└──────────────┘                    │  9090   console ◄── réseau        │
                                    │                     d'administration
                                    └──┬───────────────┬────────────────┘
                    HTTPS sortant      │               │  facultatif
                    (réputation, mail) ▼               ▼
                               Services choisis   Relais d'annuaire ──► API annuaire
                                                  (serveur interne)     ──► Active Directory
```

À chaque saisie :

1. la page répond « incorrect », quoi qu'il arrive ;
2. la tentative est enregistrée dans `data/attempts.jsonl` ;
3. les contrôles activés sont lancés en arrière-plan, le mot de passe restant en mémoire ;
4. un score de 0 à 100 est calculé, et une alerte part au-delà du seuil.

**Mots de passe.** Par défaut, seules restent la longueur et une empreinte qui permet de voir que deux
tentatives utilisent le même mot de passe. Sa clé change à chaque démarrage : deux empreintes ne se
comparent donc qu'entre deux redémarrages. Attention, une personne qui tape son mot de passe dans la
case « identifiant » le verra enregistré comme identifiant.

## 4. Prérequis

- Une machine Linux **dédiée**, en DMZ : 1 cœur, 1 Go de mémoire et 10 Go de disque suffisent.
- Docker avec Compose v2, et Git. Sans Docker : Node.js 20 ou plus.
- Un nom de domaine à vous et un nom d'hôte par leurre, par exemple `messagerie.example.org`.
- Un reverse-proxy ou un pare-feu applicatif qui porte le certificat TLS.
- L'accord du RSSI et de la personne déléguée à la protection des données.

Règles de pare-feu :

| Sens | Depuis → vers | Port | Règle |
|---|---|---|---|
| Entrant | reverse-proxy → honeypot | 8080, 10443 | autoriser |
| Entrant | réseau d'administration → honeypot | 22 | autoriser |
| Entrant | tout autre | tous | refuser |
| Sortant | honeypot → services choisis au chapitre 6 | 443, DNS | autoriser |
| Sortant | honeypot → serveur de courriel | 587 | si alertes par SMTP |
| Sortant | honeypot → relais d'annuaire | 8099 | si annuaire |
| Sortant | honeypot → réseau interne | tous | **refuser** |

Posez ces règles sur un équipement **extérieur** à la machine : les ports publiés par Docker
contournent les règles `ufw` locales.

## 5. Installation

### 5.1 Récupérer le projet

```bash
sudo mkdir -p /opt/honeypot && sudo chown "$USER" /opt/honeypot
git clone https://github.com/Ivry94/HoneyPot.git /opt/honeypot
cd /opt/honeypot
cp config.example.json config.json
```

### 5.2 Renseigner l'essentiel

Générez un chemin et un mot de passe :

```bash
echo "chemin       : /_$(openssl rand -hex 8)"
echo "mot de passe : $(openssl rand -base64 24)"
```

Puis modifiez dans `config.json` :

- `admin.path` et `admin.password` avec ces valeurs. **L'adresse de la console est propre à chaque instance** :
  tirez-la au hasard, gardez-la secrète et communiquez-la, avec le mot de passe, à la personne qui exploitera le
  leurre, au moment de la mise en œuvre. Le mot de passe du modèle est refusé ;
- `branding.orgName` et `branding.orgDomain` : nom affiché et domaine de messagerie ;
- `portals.mail.host` et `portals.remoteHosts` : noms d'hôte des leurres ;
- `capture.trustedProxy` : adresse du reverse-proxy **vue depuis le honeypot**.

Ce fichier contient des secrets. Le conteneur tourne sous l'identifiant 1000, qui doit pouvoir le lire :

```bash
sudo chown 1000:1000 config.json && sudo chmod 600 config.json
```

### 5.3 Démarrer

```bash
docker compose -f docker-compose.yml -f docker-compose.console.yml up -d --build
docker compose logs honeypot
```

Lisez les lignes `[sécurité]` du journal : chacune signale un réglage à risque.

Pour un essai sans Docker, sur un poste : `node server.js`.

### 5.4 Vérifier

```bash
curl -I http://127.0.0.1:8080/          # 302 vers /owa/
curl -s -o /dev/null -w '%{http_code}\n' \
  -d 'username=essai&password=essai' http://127.0.0.1:8080/owa/auth.owa     # 302
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8080/<admin.path>/  # 404 : console absente du leurre
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:9090/<admin.path>/  # 401 : console présente, protégée
```

Ouvrez la console. Par défaut elle n'est publiée que sur la machine elle-même : passez par un tunnel,
puis ouvrez `http://127.0.0.1:9090/<admin.path>/`.

```bash
ssh -L 9090:127.0.0.1:9090 utilisateur@honeypot
```

La tentative « essai » doit apparaître sous `<admin.path>/detail`. Supprimez-la.

### 5.5 Publier les leurres

Sur le reverse-proxy, dirigez `messagerie.example.org` et `acces.example.org` vers le port 8080, et
l'hôte VPN vers le port 10443. Avec nginx :

```nginx
location / {
    proxy_pass http://<honeypot>:8080;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
}
```

**Ne publiez jamais le port 9090.** Depuis un téléphone hors de votre réseau, faites une saisie et
vérifiez que l'adresse affichée est bien celle du téléphone. Si c'est celle du proxy, corrigez
`capture.trustedProxy`.

> ⚠️ **Habillages de produits tiers.** Ce dépôt fournit deux habillages qui imitent une page Microsoft
> Outlook et une page Sophos. Ces apparences et ces marques appartiennent à leurs éditeurs : les trouver
> ici ne vous en donne aucun droit. Par défaut les leurres servent une page neutre, libre de droits
> (`portals.mail.theme` et `portals.vpn.theme` à `"neutre"`). N'activez un habillage de produit
> (`"outlook"`, `"sophos"`) que pour un leurre interne autorisé par écrit, jamais sur un site public ni
> comme une vraie page d'hameçonnage, et faites-le valider par votre service juridique (chapitre 11).

### 5.6 Semer un canari (conseillé)

Console → « Canaris » : créez un faux identifiant et déposez-le là où seul un intrus le lirait, par
exemple dans un vieux fichier d'un partage. Notez l'emplacement. S'il est saisi, même une fois,
l'alerte part avec un score de 100.

## 6. Réglages

`config.json` est lu au démarrage : relancez ensuite avec `docker compose restart`. Les réglages
marqués ◆ se changent aussi dans la console (« Clés ») ; la valeur de la console, gardée dans
`data/settings.json`, l'emporte alors sur `config.json`.

### Écoute et console

| Réglage | Rôle | Conseil |
|---|---|---|
| `port`, `host` | écoute des leurres messagerie et accès distant | garder 8080 avec Docker |
| `https.enabled`, `key`, `cert` | TLS porté par l'application (messagerie et console, pas le VPN) | préférer le reverse-proxy |
| `admin.path` | chemin secret de la console | aléatoire |
| `admin.user`, `admin.password` | compte principal | 20 caractères ou plus |
| `admin.port` | port réservé à la console ; absent, elle partage celui du leurre | toujours le renseigner |
| `admin.host` | adresse d'écoute de la console | `0.0.0.0` avec Docker, `127.0.0.1` sans |

Avec Docker, `ADMIN_BIND` choisit l'adresse du serveur qui publie la console, et `BIND`, `PORT`,
`VPN_BIND` et `VPN_PORT` celles des leurres. Écrivez-les dans un fichier `.env`. Dix mots de passe
refusés bloquent une adresse pendant 15 minutes.

Créez un compte par personne (« Comptes »). Le rôle « lecture » ne voit jamais un mot de passe en clair
et ne modifie rien.

### Capture et conservation

| Réglage | Rôle | Modèle |
|---|---|---|
| `capture.storePlaintextPassword` | conserver les mots de passe en clair. Revenir à `false` **efface au démarrage** ceux déjà enregistrés | `false` |
| `capture.retentionDays` | effacer les tentatives après N jours ; 0 = jamais | 90 |
| `capture.passwordRetentionDays` | effacer les mots de passe en clair après N jours ; 0 = jamais | 7 |
| `capture.maxAttempts` | nombre maximal de tentatives gardées ; les plus anciennes partent d'abord | 20000 |
| `capture.maxPerIpPerMinute`, `maxPerMinute` | au-delà, la page répond mais rien n'est enregistré | 30 et 300 |
| `capture.trustedProxy` | relais dont on croit `X-Forwarded-For` : adresse, réseau `10.0.0.0/24` ou préfixe `10.0.0.`, séparés par des virgules | vide |

Si `trustedProxy` est vide, l'en-tête n'est lu que lorsque la connexion vient d'une adresse privée. En
production, renseignez-le, en listant **tous** les relais traversés.

### Leurres

| Réglage | Rôle |
|---|---|
| `portals.mail.theme`, `portals.vpn.theme` | `neutre` : page générique fournie |
| `portals.mail.title`, `portals.vpn.title` | titre affiché |
| `portals.mail.host` | nom d'hôte utilisé dans les redirections |
| `portals.remoteHosts` | noms d'hôte qui ouvrent directement « accès distant », sinon `/acces-distant/` |
| `portals.vpn.enabled`, `portals.vpn.port` | leurre VPN ; avec Docker, `VPN_PORT` doit avoir la même valeur |
| `branding.orgName`, `branding.orgDomain` | nom affiché ; domaine des adresses considérées comme internes |

Vous pouvez adapter `views/portal-neutre.html`. Imiter la page d'un éditeur demande **son accord** :
logos, polices et pages sont protégés.

### Enrichissement

Chaque source reçoit une donnée. N'activez que celles que votre organisation a validées.

| Réglage | Source | Ce qui sort de chez vous |
|---|---|---|
| `enrichment.pwnedPasswords` ◆ | Pwned Passwords | 5 caractères de l'empreinte du mot de passe |
| `enrichment.geoip` ◆ | ipwho.is | adresse IP source |
| `enrichment.abuseipdb`, `abuseipdbKey` ◆ | AbuseIPDB (clé) | adresse IP source |
| `enrichment.hibpBreaches`, `hibpApiKey` ◆ | Have I Been Pwned (clé payante) | **adresse e-mail saisie** |
| console : réputation IP | DNSBL, GreyNoise, StopForumSpam, VirusTotal, OTX | adresse IP source |
| console : nœuds Tor | Tor Project | rien (liste téléchargée) |
| console : fuites de mots de passe | Hudson Rock, ProxyNova, LeakCheck, XposedOrNot, DeHashed | **adresses e-mail internes** |

Une requête DNS est toujours faite sur le domaine de l'adresse saisie.

### Alertes par courriel

| Réglage | Rôle |
|---|---|
| `mail.enabled` | activer les alertes |
| `mail.mode` | `smtp`, ou `brevo` (API HTTPS, avec `brevoApiKey`) |
| `mail.host`, `port`, `user`, `pass` | serveur SMTP |
| `mail.secure` | `starttls` (587), `ssl` (465) ou `none` |
| `mail.rejectUnauthorized` | `true` : vérifier le certificat du serveur. À garder |
| `mail.senderEmail`, `senderName`, `to` | expéditeur et destinataires |
| `mail.alertMinRisk` | score à partir duquel une alerte part |
| `mail.throttleMinutes` | délai minimal entre deux alertes sur une même cible |

Le message ne contient jamais le mot de passe. Pour l'essayer, ouvrez, connecté comme administrateur,
`<admin.path>/api/test-mail`.

## 7. Lire les alertes et réagir

| Score | Niveau | Sens habituel |
|---|---|---|
| 0 à 19 | faible | bruit de fond, robots |
| 20 à 44 | moyen | tentative opportuniste |
| 45 à 69 | élevé | compte interne visé, avec des indices sérieux |
| 70 à 100 | critique | à examiner le jour même |

Le détail d'une tentative donne les raisons du score. Regardez-les avant d'agir.

| Vous voyez | À faire |
|---|---|
| Des identifiants génériques (`admin`, `test`) | Rien. C'est le quotidien d'Internet |
| Un compte interne réel visé plusieurs fois | Vérifier la double authentification et les connexions récentes du compte, prévenir l'agent |
| Plusieurs comptes réels visés en peu de temps | Une liste de vos agents circule : surveiller les vrais portails, chercher ces adresses IP dans leurs journaux |
| Le mot de passe figure dans une fuite de ce compte | Demander un changement de mot de passe |
| **Mot de passe valide dans l'annuaire** | Urgence : réinitialiser le mot de passe, fermer les sessions, examiner les connexions passées, ouvrir un incident |
| **Canari rejoué** | Urgence : l'emplacement semé a été lu. Chercher qui y a accédé ; l'intrus est peut-être déjà à l'intérieur |
| L'agent s'est trompé de portail | Lui faire changer son mot de passe et revoir le nom d'hôte du leurre |

Prudence avec l'adresse source : VPN, proxy et machines piratées la rendent peu fiable. Bloquer une
adresse aide rarement longtemps, et peut gêner des utilisateurs légitimes. Conservez une copie des
éléments utiles avant leur expiration si vous comptez déposer plainte.

## 8. Brancher un annuaire (facultatif)

Le honeypot fonctionne très bien sans. N'y venez qu'après quelques semaines d'usage, car cette fonction
fait sortir un flux de la DMZ vers l'interne.

### Ce qu'il faut

Le honeypot ne parle jamais à l'annuaire. Il interroge le **relais** `ad-broker/`, installé sur un
serveur interne, qui n'accepte que trois demandes. Le relais appelle lui-même une **API HTTP** devant
votre annuaire. **Cette API n'est pas fournie, et le relais ne parle pas LDAP** : il faut en avoir une,
ou écrire une petite passerelle qui respecte ce contrat.

| Demande du relais (en-tête `X-API-KEY`) | Réponse attendue |
|---|---|
| `GET {lookupPath}{identifiant}` | 200 et une liste de comptes : `sAMAccountName`, `userPrincipalName`, `proxyAddresses`, `displayName`, `userAccountControl`, `badPwdCount`, `lockoutTime` |
| `POST {authPath}` avec `{username, password}` | 200 si le mot de passe est bon, 401 sinon |
| `POST {disable.endpointPath}` avec `{compte, actif:false, par}` | 200 si le compte est désactivé |

Droits minimaux du compte utilisé par l'API : lecture des attributs ci-dessus, et rien d'autre. Le droit
d'activer ou de désactiver ne s'ajoute qu'à l'étape 4, sur les seules unités d'organisation des agents,
**jamais sur les comptes d'administration ou de service**.

### Installer le relais

```bash
cd ad-broker
cp config.example.json config.json    # apm.url, apm.key, brokerToken (openssl rand -hex 32), allowFrom
touch ad-broker.log
sudo chown 1000:1000 config.json ad-broker.log && sudo chmod 600 config.json ad-broker.log
# décommenter « user: "1000:1000" » dans docker-compose.yml
docker compose up -d --build
```

Activez `https` dans ce fichier (clé et certificat à monter dans le conteneur) : sans lui, le jeton et
les mots de passe saisis traversent le réseau en clair. Si le certificat vient de votre autorité
interne, le honeypot doit la connaître : montez-la et indiquez-la dans `NODE_EXTRA_CA_CERTS`.
`allowFrom` n'admet que l'adresse du honeypot.

### Avancer par étapes

| Étape | Honeypot (`adCheck`) | Relais (`disable`) | Effet |
|---|---|---|---|
| 1. Recherche | `enabled: true` | `enabled: false` | dit si le compte visé existe. Aucun risque |
| 2. Vérification | + `validate: true` | `enabled: false` | essaie le mot de passe saisi, une fois |
| 3. **Mode essai** | + `autoDisable: true` | `enabled: true`, `dryRun: true` | note ce qui **aurait** été désactivé |
| 4. Réel | idem | `dryRun: false` | désactive le compte |

Restez au moins un mois en étape 3, et relisez `ad-broker.log` avec le RSSI avant toute étape 4.

**Peut-on faire désactiver un agent en tapant seulement son identifiant ? Non.** Il faut que l'annuaire
confirme le mot de passe. En revanche, chaque mot de passe faux essayé à l'étape 2 compte comme un échec
sur le vrai compte. Le relais s'arrête donc :

- à 2 essais par compte et par heure (`guards.maxAuthPerAccountPerHour`) ;
- dès que le compte a déjà 3 échecs (`guards.skipIfBadPwdCountGte`) ;
- à 30 essais par heure au total (`guards.maxAuthPerHour`).

Votre seuil de verrouillage doit être **d'au moins 6 échecs**. En dessous, abaissez ces valeurs, ou
restez à l'étape 1.

Avant l'étape 4 :

- remplissez `disable.excludeAccounts` (relais) et `autoDisableExclude` (honeypot) : administrateurs,
  comptes de service, compte de secours, élus et astreintes. Ces listes sont vides au départ et rien
  n'exclut ces comptes à votre place ;
- gardez `disable.maxPerHour` bas (5) ;
- écrivez la procédure de réactivation et qui peut la lancer la nuit et le week-end.

Un compte n'est traité qu'une fois jusqu'au redémarrage du honeypot et du relais, même si l'appel a
échoué : vérifiez toujours l'état réel du compte dans l'annuaire.

## 9. Mettre à jour, sauvegarder, désinstaller

**Mettre à jour depuis la console**

Le bouton « Mise à jour » (administrateurs) montre la version installée, la dernière disponible et ce qui
change, puis l'installe. À activer une fois sur le serveur :

```bash
cd /opt/honeypot
sudo outils/installer-mise-a-jour.sh
```

Avec la console sur son propre port, précisez-le, sinon elle ne serait plus publiée après la mise à jour :

```bash
sudo COMPOSE_FILE=docker-compose.yml:docker-compose.console.yml outils/installer-mise-a-jour.sh
```

Le honeypot étant exposé, il ne se met pas à jour lui-même : il n'a ni accès à Docker, ni droit d'écrire
son code. La console dépose une demande ; une tâche du serveur la traite dans la minute. Elle ne prend le
code que sur la branche `main` du dépôt cloné, refuse un historique réécrit ou des fichiers modifiés sur
place, attend dix minutes entre deux mises à jour et remet l'ancienne version si la nouvelle ne démarre pas.

À savoir : qui contrôle le dépôt d'origine contrôle votre honeypot. Pour garder la main, clonez votre propre
copie, ou exigez des commits signés (`SIGNATURE=oui` dans `outils/mise-a-jour.sh`, clés importées sur le
serveur). Le relais d'annuaire se met à jour à part. Journal : `maj/etat/journal.log`. Pour retirer la tâche :
`sudo outils/installer-mise-a-jour.sh --retirer`.

**Mettre à jour à la main**

```bash
cd /opt/honeypot
git pull
docker compose -f docker-compose.yml -f docker-compose.console.yml up -d --build
docker compose logs --tail 50 honeypot
```

Comparez `config.example.json` au vôtre : un réglage absent garde son ancien comportement. Mettez aussi
l'image de base à jour chaque mois avec `docker compose build --pull`.

**Sauvegarder** : `config.json` et le dossier `data` (captures, comptes, canaris, clés). La sauvegarde
contient des données personnelles et des secrets : chiffrez-la, et appliquez-lui la même durée de
conservation.

```bash
docker compose cp honeypot:/app/data ./sauvegarde-data
```

**Désinstaller** : retirez d'abord les règles du reverse-proxy et du pare-feu, ainsi que les canaris
semés. Puis, **l'option `-v` effaçant définitivement les captures** :

```bash
docker compose -f docker-compose.yml -f docker-compose.console.yml down -v
```

Supprimez ensuite le dossier, les sauvegardes, les clés d'API externes et, s'il existe, le relais avec
sa clé.

## 10. En cas de problème

| Symptôme | Cause probable |
|---|---|
| Le conteneur redémarre sans cesse, `EACCES` sur `config.json` | le fichier n'est pas lisible par l'identifiant 1000 (§ 5.2) |
| Console : 401 avec le bon mot de passe | c'est encore celui du modèle |
| Console : 429 | dix refus depuis cette adresse ; attendre 15 minutes ou redémarrer |
| Console : 404 | elle a son propre port (`admin.port`), ou le chemin est faux |
| Console : 403 « origine refusée » | le proxy devant la console change l'en-tête `Host` ; le conserver |
| Toutes les tentatives ont la même adresse | `capture.trustedProxy` incomplet, ou `X-Forwarded-For` non transmis |
| « débit dépassé » dans le journal | envoi massif en cours ; rien à faire, le leurre continue de répondre |
| Annuaire « non testée » | garde-fou du relais : la raison est indiquée entre parenthèses |

## 11. Cadre légal en France : points à faire valider

Ceci est une liste de questions, **pas un avis juridique**. Faites-la valider par la personne déléguée à
la protection des données (DPD), le RSSI et le service juridique **avant** la mise en service.

- **Finalité et base légale.** Les captures contiennent des données personnelles : adresses IP,
  identifiants, parfois adresses d'agents. Quelle base retenir pour la sécurité du système
  d'information, sachant qu'une autorité publique ne peut pas invoquer l'intérêt légitime pour ses
  missions ?
- **Registre et analyse d'impact.** Inscrire le traitement au registre ; décider si une analyse
  d'impact est nécessaire, en particulier avec l'annuaire.
- **Information.** Comment informer les agents (charte informatique, instances du personnel) sans
  révéler l'emplacement du leurre ?
- **Durée de conservation.** Le modèle propose 90 jours. À fixer et à justifier, sauvegardes comprises.
- **Mots de passe.** Les conserver en clair est-il vraiment nécessaire ? Le modèle dit non.
- **Accès.** Qui consulte la console, avec quel compte nominatif ?
- **Services externes.** Chaque source du chapitre 6 reçoit des données, parfois hors de l'Union
  européenne : sous-traitance, transferts.
- **Désactivation automatique.** Une décision prise sans intervention humaine sur le compte d'un agent :
  quel contrôle, quel recours ?
- **Marques et apparence.** Les habillages « Outlook » et « Sophos » reproduisent les marques et l'apparence
  de Microsoft et de Sophos, qui leur appartiennent ; les livrer dans ce dépôt n'en donne aucun droit. Ne les
  activez que pour un leurre interne autorisé, jamais sur un service public ni comme une vraie page
  d'hameçonnage. Sans réglage, les leurres prennent la page neutre, libre de droits.
- **Pas de riposte.** Accéder au système de l'attaquant relève de l'accès frauduleux (article 323-1 du
  Code pénal).
- **Incident.** Si un vrai compte est compromis : procédure interne, plainte, notification éventuelle à
  la CNIL (72 heures en cas de violation de données personnelles présentant un risque).

## 12. Licence et contact

Le projet est sous licence [PolyForm Noncommercial 1.0.0](../LICENSE). Une collectivité ou un service
public peut l'utiliser, l'adapter et le transmettre gratuitement, à condition de joindre la licence et
la ligne suivante :

> Required Notice: Copyright Marc Chevalier (marc@fbc.fr)

L'usage commercial est exclu. Le code est lisible par tous, mais ce n'est **pas une licence open
source**.

Questions, signalement d'une faille (en privé), demande d'usage commercial : <marc@fbc.fr>.
