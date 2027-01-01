# Capteur interne (mouchards de protocole)

Un capteur à poser **sur le réseau local**, pas en DMZ. Il complète le leurre de phishing
(capture d'identifiants) par de la **détection d'intrusion interne** : sur un LAN, personne
n'a de raison de se connecter à un faux SSH ou d'interroger un faux nom de machine. **Toute
sonde reçue est donc anormale** — scan, mouvement latéral, rançongiciel qui balaie le réseau,
ou empoisonnement de résolution de noms (façon *Responder*).

Chaque événement est remonté au **collecteur central** (voir `docs/COLLECTEUR.md`), à côté des
captures du leurre DMZ, dans une vue consolidée. Aucun secret n'est jamais transmis.

## Ce qu'il voit — et ne voit pas

| Technique | Vu ? |
|---|---|
| Connexion TCP établie / scan `nmap -sT` sur un port leurre | ✅ |
| Diffusion de découverte Windows : **LLMNR** (5355), **NBT-NS** (137), **mDNS** (5353), **SSDP** (1900) | ✅ |
| Scan SYN furtif (`nmap -sS`), balayage ICMP, découverte **ARP** | ❌ — il faut un analyseur de paquets (Suricata/Zeek sur un port miroir), pas ce capteur |

Le capteur n'ouvre **aucun nouveau port sur Internet** : il n'a de sens qu'à l'intérieur.

## Mise en place

1. Copier `capteur.config.example.json` en `capteur.config.json`.
2. Renseigner `collecteur.url` (en **https**, le certificat est vérifié ; un collecteur
   auto-signé se déclare via `caFile`) et le `token` partagé avec le collecteur.
3. Choisir les faux services TCP (`tcp`) et les écoutes de découverte (`udp`). Mettre une
   entrée à `false` pour la désactiver.
4. Lancer : `node capteur.js` (ou `CAPTEUR_CONFIG=/chemin/capteur.config.json node capteur.js`).

### En Docker (recommandé)

Le capteur réutilise la même image que le honeypot. Sur la VM du LAN :

```sh
cp capteur.config.example.json capteur.config.json   # renseigner collecteur.url/token/instance
docker compose -f docker-compose.capteur.yml up -d --build
```

Le compose impose `network_mode: host` (obligatoire pour recevoir les diffusions), tourne en
`root` avec la seule capacité `NET_BIND_SERVICE` (pour se lier aux ports < 1024), système de
fichiers en lecture seule, et un `healthcheck` sur `healthPort` (9100 par défaut, laissé à
`127.0.0.1`). Le journal local est conservé dans le volume `capteur-data`.

> **Conflits de ports** : en réseau hôte, les faux services se lient aux **vrais** ports de la VM.
> Si un vrai SSH occupe déjà le 22, le faux SSH sera ignoré (les autres tiennent). Prévoir une VM
> dédiée minimale (SSH d'administration déplacé sur un autre port), ou mapper les faux services sur
> des ports hauts dans `capteur.config.json`.

### Réseau et privilèges

- **Adresse** : le capteur doit tourner sur une machine/VM ayant **sa propre adresse sur le LAN**
  (une IP privée du segment à surveiller), pas derrière du NAT. C'est cette adresse qui « voit » le segment.
- **Diffusions** : pour recevoir les broadcasts/multicasts du LAN, le capteur doit être sur le
  réseau de l'hôte. En Docker : `network_mode: host` (un réseau *bridge* NAT ne les reçoit pas).
  Les broadcasts ne franchissent pas les routeurs : prévoir un capteur **par VLAN** à surveiller.
- **Ports privilégiés** (< 1024 : 22, 21, 23, 137…) : exécuter en root, ou donner la capacité
  `cap_net_bind_service` au binaire node. Un port refusé est **ignoré** ; les autres continuent.
  Pour éviter les privilèges, on peut mapper les faux services sur des ports hauts.

## Réglages

| Clé | Rôle |
|---|---|
| `instance` | Nom de ce capteur dans la vue consolidée (ex. `capteur-lan`). |
| `tcp` | Service → port (ou `true` pour le port standard, `false` pour désactiver). |
| `udp` | Écoutes de découverte : `llmnr`, `nbtns`, `mdns`, `ssdp`. |
| `bannieres` | Renvoyer une bannière de service (SSH, FTP…) avant de journaliser. |
| `antiReboundMs` | Une même sonde répétée n'est remontée qu'une fois par fenêtre (défaut 15 s). |
| `journalLocal` | Fichier JSONL de preuve locale ; `false` pour le désactiver. |
| `healthPort` | Port d'une sonde `/healthz` (0 = désactivée), à lier à `healthHost` (127.0.0.1 par défaut). |

## Sécurité

- Jamais de mot de passe ni de contenu sensible transmis : l'événement suit la liste blanche du
  collecteur (`id, ts, ip, portal, username, ua, risk`). `username` ne porte que le **nom demandé**
  d'une requête LLMNR/NBT-NS (utile pour repérer l'empoisonnement), jamais un identifiant réel.
- Remontée en **https** uniquement (sauf collecteur sur `localhost`), certificat vérifié.
- Les faux services ne font qu'accepter, éventuellement envoyer une bannière figée, et fermer :
  ils n'exécutent rien de ce qu'on leur envoie.
