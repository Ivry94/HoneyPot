#!/bin/bash
# Crée le certificat HTTPS du collecteur central (auto-signé, 2 ans). À lancer dans le dossier du
# collecteur, sur le serveur interne qui l'héberge.
#   ./outils/creer-certificat-collecteur.sh collecteur.interne 10.0.0.30
# Passer les adresses et noms par lesquels les capteurs/leurres joignent le collecteur.
# Le certificat certs/collecteur.crt est à copier sur chaque capteur/leurre (champ caFile) ;
# la clé certs/collecteur.key ne quitte jamais ce serveur.
set -euo pipefail
cd "$(dirname "$0")/.."
[ $# -ge 1 ] || { echo "usage : $0 <adresse ou nom du collecteur> [autres…]" >&2; exit 2; }
san=""
for a in "$@"; do
  [[ "$a" =~ ^[A-Za-z0-9.:-]+$ ]] || { echo "adresse ou nom refusé : $a" >&2; exit 2; }
  if [[ "$a" =~ ^[0-9.]+$ || "$a" == *:* ]]; then san="$san,IP:$a"; else san="$san,DNS:$a"; fi
done
mkdir -p certs
[ ! -e certs/collecteur.key ] || { echo "certs/collecteur.key existe déjà : retirez-le pour le recréer." >&2; exit 1; }
MSYS_NO_PATHCONV=1 openssl req -x509 -newkey rsa:2048 -sha256 -nodes -days 730 -subj "/CN=collecteur" \
  -addext "subjectAltName=${san#,}" -keyout certs/collecteur.key -out certs/collecteur.crt
chmod 600 certs/collecteur.key; chmod 644 certs/collecteur.crt
echo "Certificat : certs/collecteur.crt (à copier sur chaque capteur/leurre, champ caFile)."
echo "Clé : certs/collecteur.key (reste sur ce serveur)."
