#!/bin/bash
# Crée le certificat HTTPS du relais (auto-signé, 2 ans). À lancer dans le dossier du relais, sur le serveur interne.
#   ./creer-certificat.sh 10.0.0.20 [nom-du-serveur…]     adresses et noms par lesquels le honeypot joint le relais
set -euo pipefail
cd "$(dirname "$0")"
[ $# -ge 1 ] || { echo "usage : $0 <adresse ou nom du relais> [autres…]" >&2; exit 2; }
san=""
for a in "$@"; do
  [[ "$a" =~ ^[A-Za-z0-9.:-]+$ ]] || { echo "adresse ou nom refusé : $a" >&2; exit 2; }
  if [[ "$a" =~ ^[0-9.]+$ || "$a" == *:* ]]; then san="$san,IP:$a"; else san="$san,DNS:$a"; fi
done
mkdir -p certs
[ ! -e certs/relais.key ] || { echo "certs/relais.key existe déjà : retirez-le pour le recréer." >&2; exit 1; }
MSYS_NO_PATHCONV=1 openssl req -x509 -newkey rsa:2048 -sha256 -nodes -days 730 -subj "/CN=ad-broker" \
  -addext "subjectAltName=${san#,}" -keyout certs/relais.key -out certs/relais.crt
chmod 600 certs/relais.key; chmod 644 certs/relais.crt
echo "Certificat : certs/relais.crt (à copier sur le honeypot). La clé certs/relais.key ne quitte pas ce serveur."
