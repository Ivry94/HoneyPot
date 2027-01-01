#!/bin/bash
# Renseigne le SIEM sur le serveur interne (collecteur et relais) et les redémarre.
#   ./outils/siem.sh <adresse> <port> <udp|tcp> [dossier-du-relais]
set -euo pipefail
cd "$(dirname "$0")/.."
[ $# -ge 3 ] && [[ "$2" =~ ^[0-9]+$ ]] && [[ "$3" =~ ^(udp|tcp)$ ]] || { echo "usage : $0 <adresse> <port> <udp|tcp> [dossier-du-relais]" >&2; exit 2; }
relais="${4:-../ad-broker}"
python3 - "$1" "$2" "$3" collecteur.config.json "$relais/config.json" <<'PY'
import json,sys
h,p,proto,*fichiers=sys.argv[1:]
for f in fichiers:
    c=json.load(open(f))
    s=c.get('siem') or {}
    s.update(host=h,port=int(p),proto=proto)
    if f.startswith('collecteur'): s.setdefault('org',"Ville d'Ivry-sur-Seine")
    c['siem']=s
    open(f,'w').write(json.dumps(c,indent=2,ensure_ascii=False))
PY
docker compose -f docker-compose.collecteur.yml restart
(cd "$relais" && docker compose restart)
echo "SIEM : $1:$2 ($3). Vérifiez l'arrivée d'un événement."
