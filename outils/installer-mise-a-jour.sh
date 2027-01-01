#!/bin/bash
# Pose la mise à jour depuis la console : à lancer une fois sur le serveur, dans le dossier du honeypot, avec sudo.
#   sudo outils/installer-mise-a-jour.sh            pose        sudo outils/installer-mise-a-jour.sh --retirer      retire
# La tâche tourne avec le compte propriétaire du dossier, qui doit pouvoir utiliser Docker.
set -euo pipefail
ICI="$(cd "$(dirname "$0")/.." && pwd)"; TACHE=/etc/cron.d/honeypot-mise-a-jour
[ "$(id -u)" = 0 ] || { echo "À lancer avec sudo." >&2; exit 1; }
if [ "${1:-}" = --retirer ]; then rm -f "$TACHE"; rm -f "$ICI/maj/etat/etat.json"; echo "Tâche retirée."; exit 0; fi
[[ "$ICI" =~ ^[A-Za-z0-9/_.-]+$ ]] || { echo "Chemin du dossier non pris en charge : $ICI" >&2; exit 1; }
[ -d "$ICI/.git" ] || { echo "Le dossier doit venir d'un « git clone »." >&2; exit 1; }
COMPTE="$(stat -c %U "$ICI")"; GROUPE="$(stat -c %G "$ICI")"
comme() { if [ "$COMPTE" = root ]; then "$@"; else runuser -u "$COMPTE" -- "$@"; fi; }
comme docker compose version >/dev/null 2>&1 && comme docker ps >/dev/null 2>&1 || { echo "Le compte $COMPTE ne peut pas utiliser Docker." >&2; exit 1; }
for c in git flock; do command -v "$c" >/dev/null || { echo "Commande manquante : $c" >&2; exit 1; }; done
install -d -m 755 -o "$COMPTE" -g "$GROUPE" "$ICI/maj" "$ICI/maj/etat"
install -d -m 2770 -o 1000 -g "$GROUPE" "$ICI/maj/demandes"      # 1000 : compte « node » du conteneur
chmod 755 "$ICI/outils/mise-a-jour.sh"
{
  echo "# Mise à jour du honeypot depuis sa console (outils/mise-a-jour.sh)"
  echo "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
  [ -z "${COMPOSE_FILE:-}" ] || echo "COMPOSE_FILE=$COMPOSE_FILE"
  echo "* * * * * $COMPTE $ICI/outils/mise-a-jour.sh demande > /dev/null 2>&1"
  echo "$((RANDOM % 60)) 4 * * * $COMPTE $ICI/outils/mise-a-jour.sh verifier > /dev/null 2>&1"
} > "$TACHE"; chmod 644 "$TACHE"
comme "$ICI/outils/mise-a-jour.sh" verifier || true
echo "Posé. État : $ICI/maj/etat/etat.json"; cat "$ICI/maj/etat/etat.json"
