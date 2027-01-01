#!/bin/bash
# Mise à jour du honeypot, lancée sur le SERVEUR (hors conteneur) par une tâche posée avec outils/installer-mise-a-jour.sh.
#   mise-a-jour.sh demande     chaque minute : traite la demande déposée depuis la console, s'il y en a une
#   mise-a-jour.sh verifier    chaque nuit : regarde s'il existe une version plus récente
#   mise-a-jour.sh appliquer   à la main : met à jour tout de suite
# Le honeypot est tenu pour compromis : de sa demande, on ne retient qu'un mot parmi deux. Rien d'autre n'est lu, recopié ni exécuté.
# Code pris uniquement sur la branche suivie du dépôt d'origine, en avance rapide. Si la nouvelle version ne démarre pas, l'ancienne est remise.
set -Eeuo pipefail
ICI="$(cd "$(dirname "$0")/.." && pwd)"; cd "$ICI"
DEMANDE="$ICI/maj/demandes/demande.json"; ETAT="$ICI/maj/etat"; BRANCHE="${BRANCHE:-main}"
ESSAI_S="${ESSAI_S:-120}"                   # secondes laissées à la nouvelle version pour démarrer
SIGNATURE="${SIGNATURE:-non}"               # « oui » : refuser un commit sans signature valide (git verify-commit)
mode="${1:-}"
case "$mode" in demande|verifier|appliquer) ;; *) echo "usage : $0 demande|verifier|appliquer" >&2; exit 2 ;; esac
mkdir -p "$ETAT"
exec 9>"$ETAT/verrou"; flock -n 9 || exit 0

if [ "$mode" = demande ]; then
  [ -e "$DEMANDE" ] || [ -L "$DEMANDE" ] || exit 0
  mot=""
  # Un lien posé par un honeypot compromis ferait lire un autre fichier : ignoré.
  if [ -f "$DEMANDE" ] && [ ! -L "$DEMANDE" ]; then mot="$(head -c 400 -- "$DEMANDE" | tr -d '\0' | grep -oE '"action":"(verifier|mettre-a-jour)"' | head -1 || true)"; fi
  rm -f -- "$DEMANDE"
  case "$mot" in '"action":"verifier"') mode=verifier ;; '"action":"mettre-a-jour"') mode=appliquer ;; *) exit 0 ;; esac
fi

json() { printf '%s' "$1" | tr '\000-\037' ' ' | cut -c1-300 | sed 's/\\/\\\\/g; s/"/\\"/g'; }
version() { git show "$1:package.json" 2>/dev/null | sed -n 's/.*"version": *"\([^"]*\)".*/\1/p' | head -1; }
publier() {   # étape, message
  local retard=null disponible="" liste="" l
  if git rev-parse -q --verify "origin/$BRANCHE" >/dev/null; then
    retard="$(git rev-list --count "HEAD..origin/$BRANCHE")"
    disponible="$(version "origin/$BRANCHE") ($(git rev-parse --short "origin/$BRANCHE"))"
    while IFS= read -r l; do [ -z "$l" ] || liste="$liste${liste:+,}\"$(json "$l")\""; done < <(git log --format=%s -n 20 "HEAD..origin/$BRANCHE")
  fi
  printf '{"le":"%s","etape":"%s","message":"%s","installee":"%s","disponible":"%s","retard":%s,"nouveautes":[%s]}\n' \
    "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$1" "$(json "$2")" "$(json "$(version HEAD) ($(git rev-parse --short HEAD))")" "$(json "$disponible")" "$retard" "$liste" > "$ETAT/etat.json.tmp"
  chmod 644 "$ETAT/etat.json.tmp"; mv "$ETAT/etat.json.tmp" "$ETAT/etat.json"
  echo "$(date '+%F %T') $1 : $2" >> "$ETAT/journal.log"
}
echec() { trap - ERR; publier echec "$1"; exit 1; }
trap 'echec "erreur inattendue (ligne $LINENO)"' ERR

lancer() { docker compose up -d --build >> "$ETAT/construction.log" 2>&1; }
demarre() {   # le contrôle de santé de l'image fait foi
  local i id s
  for ((i = 0; i < ESSAI_S; i += 3)); do
    id="$(docker compose ps -q honeypot 2>/dev/null || true)"
    s="$([ -z "$id" ] || docker inspect -f '{{.State.Health.Status}}' "$id" 2>/dev/null || true)"
    [ "$s" != healthy ] || return 0
    [ "$s" != unhealthy ] || return 1
    sleep 3
  done
  return 1
}

git fetch --quiet origin "+refs/heads/$BRANCHE:refs/remotes/origin/$BRANCHE" 2>/dev/null || echec "dépôt d'origine injoignable : $(git remote get-url origin | sed -E 's#//[^@/]+@#//#')"
if [ "$mode" = verifier ]; then
  if [ "$(git rev-list --count "HEAD..origin/$BRANCHE")" = 0 ]; then publier "à jour" "Aucune version plus récente."; else publier disponible "Une version plus récente est disponible."; fi
  exit 0
fi

avant="$(git rev-parse HEAD)"; cible="$(git rev-parse "origin/$BRANCHE")"
[ "$avant" != "$cible" ] || { publier "à jour" "Aucune version plus récente."; exit 0; }
git diff --quiet HEAD -- || echec "Des fichiers du projet ont été modifiés sur le serveur : mise à jour à faire à la main."
git merge-base --is-ancestor "$avant" "$cible" || echec "L'historique du dépôt d'origine a changé : mise à jour à faire à la main."
if [ "$SIGNATURE" = oui ]; then git verify-commit "$cible" >/dev/null 2>&1 || echec "Signature absente ou inconnue : rien n'a été installé."; fi
: > "$ETAT/construction.log"
publier "en cours" "Installation de la nouvelle version…"
# Des fichiers copiés à la main peuvent porter le nom de fichiers apportés par la nouvelle version : Git refuserait de
# les écraser. Ils sont mis de côté dans maj/etat/ecartes, et remis si l'on revient en arrière.
ECARTES="$ETAT/ecartes"; rm -rf -- "$ECARTES"; mkdir -p "$ECARTES"
while IFS= read -r -d '' f; do
  if [ -e "$f" ] || [ -L "$f" ]; then mkdir -p "$ECARTES/$(dirname "$f")"; mv -- "$f" "$ECARTES/$f"; fi
done < <(git diff -z --name-only --no-renames --diff-filter=A "$avant" "$cible")
revenir() { git reset --quiet --hard "$avant"; cp -a "$ECARTES/." .; }
git merge --quiet --ff-only "$cible" 2>> "$ETAT/construction.log" || { revenir; echec "Git a refusé la nouvelle version : rien n'a changé. Voir maj/etat/construction.log."; }
if lancer && demarre; then publier "à jour" "Mise à jour installée."; exit 0; fi
revenir
if lancer && demarre; then echec "La nouvelle version n'a pas démarré : l'ancienne a été remise. Voir maj/etat/construction.log."; fi
echec "La nouvelle version n'a pas démarré et l'ancienne non plus : intervenir sur le serveur."
