#!/usr/bin/env bash
# =============================================================================
# check-detections.sh - vérifie, sur le capteur, que les attaques de
#                       attack-tests.sh ont bien été détectées
#
# Lit les alertes Suricata (eve.json) et les notices Zeek (notice.log),
# puis affiche, pour chaque catégorie d'attaque, le nombre de détections
# de chaque outil.
#
# Usage : sudo ./check-detections.sh [minutes]
#   minutes : ne compter que les événements des N dernières minutes
#             (défaut : 60 ; 0 = tout le fichier)
#
# Variables : EVE (/var/log/suricata/eve.json)
#             ZEEK_LOGS (/opt/zeek/logs/current)
# =============================================================================
set -euo pipefail

MINUTES="${1:-60}"
EVE="${EVE:-/var/log/suricata/eve.json}"
ZEEK_LOGS="${ZEEK_LOGS:-/opt/zeek/logs/current}"
NOTICE="$ZEEK_LOGS/notice.log"

command -v jq >/dev/null || { echo "jq est requis : sudo apt install jq" >&2; exit 1; }
[[ "$MINUTES" =~ ^[0-9]+$ ]] || { echo "Usage : $0 [minutes]" >&2; exit 1; }

SINCE=0
(( MINUTES > 0 )) && SINCE=$(( $(date +%s) - MINUTES * 60 ))

# --- Comptage des SID Suricata -----------------------------------------------
declare -A SID_COUNT=()
if [[ -r "$EVE" ]]; then
  while read -r n sid; do SID_COUNT[$sid]=$n; done < <(
    jq -r --argjson since "$SINCE" '
      # "2026-11-30T13:09:00.123456+0100" -> secondes epoch UTC
      def epoch:
        (.[0:19] + "Z" | fromdateiso8601)
        - ((if .[-5:-4] == "-" then -1 else 1 end)
           * ((.[-4:-2] | tonumber) * 3600 + (.[-2:] | tonumber) * 60));
      select(.event_type == "alert")
      | select((.timestamp | epoch) >= $since)
      | .alert.signature_id' "$EVE" 2>/dev/null | sort | uniq -c)
else
  echo "[!] $EVE illisible - Suricata ignoré" >&2
fi

# --- Comptage des notices Zeek -----------------------------------------------
declare -A NOTE_COUNT=()
if [[ -r "$NOTICE" ]]; then
  while read -r n note; do NOTE_COUNT[$note]=$n; done < <(
    jq -r --argjson since "$SINCE" 'select(.ts >= $since) | .note' "$NOTICE" 2>/dev/null | sort | uniq -c)
else
  echo "[!] $NOTICE absent (aucune notice Zeek pour l'instant, ou chemin à adapter)" >&2
fi

# --- Tableau des résultats ---------------------------------------------------
# Catégorie | SID Suricata attendus | Notice(s) Zeek attendue(s)
CHECKS=(
  "Ping / ICMP|1000001 1000002 1000003|TP1::Ping_Sweep"
  "Scan SYN|1000101|TP1::Port_Scan"
  "Scans XMAS / NULL / FIN|1000102 1000103 1000104|"
  "Scan UDP|1000105|"
  "Brute force SSH|1000201|SSH::Password_Guessing"
  "Brute force FTP|1000202|"
  "Telnet|1000203|TP1::Telnet_Usage"
  "Connexions RDP répétées|1000204|"
  "Injection SQL|1000301 1000302|HTTP::SQL_Injection_Attacker HTTP::SQL_Injection_Victim"
  "XSS / traversal / passwd / cmd|1000303 1000304 1000305 1000306|TP1::Web_Attack"
  "Outils (User-Agent)|1000401 1000402 1000403 1000404|TP1::Attack_Tool_User_Agent"
  "FTP anonyme|1000501|TP1::FTP_Anonymous_Login"
  "DNS .onion|1000502|TP1::DNS_Onion_Query"
)

fmt() {  # nombre -> texte coloré
  if [[ "$1" == "-" ]]; then printf '%-10s' "-"
  elif (( $1 > 0 )); then printf '\e[32m%-10s\e[0m' "$1"
  else printf '\e[31m%-10s\e[0m' "0"; fi
}

periode="toutes les données"
(( MINUTES > 0 )) && periode="les $MINUTES dernières minutes"
printf '\nDétections sur %s\n\n' "$periode"
printf '%-32s %-10s %-10s %s\n' "Catégorie" "Suricata" "Zeek" "Statut"
printf '%.0s-' {1..66}; echo

total=0; detected=0
for line in "${CHECKS[@]}"; do
  IFS='|' read -r label sids notes <<< "$line"
  s=0; for sid in $sids; do s=$(( s + ${SID_COUNT[$sid]:-0} )); done
  if [[ -n "$notes" ]]; then
    z=0; for n in $notes; do z=$(( z + ${NOTE_COUNT[$n]:-0} )); done
  else
    z="-"
  fi
  total=$(( total + 1 ))
  if (( s > 0 )) || [[ "$z" != "-" && "$z" -gt 0 ]]; then
    detected=$(( detected + 1 )); statut=$'\e[32mDÉTECTÉ\e[0m'
  else
    statut=$'\e[31mNON DÉTECTÉ\e[0m'
  fi
  printf '%-32s %s %s %s\n' "$label" "$(fmt "$s")" "$(fmt "$z")" "$statut"
done
printf '%.0s-' {1..66}; echo
printf '%d / %d catégories détectées    (- : pas de détection Zeek prévue)\n\n' "$detected" "$total"

# Autres notices Zeek (scripts Zeek standards : traceroute, certificats...)
others=$(for k in "${!NOTE_COUNT[@]}"; do
  grep -qw -- "$k" <<< "${CHECKS[*]}" || printf '  %-40s %s\n' "$k" "${NOTE_COUNT[$k]}"
done)
[[ -n "$others" ]] && printf 'Autres notices Zeek :\n%s\n\n' "$others"
exit 0
