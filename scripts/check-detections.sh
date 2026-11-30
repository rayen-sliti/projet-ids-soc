#!/usr/bin/env bash
# =============================================================================
# check-detections.sh - vérifie que les attaques de attack-tests.sh (TP1)
#                       et hids-tests.sh (TP2) ont bien été détectées
#
# TP1 (sur le capteur) : alertes Suricata (eve.json) et notices Zeek
#                        (notice.log), par catégorie d'attaque.
# TP2 (sur le manager) : alertes Wazuh (alerts.json), par scénario.
# Chaque partie n'est affichée que si ses fichiers sont lisibles : le script
# se lance donc aussi bien sur le capteur que sur le manager Wazuh.
#
# Usage : sudo ./check-detections.sh [minutes]
#   minutes : ne compter que les événements des N dernières minutes
#             (défaut : 60 ; 0 = tout le fichier)
#
# Variables : EVE (/var/log/suricata/eve.json)
#             ZEEK_LOGS (/opt/zeek/logs/current)
#             WAZUH_ALERTS (/var/ossec/logs/alerts/alerts.json)
# =============================================================================
set -euo pipefail

MINUTES="${1:-60}"
EVE="${EVE:-/var/log/suricata/eve.json}"
ZEEK_LOGS="${ZEEK_LOGS:-/opt/zeek/logs/current}"
NOTICE="$ZEEK_LOGS/notice.log"
WAZUH_ALERTS="${WAZUH_ALERTS:-/var/ossec/logs/alerts/alerts.json}"

command -v jq >/dev/null || { echo "jq est requis : sudo apt install jq" >&2; exit 1; }
[[ "$MINUTES" =~ ^[0-9]+$ ]] || { echo "Usage : $0 [minutes]" >&2; exit 1; }

SINCE=0
(( MINUTES > 0 )) && SINCE=$(( $(date +%s) - MINUTES * 60 ))

# Horodatage Suricata / Wazuh -> secondes epoch UTC
# ex. "2026-11-30T13:09:00.123456+0100" ou "2026-11-30T13:09:00.123+0000"
JQ_EPOCH='
  def epoch:
    (.[0:19] + "Z" | fromdateiso8601)
    - ((if .[-5:-4] == "-" then -1 else 1 end)
       * ((.[-4:-2] | tonumber) * 3600 + (.[-2:] | tonumber) * 60));
'

# --- Comptage des SID Suricata -----------------------------------------------
declare -A SID_COUNT=()
if [[ -r "$EVE" ]]; then
  while read -r n sid; do SID_COUNT[$sid]=$n; done < <(
    jq -r --argjson since "$SINCE" "$JQ_EPOCH"'
      select(.event_type == "alert")
      | select((.timestamp | epoch) >= $since)
      | .alert.signature_id' "$EVE" 2>/dev/null | sort | uniq -c)
fi

# --- Comptage des notices Zeek -----------------------------------------------
declare -A NOTE_COUNT=()
if [[ -r "$NOTICE" ]]; then
  while read -r n note; do NOTE_COUNT[$note]=$n; done < <(
    jq -r --argjson since "$SINCE" 'select(.ts >= $since) | .note' "$NOTICE" 2>/dev/null | sort | uniq -c)
fi

# --- Comptage des règles Wazuh -----------------------------------------------
declare -A RULE_COUNT=()
if [[ -r "$WAZUH_ALERTS" ]]; then
  while read -r n rid; do RULE_COUNT[$rid]=$n; done < <(
    jq -r --argjson since "$SINCE" "$JQ_EPOCH"'
      select((.timestamp | epoch) >= $since) | .rule.id' "$WAZUH_ALERTS" 2>/dev/null | sort | uniq -c)
fi

HAS_NIDS=0; [[ -r "$EVE" || -r "$NOTICE" ]] && HAS_NIDS=1
HAS_HIDS=0; [[ -r "$WAZUH_ALERTS" ]] && HAS_HIDS=1
if (( ! HAS_NIDS && ! HAS_HIDS )); then
  echo "Aucun log lisible : $EVE, $NOTICE, $WAZUH_ALERTS (lancer avec sudo ?)" >&2
  exit 1
fi

# --- Tableau des résultats ---------------------------------------------------
# Catégorie | SID Suricata attendus | Notice(s) Zeek attendue(s)
CHECKS=(
  "Ping / ICMP|1000010 1000011 1000012|TP1::Ping_Sweep"
  "Balayage SYN (règle imposée)|1000001|TP1::Port_Scan"
  "Scans XMAS / NULL / FIN|1000020 1000021 1000022|"
  "Scan UDP|1000023|"
  "Brute force SSH|1000030|SSH::Password_Guessing"
  "Brute force FTP|1000031|"
  "Telnet|1000032|TP1::Telnet_Usage"
  "Connexions RDP répétées|1000033|"
  "Injection SQL (règle imposée)|1000003|HTTP::SQL_Injection_Attacker HTTP::SQL_Injection_Victim"
  "Injection SQL OR 1=1|1000040|"
  "XSS / traversal / passwd / cmd|1000041 1000042 1000043 1000044|TP1::Web_Attack"
  "Nikto (règle imposée)|1000002|TP1::Attack_Tool_User_Agent"
  "Outils sqlmap / NSE / gobuster|1000050 1000051 1000052|"
  "FTP anonyme|1000060|TP1::FTP_Anonymous_Login"
  "DNS .onion|1000061|TP1::DNS_Onion_Query"
)

fmt() {  # nombre -> texte coloré
  if [[ "$1" == "-" ]]; then printf '%-10s' "-"
  elif (( $1 > 0 )); then printf '\e[32m%-10s\e[0m' "$1"
  else printf '\e[31m%-10s\e[0m' "0"; fi
}

periode="toutes les données"
(( MINUTES > 0 )) && periode="les $MINUTES dernières minutes"
STATUT_OK=$'\e[32mDÉTECTÉ\e[0m'
STATUT_KO=$'\e[31mNON DÉTECTÉ\e[0m'

# --- TP1 : NIDS --------------------------------------------------------------
if (( HAS_NIDS )); then
  [[ -r "$EVE" ]]    || echo "[!] $EVE illisible - colonne Suricata à 0" >&2
  [[ -r "$NOTICE" ]] || echo "[!] $NOTICE absent (aucune notice Zeek pour l'instant, ou chemin à adapter)" >&2

  printf '\nTP1 - NIDS : détections sur %s\n\n' "$periode"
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
      detected=$(( detected + 1 )); statut=$STATUT_OK
    else
      statut=$STATUT_KO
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
fi

# --- TP2 : HIDS (Wazuh) ------------------------------------------------------
# Scénario | règles Wazuh attendues | script de test
HIDS_CHECKS=(
  "Webshell PHP (règle imposée)|100101|hids-tests"
  "Nouvel utilisateur (règle imposée)|5902 100102|hids-tests"
  "Brute force SSH (hôte)|5712 5763 100103|attack-tests bruteforce"
  "Connexion après brute force|40112 100104|attack-tests compromission"
  "Fichiers de comptes / sudoers|100105|hids-tests"
  "Clé SSH autorisée|100106|hids-tests"
  "Tâche planifiée (cron)|100107|hids-tests"
  "Script déposé (racine web)|100108|hids-tests"
  "Attaque web (logs Apache)|31103 31104 31105 100109|attack-tests web"
  "Attaque web réussie (HTTP 200)|31106 100110|attack-tests web"
  "Réponse active (IP bloquée)|651 100111|attack-tests bruteforce"
)

if (( HAS_HIDS )); then
  printf '\nTP2 - HIDS : alertes Wazuh sur %s\n\n' "$periode"
  printf '%-32s %-10s %-28s %s\n' "Scénario" "Wazuh" "Généré par" "Statut"
  printf '%.0s-' {1..84}; echo

  total=0; detected=0
  for line in "${HIDS_CHECKS[@]}"; do
    IFS='|' read -r label rids source <<< "$line"
    w=0; for r in $rids; do w=$(( w + ${RULE_COUNT[$r]:-0} )); done
    total=$(( total + 1 ))
    if (( w > 0 )); then detected=$(( detected + 1 )); statut=$STATUT_OK; else statut=$STATUT_KO; fi
    printf '%-32s %s %-28s %s\n' "$label" "$(fmt "$w")" "$source" "$statut"
  done
  printf '%.0s-' {1..84}; echo
  printf '%d / %d scénarios détectés\n\n' "$detected" "$total"

  # Règles locales TP2 (100101-100199) les plus déclenchées
  tp2=$(for k in "${!RULE_COUNT[@]}"; do
    [[ "$k" =~ ^1001[0-9][0-9]$ ]] && printf '  %-10s %s\n' "$k" "${RULE_COUNT[$k]}"
  done | sort)
  [[ -n "$tp2" ]] && printf 'Règles locales TP2 déclenchées :\n%s\n\n' "$tp2"
fi
exit 0
