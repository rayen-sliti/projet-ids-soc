#!/usr/bin/env bash
# =============================================================================
# run-all-tests.sh - orchestre une session de test du SOC en une commande.
#
# Les trois scripts de test tournent sur des machines différentes :
#   - attack-tests.sh   -> depuis Kali (attaquant)        VERS la cible
#   - hids-tests.sh      -> sur l'hôte surveillé par Wazuh (agent)
#   - check-detections.sh-> sur la sonde NIDS / le manager Wazuh (lecture logs)
#
# Ce script détecte le rôle de la machine où il s'exécute et lance l'étape
# qui lui revient, puis indique quoi lancer sur les autres machines. Sur un
# labo où plusieurs rôles sont co-hébergés, « --role all » enchaîne tout.
#
# Usage :
#   ./run-all-tests.sh [--role auto|attacker|host|sensor|all]
#                      [--target 192.168.10.20] [--minutes 30] [--keep]
#                      [-- test ...]        (tests passés à attack-tests.sh)
#
#   --role auto   (défaut) : détecte le rôle et lance l'étape correspondante
#   --role all             : attaquant -> hôte -> (attente) -> vérification
#   --target IP            : cible des attaques (défaut 192.168.10.20)
#   --minutes N            : fenêtre de check-detections (défaut 30)
#   --keep                 : hids-tests sans nettoyage (--no-cleanup)
#   -- test ...            : limite attack-tests à ces tests (scan web ...)
#
# Rien n'est lancé contre une IP hors 192.168.10.0/24 (garde-fou des scripts).
# =============================================================================
set -uo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SCRIPTS="$REPO/scripts"

ROLE="auto"
TARGET="192.168.10.20"
MINUTES="30"
KEEP=0
ATTACK_TESTS=()

# --- Lecture des options -----------------------------------------------------
while [[ $# -gt 0 ]]; do
  case "$1" in
    --role)    ROLE="${2:-}"; shift 2 ;;
    --target)  TARGET="${2:-}"; shift 2 ;;
    --minutes) MINUTES="${2:-}"; shift 2 ;;
    --keep)    KEEP=1; shift ;;
    --)        shift; ATTACK_TESTS=("$@"); break ;;
    -h|--help) sed -n '2,33p' "$0"; exit 0 ;;
    *) echo "Option inconnue : $1 (voir --help)" >&2; exit 1 ;;
  esac
done

c_info() { printf '\n\e[1;34m######## %s ########\e[0m\n' "$*"; }
c_ok()   { printf '\e[1;32m[+]\e[0m %s\n' "$*"; }
c_warn() { printf '\e[1;33m[!]\e[0m %s\n' "$*"; }
c_next() { printf '\e[1;35m[>]\e[0m %s\n' "$*"; }

have() { command -v "$1" >/dev/null 2>&1; }
is_manager() { [[ -x /var/ossec/bin/wazuh-analysisd ]]; }
is_agent()   { [[ -x /var/ossec/bin/wazuh-agentd ]] && ! is_manager; }
is_sensor()  { have suricata || [[ -d /opt/zeek/logs ]] || is_manager; }

# --- Détection du rôle -------------------------------------------------------
detect_role() {
  if is_sensor; then echo sensor
  elif is_agent;  then echo host
  elif have nmap; then echo attacker
  else echo unknown
  fi
}

# --- Étapes ------------------------------------------------------------------
run_attacker() {
  c_info "ATTAQUANT -> scénarios d'attaque vers $TARGET"
  [[ $EUID -eq 0 ]] || { c_warn "attack-tests nécessite root (scans SYN). Relance : sudo $0 ..."; return 1; }
  bash "$SCRIPTS/attack-tests.sh" "$TARGET" "${ATTACK_TESTS[@]}"
  c_ok "Attaques terminées."
  c_next "Sur la sonde / le manager, relève les détections : sudo $SCRIPTS/check-detections.sh $MINUTES"
}

run_host() {
  c_info "HÔTE SURVEILLÉ -> simulation post-compromission (Wazuh)"
  [[ $EUID -eq 0 ]] || { c_warn "hids-tests nécessite root. Relance : sudo $0 ..."; return 1; }
  if (( KEEP )); then bash "$SCRIPTS/hids-tests.sh" --no-cleanup; else bash "$SCRIPTS/hids-tests.sh"; fi
  c_ok "Scénarios hôte terminés."
  c_next "Sur le manager Wazuh, relève les détections : sudo $SCRIPTS/check-detections.sh $MINUTES"
}

run_sensor() {
  c_info "SONDE / MANAGER -> vérification des détections ($MINUTES dernières min)"
  have jq || { c_warn "jq requis : sudo apt install jq"; return 1; }
  bash "$SCRIPTS/check-detections.sh" "$MINUTES"
  c_ok "Vérification terminée."
  c_next "Reporte les alertes relevées dans docs/registre-tests.md, puis : $SCRIPTS/make-livrables.sh"
}

# --- Orchestration -----------------------------------------------------------
[[ "$TARGET" =~ ^192\.168\.10\. ]] || { echo "Cible hors réseau de TP : $TARGET" >&2; exit 1; }

case "$ROLE" in
  auto)
    R="$(detect_role)"
    c_ok "Rôle détecté : $R"
    case "$R" in
      sensor)   run_sensor ;;
      host)     run_host ;;
      attacker) run_attacker ;;
      *) c_warn "Rôle indéterminé. Précise --role attacker|host|sensor (ou --role all)."; exit 1 ;;
    esac
    ;;
  attacker) run_attacker ;;
  host)     run_host ;;
  sensor)   run_sensor ;;
  all)
    c_warn "Mode 'all' : à utiliser seulement si attaquant, hôte et sonde sont sur CETTE machine."
    run_attacker || true
    run_host || true
    WAIT="${WAIT:-25}"
    c_info "Attente ${WAIT}s (indexation Splunk + FIM temps réel)"; sleep "$WAIT"
    run_sensor || true
    c_ok "Session complète terminée."
    ;;
  *) echo "Rôle inconnu : $ROLE (auto|attacker|host|sensor|all)" >&2; exit 1 ;;
esac
