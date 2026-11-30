#!/usr/bin/env bash
# =============================================================================
# hids-tests.sh - simule, SUR UN HÔTE SURVEILLÉ PAR WAZUH, les actions d'un
#                 attaquant après compromission, pour valider les règles TP2
#
# À lancer en root sur une machine de TEST du labo (agent Wazuh installé).
# Toutes les modifications sont inoffensives et annulées à la fin :
#   - utilisateur tp2-test (sans mot de passe, connexion impossible)  -> 100102
#   - fichier /etc/sudoers.d/tp2-test (commentaire seulement)        -> 100105
#   - /root/.ssh/authorized_keys2 avec une clé factice invalide       -> 100106
#     (seulement si ce fichier n'existe pas déjà)
#   - fichier /etc/cron.d/tp2-test (commentaire seulement)           -> 100107
#   - script PHP inoffensif dans /var/www/html                       -> 100101
#
# Note : l'énoncé S4 crée l'utilisateur « backdoor » et modifie /etc/sudoers.
# Ce script emploie un nom dédié (tp2-test) et /etc/sudoers.d/ (inclus par
# /etc/sudoers), plus sûrs et nettoyables, qui déclenchent les mêmes règles.
#
# Usage : sudo ./hids-tests.sh [--no-cleanup]
#   --no-cleanup : laisse les fichiers en place (nettoyage : sudo ./hids-tests.sh --cleanup)
# =============================================================================
set -euo pipefail

TEST_USER="tp2-test"
SUDOERS_FILE="/etc/sudoers.d/tp2-test"
CRON_FILE="/etc/cron.d/tp2-test"
WEB_DIR="/var/www/html"
WEB_FILE="$WEB_DIR/tp2-test-shell.php"
KEY_FILE="/root/.ssh/authorized_keys2"
KEY_MARK="tp2-test-factice"
WAIT="${WAIT:-20}"   # secondes laissées à la FIM temps réel avant nettoyage

info()  { printf '\e[1;34m[*]\e[0m %s\n' "$*"; }
step()  { printf '\e[1;36m  -> %s\e[0m\n' "$*"; }
ok()    { printf '\e[1;32m[+]\e[0m %s\n' "$*"; }
warn()  { printf '\e[1;33m  [!] %s\e[0m\n' "$*"; }
die()   { printf '\e[1;31m[x]\e[0m %s\n' "$*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "À lancer en root : sudo $0 $*"

cleanup() {
  info "Nettoyage"
  rm -f "$SUDOERS_FILE" "$CRON_FILE" "$WEB_FILE"
  # authorized_keys2 supprimé seulement s'il ne contient que la clé de test
  if [[ -f "$KEY_FILE" ]] && [[ "$(grep -vc "$KEY_MARK" "$KEY_FILE")" == 0 ]]; then
    rm -f "$KEY_FILE"
  fi
  if id "$TEST_USER" >/dev/null 2>&1; then
    userdel -r "$TEST_USER" 2>/dev/null || userdel "$TEST_USER"
  fi
  ok "Modifications de test supprimées"
}

case "${1:-}" in
  --cleanup)    cleanup; exit 0 ;;
  --no-cleanup) CLEAN=0 ;;
  "")           CLEAN=1 ;;
  *) die "Option inconnue : $1" ;;
esac

systemctl is-active --quiet wazuh-agent || systemctl is-active --quiet wazuh-manager \
  || die "Ni wazuh-agent ni wazuh-manager actif : cette machine n'est pas surveillée"
ip -4 -o addr show | grep -q ' 192\.168\.10\.' \
  || warn "Pas d'adresse dans 192.168.10.0/24 : est-ce bien une machine du labo ?"

printf 'Machine : %s\n' "$(hostname)"
read -r -p "Créer les modifications de test sur cette machine du labo ? [o/N] " rep
[[ "$rep" =~ ^[oOyY]$ ]] || exit 0

info "Simulation de persistance"
step "Création de l'utilisateur $TEST_USER (règle 100102)"
id "$TEST_USER" >/dev/null 2>&1 || useradd -m -s /usr/sbin/nologin "$TEST_USER"
sleep 2

step "Ajout de $SUDOERS_FILE, commentaire seul (règle 100105)"
printf '# TP2 HIDS - fichier de test, aucun droit accordé\n' > "$SUDOERS_FILE"
chmod 0440 "$SUDOERS_FILE"
visudo -cf "$SUDOERS_FILE" >/dev/null || { rm -f "$SUDOERS_FILE"; die "Fichier sudoers de test invalide"; }

if [[ -e "$KEY_FILE" ]]; then
  warn "$KEY_FILE existe déjà : test de clé SSH ignoré pour ne pas le modifier"
else
  step "Clé SSH factice (invalide, inutilisable) dans $KEY_FILE (règle 100106)"
  [[ -d /root/.ssh ]] || warn "/root/.ssh n'existait pas : l'alerte n'arrivera qu'au prochain scan FIM"
  install -d -m 700 /root/.ssh
  printf 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINVALIDETP2TESTKEYNOTUSABLE %s\n' "$KEY_MARK" > "$KEY_FILE"
  chmod 600 "$KEY_FILE"
fi

step "Ajout de $CRON_FILE, commentaire seul (règle 100107)"
printf '# TP2 HIDS - fichier de test, aucune tâche planifiée\n' > "$CRON_FILE"
chmod 0644 "$CRON_FILE"

if [[ -d "$WEB_DIR" ]]; then
  step "Dépôt d'un script PHP inoffensif dans $WEB_DIR (règle 100101)"
  printf '<?php echo "TP2 HIDS - fichier de test FIM"; ?>\n' > "$WEB_FILE"
else
  warn "$WEB_DIR absent : test webshell ignoré (pas de serveur web)"
fi

if (( CLEAN )); then
  info "Attente de ${WAIT}s pour la détection en temps réel"
  sleep "$WAIT"
  cleanup
else
  warn "Fichiers laissés en place. Nettoyage : sudo $0 --cleanup"
fi

ok "Tests HIDS terminés. Sur le manager : sudo ./scripts/check-detections.sh"
