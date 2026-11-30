#!/usr/bin/env bash
# =============================================================================
# install-wazuh-agent.sh - installe et enrôle un agent Wazuh (TP2) sur un
#                          hôte Linux surveillé (Ubuntu / Debian)
#
# Usage : sudo ./install-wazuh-agent.sh <ip_manager> [nom_agent] [groupe]
#   nom_agent : défaut = hostname ; groupe : défaut = default
#   Version   : WAZUH_VERSION=4.x.y pour fixer la version de l'agent (elle ne
#               doit pas dépasser celle du manager).
#
# Le manager s'installe à part, avec l'installeur officiel (all-in-one) :
#   curl -sO https://packages.wazuh.com/4.x/wazuh-install.sh
#   sudo bash wazuh-install.sh -a
# =============================================================================
set -euo pipefail

MANAGER="${1:-}"
AGENT_NAME="${2:-$(hostname)}"
GROUP="${3:-default}"

info()  { printf '\e[1;34m[*]\e[0m %s\n' "$*"; }
ok()    { printf '\e[1;32m[+]\e[0m %s\n' "$*"; }
warn()  { printf '\e[1;33m[!]\e[0m %s\n' "$*"; }
die()   { printf '\e[1;31m[x]\e[0m %s\n' "$*" >&2; exit 1; }

[[ -n "$MANAGER" ]] || die "Usage : sudo $0 <ip_manager> [nom_agent] [groupe]"
[[ $EUID -eq 0 ]] || die "À lancer en root : sudo $0 $*"
command -v apt-get >/dev/null || die "Seuls Ubuntu / Debian sont pris en charge par ce script"

if ! ip -4 -o addr show | grep -q ' 192\.168\.10\.'; then
  warn "Cette machine n'a pas d'adresse dans 192.168.10.0/24 : est-ce bien un hôte du labo ?"
fi

# --- Dépôt Wazuh -------------------------------------------------------------
info "Ajout du dépôt Wazuh 4.x"
apt-get update -q
apt-get install -y -q curl gnupg apt-transport-https net-tools
curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH \
  | gpg --dearmor --yes -o /usr/share/keyrings/wazuh.gpg
chmod 644 /usr/share/keyrings/wazuh.gpg
echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" \
  > /etc/apt/sources.list.d/wazuh.list
apt-get update -q

# --- Installation et enrôlement ----------------------------------------------
PKG="wazuh-agent"
[[ -n "${WAZUH_VERSION:-}" ]] && PKG="wazuh-agent=${WAZUH_VERSION}-1"
info "Installation de $PKG (manager $MANAGER, agent $AGENT_NAME, groupe $GROUP)"
WAZUH_MANAGER="$MANAGER" WAZUH_AGENT_NAME="$AGENT_NAME" WAZUH_AGENT_GROUP="$GROUP" \
  DEBIAN_FRONTEND=noninteractive apt-get install -y -q "$PKG"

# Empêche une mise à jour involontaire au-delà de la version du manager
apt-mark hold wazuh-agent >/dev/null

# Autorise les commandes de surveillance (netstat, last) définies dans agent.conf
OPTS=/var/ossec/etc/local_internal_options.conf
grep -q '^logcollector.remote_commands=1' "$OPTS" 2>/dev/null \
  || echo "logcollector.remote_commands=1" >> "$OPTS"

systemctl daemon-reload
systemctl enable --now wazuh-agent
sleep 5

if grep -q "Connected to the server" /var/ossec/logs/ossec.log 2>/dev/null; then
  ok "Agent connecté au manager $MANAGER"
else
  warn "Connexion non confirmée : vérifier /var/ossec/logs/ossec.log et les ports 1514/1515 du manager"
fi
ok "Sur le manager : sudo /var/ossec/bin/agent_control -l"
