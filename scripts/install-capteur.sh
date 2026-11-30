#!/usr/bin/env bash
# =============================================================================
# install-capteur.sh - installe les outils du capteur NIDS (TP1)
#
# Installe : Suricata, suricata-update, Zeek (dépôt openSUSE, dans /opt/zeek),
#            jq, ethtool, et vérifie Docker (pour la pile Grafana).
# Splunk n'est pas installé ici : son paquet se télécharge avec un compte
# sur splunk.com (voir docs/).
#
# Systèmes pris en charge : Ubuntu 22.04 / 24.04, Debian 12.
# Usage : sudo ./install-capteur.sh [interface]      (défaut : eth0)
# =============================================================================
set -euo pipefail

IFACE="${1:-eth0}"

info()  { printf '\e[1;34m[*]\e[0m %s\n' "$*"; }
ok()    { printf '\e[1;32m[+]\e[0m %s\n' "$*"; }
warn()  { printf '\e[1;33m[!]\e[0m %s\n' "$*"; }
die()   { printf '\e[1;31m[x]\e[0m %s\n' "$*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "À lancer en root : sudo $0 $*"
ip link show "$IFACE" >/dev/null 2>&1 || die "Interface $IFACE introuvable (ip -br link)"

# shellcheck disable=SC1091
. /etc/os-release
case "$ID" in
  ubuntu) ZEEK_REPO="xUbuntu_${VERSION_ID}" ;;
  debian) ZEEK_REPO="Debian_${VERSION_ID}" ;;
  *) die "Distribution non prise en charge : $ID" ;;
esac

# --- Paquets de base ---------------------------------------------------------
info "Mise à jour des paquets"
apt-get update -q
apt-get install -y -q curl gnupg jq ethtool ca-certificates software-properties-common

# --- Suricata ----------------------------------------------------------------
if [[ "$ID" == "ubuntu" ]]; then
  info "Ajout du PPA OISF (Suricata stable)"
  add-apt-repository -y ppa:oisf/suricata-stable
  apt-get update -q
fi
info "Installation de Suricata"
apt-get install -y -q suricata
command -v suricata-update >/dev/null || apt-get install -y -q suricata-update
ok "Suricata $(suricata -V | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)"

# --- Zeek --------------------------------------------------------------------
if ! command -v zeek >/dev/null && [[ ! -x /opt/zeek/bin/zeek ]]; then
  info "Ajout du dépôt Zeek ($ZEEK_REPO)"
  echo "deb http://download.opensuse.org/repositories/security:/zeek/${ZEEK_REPO}/ /" \
    > /etc/apt/sources.list.d/security_zeek.list
  curl -fsSL "https://download.opensuse.org/repositories/security:zeek/${ZEEK_REPO}/Release.key" \
    | gpg --dearmor --yes -o /etc/apt/trusted.gpg.d/security_zeek.gpg
  apt-get update -q
  info "Installation de Zeek (peut prendre quelques minutes)"
  DEBIAN_FRONTEND=noninteractive apt-get install -y -q zeek
fi
if [[ -d /opt/zeek/bin ]] && [[ ! -f /etc/profile.d/zeek.sh ]]; then
  echo 'export PATH=/opt/zeek/bin:$PATH' > /etc/profile.d/zeek.sh
fi
ok "Zeek $(/opt/zeek/bin/zeek --version 2>/dev/null || zeek --version)"

# --- Carte réseau : désactivation des offloads (recommandé pour un IDS) ------
# Sans cela, la carte réassemble les paquets et Suricata/Zeek voient des
# paquets plus grands que le MTU, ce qui fausse la détection.
info "Désactivation des offloads sur $IFACE"
ethtool -K "$IFACE" gro off lro off tso off gso off 2>/dev/null \
  || warn "Certains offloads n'ont pas pu être désactivés (normal sur une VM)"

# --- Docker (pile Grafana) ---------------------------------------------------
if command -v docker >/dev/null && docker compose version >/dev/null 2>&1; then
  ok "Docker et docker compose présents"
else
  warn "Docker / docker compose absents : nécessaires pour grafana/"
  warn "  Ubuntu : sudo apt install docker.io docker-compose-v2"
  warn "  Sinon  : https://docs.docker.com/engine/install/"
fi

ok "Installation terminée. Étape suivante : sudo ./deploy-configs.sh"
