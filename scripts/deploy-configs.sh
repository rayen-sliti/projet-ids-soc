#!/usr/bin/env bash
# =============================================================================
# deploy-configs.sh - déploie les configurations du dépôt sur le capteur
#
# Usage : sudo ./deploy-configs.sh [suricata] [zeek] [splunk] [grafana]
#         (sans argument : tous les composants)
#
# Les fichiers système remplacés sont sauvegardés en <fichier>.bak.<date>.
# Chaque configuration est testée avant le redémarrage du service.
# =============================================================================
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
STAMP="$(date +%Y%m%d-%H%M%S)"
SPLUNK_HOME="${SPLUNK_HOME:-/opt/splunk}"

info()  { printf '\e[1;34m[*]\e[0m %s\n' "$*"; }
ok()    { printf '\e[1;32m[+]\e[0m %s\n' "$*"; }
warn()  { printf '\e[1;33m[!]\e[0m %s\n' "$*"; }
die()   { printf '\e[1;31m[x]\e[0m %s\n' "$*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "À lancer en root : sudo $0 $*"

# Copie avec sauvegarde de l'ancien fichier s'il diffère
install_file() {
  local src="$1" dst="$2"
  mkdir -p "$(dirname "$dst")"
  if [[ -f "$dst" ]] && ! cmp -s "$src" "$dst"; then
    cp -p "$dst" "$dst.bak.$STAMP"
    info "  sauvegarde : $dst.bak.$STAMP"
  fi
  install -m 0644 "$src" "$dst"
  ok "  $dst"
}

deploy_suricata() {
  info "Suricata"
  command -v suricata >/dev/null || die "Suricata absent (lancer install-capteur.sh)"
  install_file "$REPO/suricata/suricata.yaml" /etc/suricata/suricata.yaml
  install_file "$REPO/suricata/rules/local.rules" /etc/suricata/rules/local.rules

  info "  Téléchargement des règles ET Open (suricata-update)"
  suricata-update -q || warn "suricata-update a échoué (pas d'accès Internet ?) - local.rules reste actif"
  if [[ ! -f /var/lib/suricata/rules/suricata.rules ]]; then
    mkdir -p /var/lib/suricata/rules
    : > /var/lib/suricata/rules/suricata.rules
    warn "  suricata.rules vide créé pour que la configuration se charge"
  fi

  info "  Test de la configuration"
  suricata -T -c /etc/suricata/suricata.yaml >/dev/null || die "Configuration Suricata invalide"
  systemctl enable --now suricata >/dev/null 2>&1 || true
  systemctl restart suricata
  ok "Suricata redémarré"
}

deploy_zeek() {
  info "Zeek"
  local prefix
  if command -v zeek-config >/dev/null; then
    prefix="$(zeek-config --prefix)"
  elif [[ -x /opt/zeek/bin/zeek-config ]]; then
    prefix="$(/opt/zeek/bin/zeek-config --prefix)"
  else
    die "Zeek absent (lancer install-capteur.sh)"
  fi
  local zeekctl="$prefix/bin/zeekctl"
  local etc="$prefix/etc"
  [[ -f "$etc/node.cfg" ]] || etc=/etc/zeek

  install_file "$REPO/zeek/local.zeek"   "$prefix/share/zeek/site/local.zeek"
  install_file "$REPO/zeek/node.cfg"     "$etc/node.cfg"
  install_file "$REPO/zeek/networks.cfg" "$etc/networks.cfg"

  info "  Test et déploiement (zeekctl)"
  "$zeekctl" check  || die "Configuration Zeek invalide"
  "$zeekctl" deploy
  ok "Zeek déployé - logs dans $prefix/logs/current/"
  if [[ "$prefix" != "/opt/zeek" ]]; then
    warn "  Zeek n'est pas dans /opt/zeek : adapter les chemins de splunk/ et grafana/.env"
  fi
}

deploy_splunk() {
  info "Splunk"
  [[ -x "$SPLUNK_HOME/bin/splunk" ]] || { warn "Splunk absent de $SPLUNK_HOME - ignoré"; return 0; }
  local app_dst="$SPLUNK_HOME/etc/apps/tp1_nids"
  if [[ -d "$app_dst" ]]; then
    cp -a "$app_dst" "$app_dst.bak.$STAMP"
    info "  sauvegarde : $app_dst.bak.$STAMP"
    rm -rf "$app_dst"
  fi
  cp -r "$REPO/splunk/tp1_nids" "$app_dst"
  chown -R "$(stat -c %U "$SPLUNK_HOME")": "$app_dst"
  "$SPLUNK_HOME/bin/splunk" btool check --app=tp1_nids || die "Configuration Splunk invalide"
  "$SPLUNK_HOME/bin/splunk" restart
  ok "Application tp1_nids installée"
}

deploy_grafana() {
  info "Grafana (Docker)"
  command -v docker >/dev/null || { warn "Docker absent - ignoré"; return 0; }
  [[ -f "$REPO/grafana/.env" ]] || die "Créer grafana/.env à partir de grafana/.env.example (mot de passe admin)"
  (cd "$REPO/grafana" && docker compose up -d)
  ok "Grafana sur http://$(hostname -I | awk '{print $1}'):3000"
}

COMPONENTS=("$@")
[[ ${#COMPONENTS[@]} -gt 0 ]] || COMPONENTS=(suricata zeek splunk grafana)

for c in "${COMPONENTS[@]}"; do
  case "$c" in
    suricata) deploy_suricata ;;
    zeek)     deploy_zeek ;;
    splunk)   deploy_splunk ;;
    grafana)  deploy_grafana ;;
    *) die "Composant inconnu : $c (suricata, zeek, splunk, grafana)" ;;
  esac
done

ok "Déploiement terminé"
