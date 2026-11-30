#!/usr/bin/env bash
# =============================================================================
# deploy-configs.sh - déploie les configurations du dépôt (TP1 et TP2)
#
# Usage : sudo ./deploy-configs.sh [composant ...]
#   Composants : suricata zeek splunk grafana wazuh forwarder-nids forwarder-wazuh
#   Sans argument : tous les composants installés sur cette machine (les
#   absents sont ignorés). Avec arguments : un composant absent est une erreur.
#
#   splunk          : applications tp1_nids et tp2_hids (indexeur 192.168.20.30)
#   grafana         : pile Grafana + plugin Infinity (Docker, 192.168.20.40)
#   wazuh           : manager Wazuh (ossec.conf, local_rules.xml, agent.conf)
#   forwarder-nids  : Universal Forwarder de la sonde (eve.json + logs Zeek)
#   forwarder-wazuh : Universal Forwarder du manager (alerts.json)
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

EXPLICIT=0   # 1 si les composants ont été donnés en argument
# Composant non installé : erreur s'il a été demandé, sinon simplement ignoré
missing() {
  (( EXPLICIT )) && die "$1"
  warn "$1 - ignoré"
  return 0
}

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
  command -v suricata >/dev/null || { missing "Suricata absent (lancer install-capteur.sh)"; return 0; }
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
    missing "Zeek absent (lancer install-capteur.sh)"; return 0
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
  [[ -x "$SPLUNK_HOME/bin/splunk" ]] || { missing "Splunk absent de $SPLUNK_HOME"; return 0; }
  local app app_dst owner
  owner="$(stat -c %U "$SPLUNK_HOME")"
  # tp1_nids d'abord : tp2_hids utilise ses index suricata et zeek
  for app in tp1_nids tp2_hids; do
    app_dst="$SPLUNK_HOME/etc/apps/$app"
    if [[ -d "$app_dst" ]]; then
      # sauvegarde hors de etc/apps, sinon Splunk la chargerait comme une app
      mkdir -p "$SPLUNK_HOME/etc/apps-backup"
      mv "$app_dst" "$SPLUNK_HOME/etc/apps-backup/$app.$STAMP"
      info "  sauvegarde : $SPLUNK_HOME/etc/apps-backup/$app.$STAMP"
    fi
    cp -r "$REPO/splunk/$app" "$app_dst"
    chown -R "$owner": "$app_dst"
    "$SPLUNK_HOME/bin/splunk" btool check --app="$app" || die "Configuration Splunk invalide ($app)"
    ok "  application $app"
  done
  "$SPLUNK_HOME/bin/splunk" restart
  ok "Splunk redémarré"
}

deploy_grafana() {
  info "Grafana (Docker)"
  command -v docker >/dev/null || { missing "Docker absent"; return 0; }
  [[ -f "$REPO/grafana/.env" ]] || { missing "grafana/.env absent (le créer à partir de .env.example)"; return 0; }
  (cd "$REPO/grafana" && docker compose up -d)
  ok "Grafana sur http://$(hostname -I | awk '{print $1}'):3000"
}

deploy_wazuh() {
  info "Wazuh manager"
  local ossec=/var/ossec
  [[ -x "$ossec/bin/wazuh-analysisd" ]] || { missing "Wazuh manager absent de $ossec"; return 0; }

  install_file "$REPO/wazuh/ossec.conf"                "$ossec/etc/ossec.conf"
  install_file "$REPO/wazuh/rules/local_rules.xml"     "$ossec/etc/rules/local_rules.xml"
  install_file "$REPO/wazuh/shared/default/agent.conf" "$ossec/etc/shared/default/agent.conf"
  chown root:wazuh "$ossec/etc/ossec.conf" "$ossec/etc/rules/local_rules.xml"
  chown wazuh:wazuh "$ossec/etc/shared/default/agent.conf"
  chmod 660 "$ossec/etc/ossec.conf" "$ossec/etc/rules/local_rules.xml" "$ossec/etc/shared/default/agent.conf"

  info "  Test de la configuration et des règles"
  "$ossec/bin/wazuh-analysisd" -t || die "Configuration ou règles Wazuh invalides"
  "$ossec/bin/verify-agent-conf" || die "agent.conf invalide"
  systemctl restart wazuh-manager
  ok "Wazuh manager redémarré - agent.conf poussé aux agents du groupe default"
}

deploy_forwarder() {
  local name="$1" src="$REPO/splunk/forwarder/$2" home="${SPLUNKFORWARDER_HOME:-/opt/splunkforwarder}"
  info "Universal Forwarder ($name)"
  [[ -x "$home/bin/splunk" ]] || { missing "Universal Forwarder absent de $home"; return 0; }
  [[ -d "$src" ]] || { missing "Configuration $src absente"; return 0; }
  local owner; owner="$(stat -c %U "$home")"
  for f in "$src"/*.conf; do install_file "$f" "$home/etc/system/local/$(basename "$f")"; done
  chown -R "$owner": "$home/etc/system/local"
  "$home/bin/splunk" restart
  "$home/bin/splunk" list forward-server 2>/dev/null || warn "  vérifier le serveur de destination (192.168.20.30:9997)"
  ok "Universal Forwarder $name redémarré"
}

COMPONENTS=("$@")
if [[ ${#COMPONENTS[@]} -gt 0 ]]; then
  EXPLICIT=1
else
  COMPONENTS=(suricata zeek wazuh splunk grafana forwarder-nids forwarder-wazuh)
fi

for c in "${COMPONENTS[@]}"; do
  case "$c" in
    suricata)        deploy_suricata ;;
    zeek)            deploy_zeek ;;
    splunk)          deploy_splunk ;;
    grafana)         deploy_grafana ;;
    wazuh)           deploy_wazuh ;;
    forwarder-nids)  deploy_forwarder "sonde NIDS" sonde-nids ;;
    forwarder-wazuh) deploy_forwarder "manager Wazuh" wazuh-manager ;;
    *) die "Composant inconnu : $c (suricata, zeek, splunk, grafana, wazuh, forwarder-nids, forwarder-wazuh)" ;;
  esac
done

ok "Déploiement terminé"
