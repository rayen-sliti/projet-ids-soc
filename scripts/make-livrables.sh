#!/usr/bin/env bash
# =============================================================================
# make-livrables.sh - génère les livrables à rendre (TP1 et TP2)
#
# Produit, dans ./livrables/ :
#   TP1_configurations.zip            (L2 TP1 : Suricata, Zeek, UF sonde, app Splunk TP1)
#   TP2_configurations_completes.zip  (L2 TP2 : + Wazuh, app Splunk TP2, UF manager)
#   dashboards-grafana/*.json         (L3 : exports JSON des 3 tableaux de bord)
#   recherches-spl/*.conf             (L3 : recherches SPL enregistrées)
#   MANIFEST.txt                      (inventaire horodaté)
#
# Les captures d'écran (PNG) restent à ajouter dans docs/captures/ puis dans
# le dossier de rendu : ce script ne les invente pas.
#
# Usage : ./scripts/make-livrables.sh
# =============================================================================
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="$REPO/livrables"
STAMP="$(date +%Y-%m-%d)"

# Fabrique une archive ZIP à partir de chemins du dépôt, en excluant les
# .gitkeep. Utilise 'zip' s'il est présent, sinon python3 (zipfile) en repli,
# pour fonctionner sur toute machine du labo sans dépendance supplémentaire.
make_zip() {
  local zipfile="$1"; shift
  if command -v zip >/dev/null; then
    ( cd "$REPO" && zip -q -r "$zipfile" "$@" -x '*/.gitkeep' )
  else
    ( cd "$REPO" && python3 - "$zipfile" "$@" <<'PY'
import os, sys, zipfile
zipfile_path, paths = sys.argv[1], sys.argv[2:]
with zipfile.ZipFile(zipfile_path, "w", zipfile.ZIP_DEFLATED) as z:
    for p in paths:
        if os.path.isfile(p):
            z.write(p)
        else:
            for root, _, files in os.walk(p):
                for f in files:
                    if f == ".gitkeep":
                        continue
                    z.write(os.path.join(root, f))
PY
    )
  fi
}

rm -rf "$OUT"
mkdir -p "$OUT/dashboards-grafana" "$OUT/recherches-spl"

echo "[*] Archive L2 TP1 (configurations NIDS)"
make_zip "$OUT/TP1_configurations.zip" \
    suricata/suricata.yaml suricata/rules/local.rules \
    zeek/local.zeek zeek/node.cfg zeek/networks.cfg \
    splunk/forwarder/sonde-nids splunk/tp1_nids

echo "[*] Archive L2 TP2 (configurations complètes NIDS + HIDS + SIEM)"
make_zip "$OUT/TP2_configurations_completes.zip" \
    suricata/suricata.yaml suricata/rules/local.rules \
    zeek/local.zeek zeek/node.cfg zeek/networks.cfg \
    wazuh/ossec.conf wazuh/rules/local_rules.xml wazuh/shared/default/agent.conf \
    splunk/forwarder splunk/tp1_nids splunk/tp2_hids \
    grafana/provisioning grafana/dashboards grafana/docker-compose.yml grafana/.env.example

echo "[*] Bundle L3 (dashboards Grafana + recherches SPL)"
cp "$REPO"/grafana/dashboards/*.json "$OUT/dashboards-grafana/"
cp "$REPO"/splunk/tp1_nids/default/savedsearches.conf "$OUT/recherches-spl/tp1_nids_savedsearches.conf"
cp "$REPO"/splunk/tp2_hids/default/savedsearches.conf "$OUT/recherches-spl/tp2_hids_savedsearches.conf"

echo "[*] Manifest"
{
  echo "Livrables SOC (NIDS + HIDS) - généré le $STAMP"
  echo "Dépôt : $(git -C "$REPO" rev-parse --short HEAD 2>/dev/null || echo 'hors git') "
  echo
  echo "L2 - TP1 : TP1_configurations.zip"
  echo "L2 - TP2 : TP2_configurations_completes.zip"
  echo "L3 - dashboards-grafana/ (3 exports JSON)"
  echo "L3 - recherches-spl/ (recherches SPL enregistrées)"
  echo
  echo "À AJOUTER MANUELLEMENT au rendu :"
  echo "  - L1 : rapports PDF (docs/rapport-tp1.md, rapport-tp2.md, rapport-architecture.md)"
  echo "  - L3 : captures d'écran PNG (docs/captures/)"
  echo "  - registre des tests rempli (docs/registre-tests.md)"
} > "$OUT/MANIFEST.txt"

echo
echo "[+] Livrables générés dans : $OUT"
ls -lh "$OUT"/*.zip | awk '{print "    ", $5, $NF}'
echo "[+] Pense à exporter les rapports en PDF et à joindre les captures PNG."
