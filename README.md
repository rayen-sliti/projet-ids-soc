# Projet IDS — TP1 NIDS

Mise en place d'un système de détection d'intrusion réseau (NIDS) avec collecte, analyse et visualisation des alertes.

## Structure du projet

| Dossier      | Contenu                                                        |
|--------------|----------------------------------------------------------------|
| `suricata/`  | Configuration de Suricata (`suricata.yaml`), règles, logs      |
| `zeek/`      | Configuration et scripts Zeek, logs d'analyse du trafic        |
| `splunk/`    | Configuration Splunk (inputs, index, recherches, dashboards)   |
| `grafana/`   | Dashboards et configuration des sources de données Grafana     |
| `scripts/`   | Scripts d'installation, d'automatisation et de test            |
| `docs/`      | Rapport du TP, captures d'écran, schémas d'architecture        |

## Composants

- **Suricata** : IDS basé sur des signatures, génère les alertes (`eve.json`).
- **Zeek** : analyse du trafic réseau et production de logs détaillés (conn, dns, http…).
- **Splunk** : indexation et corrélation des logs Suricata et Zeek.
- **Grafana** : visualisation des alertes et des métriques réseau.

## Démarrage

_À compléter au fil du TP._
