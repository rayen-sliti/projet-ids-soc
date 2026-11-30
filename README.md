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

## Démarrage rapide

```bash
# Sur le capteur
sudo ./scripts/install-capteur.sh eth0
cp grafana/.env.example grafana/.env      # puis changer le mot de passe
sudo ./scripts/deploy-configs.sh

# Sur la machine attaquante (cible dans 192.168.10.0/24)
sudo ./scripts/attack-tests.sh <ip_cible>

# Sur le capteur, environ 1 minute plus tard
sudo ./scripts/check-detections.sh 30
```

- Splunk : `http://<capteur>:8000` (app « TP1 NIDS »)
- Grafana : `http://<capteur>:3000` (tableau de bord « TP1 NIDS - Vue d'ensemble »)

## Documentation

- [Architecture](docs/architecture.md) : schéma, flux de données, choix techniques
- [Installation et validation](docs/installation.md) : procédure pas à pas, dépannage
- [Rapport du TP](docs/rapport-tp1.md) : objectifs, mise en œuvre, scénarios, résultats (à compléter)
