# Projet IDS — TP1 NIDS et TP2 HIDS

Mise en place d'un système de détection d'intrusion sur le réseau `192.168.10.0/24` :
- **TP1 (NIDS)** : détection réseau, avec collecte, analyse et visualisation des alertes ;
- **TP2 (HIDS)** : détection sur les hôtes avec Wazuh, et corrélation avec le NIDS dans Splunk.

## Structure du projet

| Dossier             | Contenu                                                              |
|---------------------|----------------------------------------------------------------------|
| `suricata/`         | TP1 — configuration de Suricata (`suricata.yaml`), règles locales    |
| `zeek/`             | TP1 — configuration et scripts de détection Zeek                     |
| `splunk/tp1_nids/`  | TP1 — application Splunk : ingestion NIDS, alertes, tableau de bord  |
| `grafana/`          | TP1 — pile Alloy / Loki / Grafana et tableau de bord                 |
| `wazuh/`            | TP2 — manager (`ossec.conf`), règles locales, config centralisée des agents |
| `splunk/tp2_hids/`  | TP2 — application Splunk : ingestion Wazuh, corrélation NIDS + HIDS  |
| `scripts/`          | Scripts d'installation, de déploiement et de test                    |
| `docs/`             | Architecture, procédure d'installation, rapport                      |

## Composants

- **Suricata** : IDS basé sur des signatures, génère les alertes (`eve.json`).
- **Zeek** : analyse du trafic réseau et production de logs détaillés (conn, dns, http…).
- **Wazuh** : HIDS ; intégrité des fichiers, analyse des journaux, rootkits, réponse active.
- **Splunk** : indexation et corrélation des logs Suricata, Zeek et Wazuh.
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

### TP2 (Wazuh)

```bash
# Manager Wazuh (après l'installeur officiel all-in-one)
sudo ./scripts/deploy-configs.sh wazuh splunk

# Chaque hôte surveillé
sudo ./scripts/install-wazuh-agent.sh <ip_manager>

# Attaquant (IP en liste blanche de la réponse active, voir docs/installation.md)
sudo SSH_TEST_USER=tp2user SSH_TEST_PASS='...' ./scripts/attack-tests.sh <ip_cible> compromission web

# Hôte surveillé : persistance et webshell simulés puis nettoyés
sudo ./scripts/hids-tests.sh

# Manager : bilan
sudo ./scripts/check-detections.sh 30
```

- Splunk : app « TP2 HIDS + NIDS » (tableau de bord `tp2_correlation`)

## Documentation

- [Architecture](docs/architecture.md) : schéma, flux de données, choix techniques
- [Installation et validation](docs/installation.md) : procédure pas à pas, dépannage
- [Rapport TP1 (NIDS)](docs/rapport-tp1.md) : objectifs, mise en œuvre, scénarios, résultats (à compléter)
- [Rapport TP2 (HIDS + corrélation)](docs/rapport-tp2.md) : Wazuh, règles locales, corrélations, résultats (à compléter)

L'architecture et l'installation couvrent les deux TP (partie TP2 en fin de document).
