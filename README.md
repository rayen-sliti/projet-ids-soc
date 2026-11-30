# Projet IDS — TP1 NIDS et TP2 HIDS

Mise en place d'un SOC de laboratoire : réseau surveillé `192.168.10.0/24` (Kali `192.168.10.10`, cible `192.168.10.20`), réseau de gestion SOC `192.168.20.0/24` (sonde, Splunk, Grafana, manager Wazuh).
- **TP1 (NIDS)** : détection réseau, avec collecte, analyse et visualisation des alertes ;
- **TP2 (HIDS)** : détection sur les hôtes avec Wazuh, et corrélation avec le NIDS dans Splunk.

## Structure du projet

| Dossier             | Contenu                                                              |
|---------------------|----------------------------------------------------------------------|
| `suricata/`         | TP1 — configuration de Suricata (`suricata.yaml`), règles locales    |
| `zeek/`             | TP1 — configuration et scripts de détection Zeek                     |
| `splunk/tp1_nids/`  | TP1 — application Splunk : ingestion NIDS, alertes, tableau de bord  |
| `grafana/`          | Grafana + plugin Infinity (API REST Splunk) et 3 tableaux de bord   |
| `wazuh/`            | TP2 — manager (`ossec.conf`), règles locales, config centralisée des agents |
| `splunk/tp2_hids/`  | TP2 — application Splunk : ingestion Wazuh, corrélation NIDS + HIDS  |
| `splunk/forwarder/` | Configurations des Universal Forwarders (sonde, manager)            |
| `scripts/`          | Scripts d'installation, de déploiement et de test                    |
| `docs/`             | Architecture, procédure d'installation, rapport                      |

## Composants

- **Suricata** : IDS basé sur des signatures, génère les alertes (`eve.json`).
- **Zeek** : analyse du trafic réseau et production de logs détaillés (conn, dns, http…).
- **Wazuh** : HIDS ; intégrité des fichiers, analyse des journaux, rootkits, réponse active.
- **Splunk** : indexation et corrélation des logs Suricata, Zeek et Wazuh.
- **Grafana** : visualisation ; via le plugin Infinity, il interroge l'API REST de Splunk (aucune copie des logs).

## Démarrage rapide

```bash
# Sonde NIDS
sudo ./scripts/install-capteur.sh <interface>
sudo ./scripts/deploy-configs.sh suricata zeek forwarder-nids

# Splunk (192.168.20.30)
sudo ./scripts/deploy-configs.sh splunk

# Grafana (192.168.20.40)
cp grafana/.env.example grafana/.env      # mots de passe + compte Splunk
sudo ./scripts/deploy-configs.sh grafana

# Kali (192.168.10.10) -> cible 192.168.10.20
sudo ./scripts/attack-tests.sh 192.168.10.20

# Sonde, environ 1 minute plus tard
sudo ./scripts/check-detections.sh 30
```

- Splunk : `http://192.168.20.30:8000` (app « TP1 NIDS »)
- Grafana : `http://192.168.20.40:3000` (tableau « Supervision NIDS - Suricata & Zeek »)

### TP2 (Wazuh)

```bash
# Manager Wazuh (192.168.20.10, manager seul)
sudo ./scripts/deploy-configs.sh wazuh forwarder-wazuh

# Serveur cible : agent Wazuh
sudo WAZUH_MANAGER=192.168.20.10 ./scripts/install-wazuh-agent.sh 192.168.20.10

# Kali (déjà en liste blanche le temps des tests, voir docs/installation.md)
sudo SSH_TEST_USER=student SSH_TEST_PASS='...' ./scripts/attack-tests.sh 192.168.10.20 compromission web

# Serveur cible : persistance et webshell simulés puis nettoyés
sudo ./scripts/hids-tests.sh

# Bilan sur la sonde et sur le manager
sudo ./scripts/check-detections.sh 30
```

- Splunk : app « TP2 HIDS + SOC » (tableau `tp2_correlation`)
- Grafana : tableaux « Supervision HIDS - Wazuh » et « SOC unifié - Corrélation NIDS + HIDS »

## Documentation

- [Rapport d'architecture](docs/rapport-architecture.md) : schéma global du SOC, zones, flux, choix d'architecture
- [Architecture détaillée](docs/architecture.md) : schémas par TP, flux de données, choix techniques
- [Installation et validation](docs/installation.md) : procédure pas à pas, dépannage
- [Mise en place des VM](docs/mise-en-place-vms.md) : créer les réseaux et les machines (VMware, 16 Go)
- [Rapport TP1 (NIDS)](docs/rapport-tp1.md) : objectifs, mise en œuvre, scénarios, résultats (à compléter)
- [Rapport TP2 (HIDS + corrélation)](docs/rapport-tp2.md) : Wazuh, règles locales, corrélations, résultats (à compléter)
- [Matrice de conformité](docs/conformite-tp.md) : chaque exigence des énoncés → fichier du dépôt → état
- [Matrice MITRE ATT&CK](docs/matrice-mitre.md) : couverture des techniques par couche (NIDS / HIDS / corrélation)
- [Registre des tests](docs/registre-tests.md) : modèle à remplir pendant les scénarios (commande, délai, IDs)
- [Runbook SOC](docs/runbook-soc.md) : procédure de réponse de l'analyste par type d'alerte
- [Dossier de rendu](docs/RENDU.md) : page de garde, livrables L1–L4 et checklist de dépôt

Lancer une session de test (détecte le rôle de la machine : Kali, hôte surveillé ou sonde/manager) : `sudo ./scripts/run-all-tests.sh`.

Générer les livrables à rendre (archives ZIP L2 + exports JSON L3) : `./scripts/make-livrables.sh` → dossier `livrables/`.

L'architecture et l'installation couvrent les deux TP (partie TP2 en fin de document).
