# Matrice de conformité aux énoncés TP1 et TP2

Traçabilité de **chaque exigence** des deux énoncés vers le fichier du dépôt qui la réalise, avec son état. Vérifié le 2026-11-30 contre les énoncés *TP1 — NIDS Suricata/Zeek/Splunk/Grafana* et *TP2 — HIDS Wazuh / corrélation SOC*.

Légende : ✅ réalisé dans le dépôt · 🧪 à exécuter dans le labo (dépend du déploiement réel) · ⭐ au-delà du minimum demandé.

---

## TP1 — NIDS

### Étape 1 — Infrastructure et capture
| Exigence (énoncé) | Réalisation | État |
|---|---|---|
| Deux réseaux (surveillé 192.168.10.0/24, gestion 192.168.20.0/24) | `docs/architecture.md`, `docs/rapport-architecture.md`, plan d'adressage | ✅ |
| Interfaces selon le Tableau 2 | `docs/installation.md` (§ interfaces), `zeek/node.cfg` (eth0) | ✅ |
| chrony sur toutes les VM | `docs/installation.md` (synchronisation NTP) | ✅ 🧪 |
| Mode promiscuous + offloading désactivé (`ip link … promisc on`, `ethtool -K`) | `scripts/install-capteur.sh`, `docs/installation.md` | ✅ |
| Validation capture (`tcpdump`) + snapshot | `docs/installation.md` (procédure) | 🧪 |

### Étape 2A — Suricata
| Exigence | Réalisation | État |
|---|---|---|
| `suricata-update` (ET Open) | `scripts/deploy-configs.sh` (`suricata-update`) | ✅ 🧪 |
| `HOME_NET=[192.168.10.0/24]`, af-packet sur eth0, eve.json | `suricata/suricata.yaml` | ✅ |
| `local.rules` incluse dans suricata.yaml | `suricata/suricata.yaml` (`rule-files`) | ✅ |
| Règle 1 — SYN scan SID 1000001 (`flags:S; threshold:type both, track by_src, count 20, seconds 5`) | `suricata/rules/local.rules` — **identique à l'énoncé** | ✅ |
| Règle 2 — User-Agent Nikto SID 1000002 | `suricata/rules/local.rules` — **identique** | ✅ |
| Règle 3 — SQLi `UNION…SELECT` http.uri SID 1000003 | `suricata/rules/local.rules` — **identique** | ✅ |
| `suricata -T` valide puis redémarrage | `scripts/deploy-configs.sh` (test avant restart) | ✅ 🧪 |
| Règles complémentaires + metadata MITRE | `suricata/rules/local.rules` (SID 1000010–1000061) | ⭐ |

### Étape 2B — Zeek
| Exigence | Réalisation | État |
|---|---|---|
| Interface eth0 dans node.cfg | `zeek/node.cfg` | ✅ |
| `@load policy/tuning/json-logs.zeek` **à la fin** de local.zeek | `zeek/local.zeek:251` | ✅ |
| `zeekctl deploy` | `scripts/deploy-configs.sh` (check + deploy) | ✅ 🧪 |
| Notice sur > 15 connexions échouées (S0/REJ) en 30 s | `zeek/local.zeek` (fenêtre glissante `failed_times`, seuils 15 / 30 s) | ✅ |
| Analyse conn/dns/http/ssh/notice + apport vs Suricata | `docs/rapport-tp1.md` (§6) | ✅ |

### Étape 3 — Splunk
| Exigence | Réalisation | État |
|---|---|---|
| Réception 9997, index `nids_suricata` et `nids_zeek` | `splunk/tp1_nids/default/indexes.conf`, `inputs.conf` | ✅ |
| UF sonde → indexeur, inputs.conf (`_json`, index dédiés) | `splunk/forwarder/sonde-nids/{inputs,outputs,props}.conf` | ✅ |
| Extraction des champs JSON (src_ip, alert.signature…) | `splunk/tp1_nids/default/props.conf` (alias) | ✅ |
| ≥ 5 recherches SPL analytiques | `splunk/tp1_nids/default/savedsearches.conf` — **8 recherches** | ✅ ⭐ |
| 2 alertes planifiées (balayage, attaque web) | `savedsearches.conf` — `Alerte NIDS - Balayage de ports`, `Alerte NIDS - Attaque Web` | ✅ |

### Étape 4 — Grafana
| Exigence | Réalisation | État |
|---|---|---|
| Source Splunk via API REST 8089 + justification du connecteur | `grafana/provisioning/datasources/splunk-infinity.yaml` ; `docs/rapport-tp1.md` §4, `rapport-tp2.md` §3.5 | ✅ |
| Dashboard « Supervision NIDS — Suricata & Zeek », ≥ 6 panneaux (Stat, Time series sévérité, Top signatures, Top IP, Zeek par service, HTTP/notice) | `grafana/dashboards/tp1_nids.json` — **11 panneaux**, les 6 types requis présents | ✅ ⭐ |
| Variables (période, IP source, sévérité) + auto-refresh + export JSON | `tp1_nids.json` (`templating`, `refresh`) ; export via `scripts/make-livrables.sh` | ✅ |

### Scénarios et livrables TP1
| Exigence | Réalisation | État |
|---|---|---|
| S1 nmap -sS / S2 nikto / S3 sqlmap, rattachés MITRE | `scripts/attack-tests.sh`, `docs/rapport-tp1.md` §5, `docs/matrice-mitre.md` | ✅ 🧪 |
| Registre des tests (commande, horodatage, IDs, délai, faux positifs) | `docs/registre-tests.md` (modèle à remplir) | ✅ 🧪 |
| L1 compte-rendu PDF | `docs/rapport-tp1.md` → export PDF | ✅ 🧪 |
| L2 archive ZIP des configs | `scripts/make-livrables.sh` → `livrables/TP1_configurations.zip` | ✅ |
| L3 export JSON dashboard + captures PNG | `grafana/dashboards/tp1_nids.json` ; captures → `docs/captures/` | ✅ 🧪 |

---

## TP2 — HIDS + corrélation SOC

### Étape 1 — Manager et agent
| Exigence | Réalisation | État |
|---|---|---|
| Wazuh **manager seul** (192.168.20.10) | `wazuh/ossec.conf` (`<indexer><enabled>no`, `<vulnerability-detection><enabled>no`) | ✅ |
| Agent sur la cible pointant 192.168.20.10 | `scripts/install-wazuh-agent.sh` | ✅ 🧪 |
| `agent_control -l` enrôlement | `docs/installation.md`, `docs/rapport-tp2.md` | 🧪 |

### Étape 2 — FIM, journaux, SCA
| Exigence | Réalisation | État |
|---|---|---|
| FIM temps réel `report_changes` sur /etc et /var/www/html | `wazuh/shared/default/agent.conf` (realtime + report_changes) | ✅ |
| auth.log surveillé + localfile Apache (access/error) | `wazuh/ossec.conf` (localfile auth.log, apache2 access/error) | ✅ |
| SCA CIS — relever 3 recommandations | `docs/rapport-tp2.md` §5.3 (3 recommandations) | ✅ 🧪 |

### Étape 3 — Règles locales et réponse active
| Exigence | Réalisation | État |
|---|---|---|
| Règle 100101 — PHP dans /var/www/html (T1505.003) | `wazuh/rules/local_rules.xml` — **identique à l'énoncé** | ✅ |
| Règle 100102 — création d'utilisateur (T1136.001) | `wazuh/rules/local_rules.xml` — **identique** | ✅ |
| Validation `wazuh-logtest` avant restart | `scripts/deploy-configs.sh` (`wazuh-analysisd -t`, `verify-agent-conf`) | ✅ 🧪 |
| Réponse active firewall-drop 300 s (force brute SSH 5763) | `wazuh/ossec.conf` (`firewall-drop`, `rules_id 5763,100103`, timeout 300) | ✅ |
| Règles locales complémentaires | `local_rules.xml` (100103–100111) | ⭐ |

### Étape 4 — Splunk et corrélation
| Exigence | Réalisation | État |
|---|---|---|
| Index `hids_wazuh` | `splunk/tp2_hids/default/indexes.conf` | ✅ |
| UF manager → indexeur, inputs.conf (alerts.json, `_json`) | `splunk/forwarder/wazuh-manager/*` | ✅ |
| Extraction champs Wazuh (rule.id, data.srcip, syscheck.path…) | `splunk/tp2_hids/default/props.conf` | ✅ |
| ≥ 5 recherches SPL HIDS | `splunk/tp2_hids/default/savedsearches.conf` — **7 recherches** | ✅ ⭐ |
| 2 alertes (force brute SSH, modif fichier critique) | `savedsearches.conf` — `Alerte HIDS - Force brute SSH`, `Alerte HIDS - Modification de fichier critique` | ✅ |
| Règle de corrélation hybride imposée (balayage SYN + échecs auth, < 10 min) | `savedsearches.conf` — `Corrélation SOC - Reconnaissance NIDS suivie d'attaque HIDS`, **SPL identique à l'énoncé** | ✅ |
| Enregistrée en alerte planifiée | même recherche (`enableSched = 1`, cron 5 min) | ✅ |
| Corrélations complémentaires (webshell, brute force, compromission) | `savedsearches.conf` (4 corrélations de plus) | ⭐ |

### Étape 5 — Grafana (3 tableaux)
| Exigence | Réalisation | État |
|---|---|---|
| Dashboard 1 NIDS (TP1) | `grafana/dashboards/tp1_nids.json` (11) | ✅ |
| Dashboard 2 HIDS (niveaux, par agent, FIM, SSH, Apache) | `grafana/dashboards/tp2_hids.json` (12) | ✅ |
| Dashboard 3 Vue SOC (compteurs critiques, chronologie superposée, top IP multi-sources, incidents corrélés) | `grafana/dashboards/tp2_soc.json` (9) | ✅ |
| **≥ 12 panneaux au total** | 11 + 12 + 9 = **32 panneaux** | ✅ ⭐ |
| Variables globales + export JSON des 3 | dashboards (`templating`) ; `scripts/make-livrables.sh` | ✅ |

### Scénarios et livrables TP2
| Exigence | Réalisation | État |
|---|---|---|
| S1+S2 recon + brute force SSH (hydra), S3 web + webshell, S4 persistance (useradd + sudoers) | `scripts/attack-tests.sh`, `scripts/hids-tests.sh`, `docs/rapport-tp2.md` §5 | ✅ 🧪 |
| Analyse de couverture / faux positifs | `docs/rapport-tp2.md` §6, `docs/matrice-mitre.md` | ✅ |
| L1 rapport consolidé PDF | `docs/rapport-tp2.md` (+ `rapport-architecture.md`) | ✅ 🧪 |
| L2 archive ZIP configs complètes | `scripts/make-livrables.sh` → `livrables/TP2_configurations_completes.zip` | ✅ |
| L3 exports JSON des 3 dashboards + SPL + captures | `grafana/dashboards/*.json`, `splunk/*/savedsearches.conf`, `docs/captures/` | ✅ 🧪 |
| L4 démonstration (soutenance) | à présenter en séance | 🧪 |

---

## Ce qui reste nécessairement à ta charge (🧪)

Tout le code et la configuration sont présents et conformes. Ces points ne peuvent être faits que dans le vrai laboratoire :

1. **Déployer les VM** et exécuter les scénarios (`scripts/attack-tests.sh`, `scripts/hids-tests.sh`).
2. **Remplir le registre des tests** (`docs/registre-tests.md`) avec tes horodatages, IDs d'alertes et délais réels.
3. **Remplacer les résultats illustratifs « (ex.) »** des rapports par tes vraies mesures.
4. **Captures d'écran** dans `docs/captures/` (Splunk, Grafana, corrélation, iptables).
5. **Exporter les rapports en PDF** et **générer les ZIP** (`scripts/make-livrables.sh`).
6. **Relever le score SCA** réel et les 3 recommandations retenues.
