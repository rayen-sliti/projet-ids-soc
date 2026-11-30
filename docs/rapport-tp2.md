# Rapport TP2 — Détection d'intrusion sur les hôtes (HIDS) et corrélation NIDS + HIDS

**Auteur :** Rayen Sliti
**Date :** _à compléter_
**Dépôt :** https://github.com/rayen-sliti/projet-ids-soc

> Les passages marqués _à compléter_ dépendent des mesures faites dans le labo. Les tableaux de résultats se remplissent avec la sortie de `scripts/check-detections.sh` et des captures d'écran de Splunk, à ranger dans `docs/captures/`.

---

## 1. Objectifs

- Déployer un **HIDS** (Wazuh) sur les hôtes du réseau `192.168.10.0/24` : analyse des journaux, intégrité des fichiers, détection de rootkits, réponse active.
- Écrire des **règles locales** adaptées aux scénarios du TP et les rattacher à MITRE ATT&CK.
- **Corréler** dans Splunk les détections hôte (Wazuh) avec les détections réseau du TP1 (Suricata, Zeek).
- Montrer ce que chaque couche voit et ce que leur combinaison apporte.

## 2. Architecture

Voir [architecture.md](architecture.md), partie TP2, pour le schéma et les choix techniques.

| Machine | Adresse IP | Rôle |
|---|---|---|
| Manager Wazuh | 192.168.20.10 | manager seul (sans indexer ni dashboard) + Universal Forwarder |
| Sonde NIDS | capture sans IP + 192.168.20.11 | Suricata, Zeek (TP1) |
| Splunk | 192.168.20.30 | apps `tp1_nids` et `tp2_hids` |
| Grafana | 192.168.20.40 | tableaux de bord (plugin Infinity) |
| Serveur cible | 192.168.10.20 (+ 192.168.20.20) | agent Wazuh, services : web (DVWA), SSH, FTP |
| Attaquant (Kali) | 192.168.10.10 | `attack-tests.sh` |

Version de Wazuh : manager _à compléter_, agents _à compléter_.

## 3. Mise en œuvre

La procédure détaillée est dans [installation.md](installation.md), partie TP2.

### 3.1 Manager Wazuh (`wazuh/ossec.conf`)
- Alertes au format JSON (`alerts.json`), à partir du niveau 3.
- Communication avec les agents sur 1514/tcp, enrôlement sur 1515/tcp.
- Manager seul : détection de vulnérabilités et indexer **désactivés** (non déployés dans cette architecture).
- **Réponse active** : `firewall-drop` pendant **300 s**, sur l'hôte attaqué, pour les règles 5763 et 100103.

### 3.2 Agents (`wazuh/shared/default/agent.conf`)
Configuration centralisée, poussée automatiquement par le manager.

| Fonction | Linux | Windows |
|---|---|---|
| Intégrité des fichiers, temps réel + `report_changes` | tout `/etc` et tout `/var/www/html` ; `/root/.ssh`, crontabs | `hosts`, dossier de démarrage, `wwwroot`, clés de registre Run et Services |
| Journaux | `auth.log`, `syslog`, `dpkg.log`, Apache, Nginx | Security (filtré), System, Sysmon, PowerShell, Defender |
| Autres | rootkits, inventaire, audit CIS, ports en écoute, dernières connexions | — |

### 3.3 Règles locales (`wazuh/rules/local_rules.xml`)

| ID | Niveau | Détection | Règle parente | MITRE |
|---|---|---|---|---|
| **100101** | **12** | **Fichier PHP créé/modifié dans `/var/www/html` (webshell) — imposée** | 550, 554 | T1505.003 |
| **100102** | **10** | **Création d'un compte utilisateur local — imposée** | 5902 | T1136.001 |
| 100103 | 12 | Brute force SSH depuis le labo | 5712, 5763 | T1110.001 |
| 100104 | 14 | Connexion réussie après brute force | 40112 | T1110, T1078 |
| 100105 | 13 | Modification des comptes ou de `sudoers` | 550, 554 | T1548.003, T1098 |
| 100106 | 12 | Clé SSH autorisée ajoutée ou modifiée | 550, 554 | T1098.004 |
| 100107 | 10 | Tâche cron ajoutée ou modifiée | 550, 554 | T1053.003 |
| 100108 | 12 | Script déposé dans la racine web | 554 | T1505.003 |
| 100109 | 10 | Attaque web dans les logs Apache | 31103-31105 | T1190 |
| 100110 | 13 | Attaque web réussie (HTTP 200) | 31106 | T1190 |
| 100111 | 10 | IP bloquée par la réponse active | 651 | — |

### 3.4 Corrélation dans Splunk (`splunk/tp2_hids`)
- **Ingestion** : index `hids_wazuh` (Universal Forwarder du manager, `sourcetype = _json`). Les champs portent les mêmes noms que dans le TP1 : `src_ip` pour l'attaquant, `dest_ip` pour l'hôte visé ; `rule.groups` est conservé pour la corrélation imposée.
- **Macros** : `tp2_nids`, `tp2_hids`, `tp2_attaquant`, `tp2_nids_web` et `tp2_cible` (identité normalisée de la cible bi-domiciliée).
- **Corrélation imposée** « Reconnaissance NIDS suivie d'attaque HIDS » : une IP vue en balayage SYN (Suricata) **et** en échec d'authentification (Wazuh) en moins de 10 min.
- **Corrélations complémentaires** : force brute SSH réseau et hôte ; compromission après reconnaissance (pivot : connexion réussie) ; attaque web puis webshell.
- **Tableau de bord Splunk `tp2_correlation`** et tableau de bord Grafana « SOC unifié ».

## 4. Scénarios

| # | Scénario | Généré par | Détection hôte attendue | Corrélation attendue |
|---|---|---|---|---|
| 1 | Brute force SSH puis connexion réussie | `attack-tests.sh compromission` | 100103, 100104 | Reconnaissance NIDS suivie d'attaque HIDS ; compromission après reconnaissance |
| 2 | Brute force SSH avec blocage | `attack-tests.sh bruteforce` (Kali hors liste blanche) | 100103, puis 100111 | Force brute SSH NIDS et HIDS |
| 3 | Attaques web (sqlmap) | `attack-tests.sh web` | 100109, éventuellement 100110 | Reconnaissance NIDS suivie d'attaque HIDS |
| 4 | Création d'un utilisateur | `hids-tests.sh` | 100102 | — (invisible pour le réseau) |
| 5 | Modification de sudoers | `hids-tests.sh` | 100105 | — |
| 6 | Ajout d'une clé SSH | `hids-tests.sh` | 100106 | — |
| 7 | Ajout d'une tâche cron | `hids-tests.sh` | 100107 | — |
| 8 | Dépôt d'un webshell PHP | `hids-tests.sh` après `attack-tests.sh web` | 100101 | Attaque web NIDS puis webshell HIDS |

## 5. Résultats

### 5.1 Bilan des détections Wazuh

Sortie de `sudo ./scripts/check-detections.sh` sur le manager :

```
_à compléter : coller ici la sortie du script_
```

| Scénario | Alerte(s) Wazuh obtenue(s) | Délai de détection | Remarques |
|---|---|---|---|
| 1. Connexion après brute force | _à compléter_ | _à compléter_ | |
| 2. Brute force avec blocage | _à compléter_ | _à compléter_ | |
| 3. Attaques web | _à compléter_ | _à compléter_ | |
| 4. Nouvel utilisateur | _à compléter_ | _à compléter_ | |
| 5. sudoers | _à compléter_ | _à compléter_ | |
| 6. Clé SSH | _à compléter_ | _à compléter_ | |
| 7. Cron | _à compléter_ | _à compléter_ | |
| 8. Webshell | _à compléter_ | _à compléter_ | |

### 5.2 Corrélations déclenchées

| Alerte Splunk | Déclenchée ? | Attaquant / hôte | Remarques |
|---|---|---|---|
| Corrélation SOC - Reconnaissance NIDS suivie d'attaque HIDS (imposée) | _à compléter_ | _à compléter_ | |
| Corrélation SOC - Force brute SSH réseau et hôte | _à compléter_ | _à compléter_ | |
| Corrélation SOC - Compromission après reconnaissance | _à compléter_ | _à compléter_ | |
| Corrélation SOC - Attaque web NIDS puis webshell HIDS | _à compléter_ | _à compléter_ | |
| Alerte HIDS - Modification de fichier critique | _à compléter_ | _à compléter_ | |

### 5.3 Captures d'écran

À placer dans `docs/captures/` :
- liste des agents actifs (`agent_control -l` ou dashboard Wazuh) ;
- tableau de bord Splunk `tp2_correlation` et tableau de bord Grafana « SOC unifié », avec la couverture par attaquant ;
- chronologie complète d'un attaquant, réseau et hôte ;
- alertes de corrélation déclenchées ;
- règle iptables posée par la réponse active (`sudo iptables -L -n` sur l'hôte attaqué).

## 6. Analyse : NIDS, HIDS et corrélation

Pistes à développer à partir des résultats :

| Critère | NIDS (Suricata / Zeek) | HIDS (Wazuh) |
|---|---|---|
| Ce qui est vu | tout le trafic du segment, y compris vers des machines sans agent | seulement les hôtes équipés d'un agent |
| Trafic chiffré (SSH, HTTPS) | métadonnées seulement : impossible de distinguer un succès d'un échec | voit le résultat, déchiffré par l'application (succès de login, code HTTP) |
| Actions locales (comptes, fichiers, cron) | invisibles | détectées en temps réel |
| Réaction | détection seule (mode IDS) | réponse active (blocage) |
| Point faible | ne sait pas si l'attaque a réussi | un attaquant administrateur peut couper l'agent ; pas de vue sur la reconnaissance |

**Apport de la corrélation :** _à compléter_. Par exemple, sur le scénario 1 : le NIDS seul signale une tentative, le HIDS seul signale une connexion apparemment normale, et seule la combinaison des deux révèle une compromission.

**Faux positifs observés :** _à compléter_ (par exemple, un administrateur qui se trompe plusieurs fois de mot de passe déclenche 100103, puis 100104).

## 7. Limites et améliorations

- **Couverture** : un hôte sans agent n'est couvert que par le NIDS. Un agent arrêté par l'attaquant produit une alerte de déconnexion, à surveiller.
- **Réponse active** : bloquer automatiquement peut couper un utilisateur légitime ; la liste blanche doit contenir toutes les machines d'infrastructure. Un blocage au niveau réseau (pare-feu central) serait plus robuste.
- **Corrélation par IP** : elle suppose que l'attaquant garde la même adresse. Elle échoue avec du NAT, un proxy ou un rebond par une machine compromise.
- **Pistes d'amélioration** :
  - auditd pour tracer les commandes exécutées ;
  - Sysmon systématique sur Windows ;
  - envoi des alertes Suricata dans Wazuh (bloc optionnel de `agent.conf`) ;
  - notifications (email, webhook) sur les corrélations critiques ;
  - mesure du délai de détection de bout en bout.

## 8. Conclusion

_à compléter_
