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
| Manager Wazuh | _à compléter_ | manager (et indexer / dashboard si all-in-one) |
| Capteur NIDS | _à compléter_ | Suricata, Zeek (TP1) |
| Splunk | _à compléter_ | apps `tp1_nids` et `tp2_hids` |
| Hôte surveillé 1 | _à compléter_ | agent Wazuh, services : _à compléter_ |
| Hôte surveillé 2 | _à compléter_ | agent Wazuh, services : _à compléter_ |
| Attaquant | _à compléter_ | `attack-tests.sh` |

Version de Wazuh : manager _à compléter_, agents _à compléter_.

## 3. Mise en œuvre

La procédure détaillée est dans [installation.md](installation.md), partie TP2.

### 3.1 Manager Wazuh (`wazuh/ossec.conf`)
- Alertes au format JSON (`alerts.json`), à partir du niveau 3.
- Communication avec les agents sur 1514/tcp, enrôlement sur 1515/tcp.
- Détection de vulnérabilités, avec l'indexer de l'installation all-in-one.
- **Réponse active** : `firewall-drop` pendant 10 minutes, sur l'hôte attaqué, pour les règles 5763, 100201 et 100202.

### 3.2 Agents (`wazuh/shared/default/agent.conf`)
Configuration centralisée, poussée automatiquement par le manager.

| Fonction | Linux | Windows |
|---|---|---|
| Intégrité des fichiers, en temps réel | comptes et droits (`passwd`, `shadow`, `sudoers`), `sshd_config`, cron, `.ssh`, `/var/www` | `hosts`, dossier de démarrage, `wwwroot`, clés de registre Run et Services |
| Journaux | `auth.log`, `syslog`, `dpkg.log`, Apache, Nginx | Security (filtré), System, Sysmon, PowerShell, Defender |
| Autres | rootkits, inventaire, audit CIS, ports en écoute, dernières connexions | — |

### 3.3 Règles locales (`wazuh/rules/local_rules.xml`)

| ID | Niveau | Détection | Règle parente | MITRE |
|---|---|---|---|---|
| 100201 | 12 | Brute force SSH depuis le labo | 5712, 5763 | T1110.001 |
| 100202 | 14 | Connexion réussie après brute force | 40112 | T1110, T1078 |
| 100203 | 12 | Brute force Windows | 60204 | T1110 |
| 100210 | 10 | Nouvel utilisateur | 5902 | T1136.001 |
| 100211 | 12 | Modification des comptes ou de sudoers | 550, 554 | T1098 |
| 100212 | 12 | Clé SSH autorisée ajoutée ou modifiée | 550, 554 | T1098.004 |
| 100213 | 10 | Tâche cron ajoutée ou modifiée | 550, 554 | T1053.003 |
| 100220 | 10 | Attaque web dans les logs du serveur | 31103-31105 | T1190 |
| 100221 | 13 | Attaque web réussie (HTTP 200) | 31106 | T1190 |
| 100222 | 13 | Script déposé dans la racine web (webshell) | 554 | T1505.003 |
| 100230 | 10 | IP bloquée par la réponse active | 651 | — |

### 3.4 Corrélation dans Splunk (`splunk/tp2_hids`)
- **Ingestion** : index `wazuh`. Les champs portent les mêmes noms que dans le TP1 : `src_ip` pour l'attaquant, `dest_ip` pour l'hôte visé.
- **Macros** : `tp2_nids`, `tp2_hids`, `tp2_attaquant` et `tp2_nids_web`.
- **Cinq alertes planifiées** :
  - brute force SSH vu par le réseau et par l'hôte ;
  - compromission probable ;
  - attaque web vue par le réseau et par l'hôte ;
  - webshell ou attaque réussie après une attaque web réseau ;
  - alertes Wazuh critiques.
- **Tableau de bord `tp2_correlation`** : couverture NIDS / HIDS par attaquant, et chronologie d'un attaquant au clic.

## 4. Scénarios

| # | Scénario | Généré par | Détection hôte attendue | Corrélation attendue |
|---|---|---|---|---|
| 1 | Brute force SSH puis connexion réussie | `attack-tests.sh compromission` | 100201, 100202 | Brute force SSH NIDS et HIDS ; compromission probable |
| 2 | Brute force SSH avec blocage | `attack-tests.sh bruteforce` (IP hors liste blanche) | 100201, puis 100230 | Brute force SSH NIDS et HIDS |
| 3 | Attaques web | `attack-tests.sh web` | 100220, éventuellement 100221 | Attaque web NIDS et HIDS |
| 4 | Création d'un utilisateur | `hids-tests.sh` | 100210 | — (invisible pour le réseau) |
| 5 | Modification de sudoers | `hids-tests.sh` | 100211 | — |
| 6 | Ajout d'une clé SSH | `hids-tests.sh` | 100212 | — |
| 7 | Ajout d'une tâche cron | `hids-tests.sh` | 100213 | — |
| 8 | Dépôt d'un webshell | `hids-tests.sh` après `attack-tests.sh web` | 100222 | Webshell après attaque web réseau |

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
| TP2 - Corrélation brute force SSH NIDS et HIDS | _à compléter_ | _à compléter_ | |
| TP2 - Compromission probable connexion après attaque réseau | _à compléter_ | _à compléter_ | |
| TP2 - Corrélation attaque web NIDS et HIDS | _à compléter_ | _à compléter_ | |
| TP2 - Webshell ou attaque réussie après attaque web réseau | _à compléter_ | _à compléter_ | |
| TP2 - Alertes Wazuh critiques | _à compléter_ | _à compléter_ | |

### 5.3 Captures d'écran

À placer dans `docs/captures/` :
- liste des agents actifs (`agent_control -l` ou dashboard Wazuh) ;
- tableau de bord Splunk `tp2_correlation`, avec la couverture par attaquant ;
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

**Faux positifs observés :** _à compléter_ (par exemple, un administrateur qui se trompe plusieurs fois de mot de passe déclenche 100201, puis 100202).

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
