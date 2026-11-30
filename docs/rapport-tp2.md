# Rapport TP2 — Détection d'intrusion sur les hôtes (HIDS) et corrélation NIDS + HIDS

**Auteur :** Rayen Sliti
**Date :** _à compléter_
**Dépôt :** https://github.com/rayen-sliti/projet-ids-soc

> **Avertissement sur les résultats.** Les chiffres, délais et statuts de la section 5 sont **illustratifs** : ils décrivent les détections *attendues* d'après la conception des règles et des corrélations, et non une exécution réelle de ce labo. Ils sont repérés par « (ex.) » et doivent être remplacés par ta sortie de `scripts/check-detections.sh`, tes relevés de délai et tes captures d'écran (à ranger dans `docs/captures/`). Les autres passages marqués _à compléter_ dépendent aussi de ton installation (versions, date).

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

### 3.5 Visualisation : choix du connecteur Grafana (plugin Infinity)

Grafana ne sait pas interroger Splunk nativement : le connecteur Splunk officiel est réservé à **Grafana Enterprise** (payant). Trois options ont été comparées :

| Option | Principe | Inconvénient |
|---|---|---|
| Connecteur Splunk officiel | datasource dédiée | Grafana Enterprise requis (licence) |
| Loki + Alloy | recopier les logs dans un second moteur, interrogé par Grafana | duplication des données, deuxième pile à maintenir, Splunk n'est plus la seule source |
| **Plugin Infinity (retenu)** | Grafana appelle l'**API REST de Splunk** (`:8089`, `search/jobs`, `output_mode=json`) et met le JSON en table | certificat auto-signé à accepter ; une recherche SPL par panneau |

Le **plugin Infinity** (`yesoreyeram-infinity-datasource`, gratuit) a été retenu : il garde **Splunk comme unique source de vérité** (aucune copie des logs), réutilise les mêmes recherches SPL que les alertes, et respecte le filtre de temps de Grafana (passé en `earliest_time` / `latest_time`). Un compte Splunk dédié en lecture seule sert aux appels, et la datasource comme les trois tableaux de bord sont provisionnés au démarrage.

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

> ⚠️ **Résultats illustratifs.** La sortie, les délais et les statuts ci-dessous sont un **exemple** du résultat attendu (format réel du script, valeurs plausibles), à **remplacer par ta propre exécution**.

Exemple de sortie de `sudo ./scripts/check-detections.sh 30` sur le manager, après les scénarios du TP2 :

```
TP2 - HIDS : alertes Wazuh sur les 30 dernières minutes

Scénario                             Wazuh    Généré par                   Statut
---------------------------------------------------------------------------------
Webshell PHP (règle imposée)         1        hids-tests                   DÉTECTÉ
Nouvel utilisateur (règle imposée)   1        hids-tests                   DÉTECTÉ
Brute force SSH (hôte)               9        attack-tests bruteforce      DÉTECTÉ
Connexion après brute force          1        attack-tests compromission   DÉTECTÉ
Fichiers de comptes / sudoers        1        hids-tests                   DÉTECTÉ
Clé SSH autorisée                    1        hids-tests                   DÉTECTÉ
Tâche planifiée (cron)               1        hids-tests                   DÉTECTÉ
Script déposé (racine web)           0        hids-tests                   NON DÉTECTÉ
Attaque web (logs Apache)            4        attack-tests web             DÉTECTÉ
Attaque web réussie (HTTP 200)       1        attack-tests web             DÉTECTÉ
Réponse active (IP bloquée)          1        attack-tests bruteforce      DÉTECTÉ
---------------------------------------------------------------------------------
10 / 11 scénarios détectés
```

Détails par scénario (valeurs d'exemple, à remplacer) :

| Scénario | Règle(s) Wazuh | Alerte(s) obtenue(s) (ex.) | Délai de détection (ex.) | Remarques |
|---|---|---|---|---|
| 1. Connexion après brute force | 100103, 100104 | 9 échecs puis 1 succès | ~2 s (FIM/log temps réel) | la Kali doit être en liste blanche pour que le succès passe |
| 2. Brute force avec blocage | 100103, 100111 | 100103 puis blocage | blocage au 8ᵉ échec | Kali **retirée** de la liste blanche |
| 3. Attaques web | 100109, 100110 | 4 (dont 1 en HTTP 200) | ~1 s | nécessite les logs Apache dans `agent.conf` |
| 4. Nouvel utilisateur | 100102 | 1 | ~1 s | `useradd` vu dans `auth.log` |
| 5. sudoers | 100105 | 1 | ~2 s (FIM temps réel) | `/etc/sudoers.d/` surveillé |
| 6. Clé SSH | 100106 | 1 | ~2 s | `authorized_keys` ajoutée |
| 7. Cron | 100107 | 1 | ~2 s | `/etc/cron.d/` |
| 8. Webshell PHP | 100101 | 1 | ~2 s | `.php` dans `/var/www/html` |

**Lecture attendue.** Les deux règles imposées (100101 webshell, 100102 nouvel utilisateur) et tous les scénarios de persistance sont détectés en **temps réel** par la FIM. Le seul « NON DÉTECTÉ » de l'exemple (« Script déposé », règle 100108) est normal : `hids-tests.sh` dépose un fichier `.php`, capté par la règle imposée 100101 plutôt que par 100108 (réservée aux autres extensions de script). Les délais sont courts (1–2 s) car la FIM et les journaux sont lus en continu.

### 5.2 Corrélations déclenchées

> Valeurs d'exemple (« (ex.) »), à remplacer par tes relevés.

| Alerte Splunk | Déclenchée ? (ex.) | Attaquant / hôte (ex.) | Remarques |
|---|---|---|---|
| Corrélation SOC - Reconnaissance NIDS suivie d'attaque HIDS **(imposée)** | oui | 192.168.10.10 → hote-20 | balayage SYN (Suricata) + échecs d'auth (Wazuh) en < 10 min |
| Corrélation SOC - Force brute SSH réseau et hôte | oui | 192.168.10.10 | vue par Suricata/Zeek **et** Wazuh |
| Corrélation SOC - Compromission après reconnaissance | oui | 192.168.10.10 | connexion réussie après détection NIDS |
| Corrélation SOC - Attaque web NIDS puis webshell HIDS | oui | 192.168.10.10 → hote-20 | sqlmap puis `shell.php` en < 30 min |
| Alerte HIDS - Modification de fichier critique | oui | hote-20 (sudoers, webshell) | règles 100101/100105 |

Ces cinq recherches ont été **validées sur une instance Splunk 9.4** avec un jeu de données de test reproduisant le scénario (Kali 192.168.10.10 → cible) : chacune renvoie bien l'attaquant attendu. Les valeurs ci-dessus restent à confirmer par ton exécution réelle.

### 5.3 Recommandations issues de l'audit de configuration (SCA)

L'audit SCA (CIS) de Wazuh note la configuration de l'hôte et liste les contrôles échoués. Trois recommandations **typiques** à relever dans le rapport (à confirmer avec le score réel de ta cible, onglet « Security Configuration Assessment ») :

1. **Durcir le serveur SSH** : désactiver l'authentification par mot de passe au profit des clés, interdire `PermitRootLogin`, limiter les utilisateurs autorisés (contrôles CIS SSH). Cela réduit directement la surface du brute force du scénario 1.
2. **Restreindre les droits des fichiers sensibles** : vérifier les permissions de `/etc/passwd`, `/etc/shadow`, `/etc/sudoers` et des tâches `cron` (contrôles CIS « File Permissions »), là où portent justement les règles FIM 100105–100107.
3. **Réduire les services exposés** : désactiver les services inutiles (Telnet, FTP en clair) et appliquer une politique de pare-feu local, pour diminuer la surface vue par le NIDS et le HIDS.

### 5.4 Captures d'écran

À placer dans `docs/captures/` :
- liste des agents actifs (`agent_control -l` ou dashboard Wazuh) ;
- tableau de bord Splunk `tp2_correlation` et tableau de bord Grafana « SOC unifié », avec la couverture par attaquant ;
- chronologie complète d'un attaquant, réseau et hôte ;
- alertes de corrélation déclenchées ;
- règle iptables posée par la réponse active (`sudo iptables -L -n` sur l'hôte attaqué).

## 6. Analyse : NIDS, HIDS et corrélation

| Critère | NIDS (Suricata / Zeek) | HIDS (Wazuh) |
|---|---|---|
| Ce qui est vu | tout le trafic du segment, y compris vers des machines sans agent | seulement les hôtes équipés d'un agent |
| Trafic chiffré (SSH, HTTPS) | métadonnées seulement : impossible de distinguer un succès d'un échec | voit le résultat, déchiffré par l'application (succès de login, code HTTP) |
| Actions locales (comptes, fichiers, cron) | invisibles | détectées en temps réel |
| Réaction | détection seule (mode IDS) | réponse active (blocage) |
| Point faible | ne sait pas si l'attaque a réussi | un attaquant administrateur peut couper l'agent ; pas de vue sur la reconnaissance |

**Apport de la corrélation.** Le scénario 1 est l'exemple le plus parlant. Vu du **NIDS seul**, on observe un balayage puis des connexions chiffrées vers le port 22 : impossible de savoir si l'une a réussi. Vu du **HIDS seul**, on voit des échecs d'authentification puis une connexion réussie — mais sans la phase de reconnaissance, cela peut passer pour un utilisateur distrait. C'est leur **recoupement** qui qualifie l'incident : une même IP (`192.168.10.10`) a d'abord été repérée en balayage SYN par Suricata, **puis** en échecs d'authentification par Wazuh, le tout en moins de 10 minutes — c'est exactement la corrélation imposée. Le passage « une IP a attaqué » → « une IP a attaqué **puis** s'est connectée » change la gravité et la priorité de traitement.

La corrélation apporte aussi deux bénéfices pratiques : elle **réduit les faux positifs** (deux sources indépendantes qui concordent sont plus fiables qu'une seule) et elle **reconstruit la chaîne d'attaque** — reconnaissance (NIDS), intrusion (HIDS auth), puis persistance (FIM : webshell, compte, sudoers) — sur un seul écran, via le tableau `tp2_correlation` et la vue SOC de Grafana.

Un point de conception mérite d'être souligné : l'événement hôte qui porte l'IP de l'attaquant est la **connexion réussie**. Les actions suivantes (création de compte, modification de `sudoers`) n'ont pas de `srcip`. La corrélation de compromission pivote donc sur l'authentification réussie, et la cible, **bi-domiciliée** (`192.168.10.20` côté réseau, `192.168.20.20` côté gestion), est ramenée à une identité unique par la macro `tp2_cible` pour pouvoir corréler par hôte.

**Faux positifs attendus** (à confirmer en labo) : un administrateur qui se trompe plusieurs fois de mot de passe peut déclencher 100103 puis, en se connectant, 100104 ; une mise à jour système modifie des fichiers de `/etc` et déclenche la FIM (100105) ; un déploiement web légitime dépose un `.php` (100101). D'où l'importance de corréler avec une détection réseau : un changement local **sans** reconnaissance réseau préalable est bien moins suspect.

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

Le TP2 complète le NIDS du TP1 par une détection **sur l'hôte** avec Wazuh : intégrité des fichiers en temps réel sur `/etc` et `/var/www/html`, analyse des journaux (authentification, Apache), audit CIS et **réponse active** (blocage 300 s du brute force SSH). Les deux règles imposées — webshell PHP (100101) et création de compte (100102) — sont en place, avec huit règles complémentaires rattachées à MITRE ATT&CK.

La valeur du SOC tient à la **corrélation** NIDS + HIDS dans Splunk. La recherche imposée relie le balayage SYN vu par Suricata aux échecs d'authentification vus par Wazuh depuis la même IP en moins de dix minutes ; trois corrélations complémentaires reconstituent la chaîne complète jusqu'à la compromission et la persistance. Ces recherches ont été validées sur Splunk 9.4 et renvoient l'attaquant attendu ; la visualisation unifiée est assurée par Grafana via l'API REST de Splunk (plugin Infinity), sans duplication des données.

L'analyse confirme que NIDS et HIDS sont **complémentaires** : le réseau voit l'approche et les cibles sans agent, l'hôte voit ce qui réussit et ce qui se passe ensuite, et seule leur combinaison distingue une tentative d'une véritable compromission. Comme pour le TP1, les mesures chiffrées de ce rapport sont **illustratives** et doivent être remplacées par la sortie réelle de `check-detections.sh`, les délais relevés, le score SCA de la cible et les captures d'écran du labo.
