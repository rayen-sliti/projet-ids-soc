# Matrice de couverture MITRE ATT&CK

Cartographie des techniques d'attaque du laboratoire vers les détections qui les couvrent, sur les deux couches (NIDS réseau, HIDS hôte) et la corrélation SIEM. Les deux énoncés demandent de rattacher les détections au référentiel MITRE ATT&CK et d'analyser la couverture globale ; cette matrice en est la synthèse.

## Vue par technique

| Tactique | Technique | Scénario | NIDS — Suricata / Zeek | HIDS — Wazuh | Corrélation Splunk |
|---|---|---|---|---|---|
| Reconnaissance | **T1046** Network Service Discovery | S1 nmap -sS | SID 1000001 (SYN scan) ; SID 1000020-1000023 (XMAS/NULL/FIN/UDP) ; Zeek notice `Scan::Port_Scan` | — | entrée « Balayage SYN » de la corrélation |
| Reconnaissance | **T1595.002** Vuln Scanning | S2 nikto | SID 1000002 (UA Nikto) ; SID 1000051 (NSE) | erreurs Apache (localfile) | — |
| Reconnaissance | **T1595.003** Wordlist Scanning | énum. répertoires | SID 1000052 (gobuster/dirbuster) | erreurs Apache 404 en rafale | — |
| Accès initial | **T1190** Exploit Public-Facing App | S3 sqlmap / DVWA | SID 1000003 (UNION SELECT) ; SID 1000040-1000044 (SQLi, LFI, cmd) ; Zeek `http.log` | erreurs Apache | `Attaque web NIDS puis webshell HIDS` |
| Accès aux identifiants | **T1110** Brute Force | hydra SSH | SID 1000030 (brute SSH) ; Zeek `ssh.log` / brute-force | règles 5710/5763 + locale **100103** | `Reconnaissance NIDS suivie d'attaque HIDS` ; `Force brute SSH réseau et hôte` |
| Accès aux identifiants | **T1110.001** Password Guessing | hydra SSH | SID 1000030 | règle locale **100103** | idem |
| Persistance | **T1505.003** Web Shell | dépôt `shell.php` | SID 1000003 (requête) | règle locale **100101** (FIM /var/www/html/*.php) | `Attaque web NIDS puis webshell HIDS` |
| Persistance | **T1136.001** Create Local Account | `useradd backdoor` | — (action locale, invisible au NIDS) | règle locale **100102** | `Compromission après reconnaissance` |
| Persistance | **T1098.004** SSH Authorized Keys | ajout clé SSH | — | règle locale **100106** (FIM authorized_keys) | — |
| Élévation de privilèges | **T1548.003** Sudo | modif `/etc/sudoers` | — | règle locale **100105** (FIM sudoers/passwd/shadow) | — |
| Exécution | **T1053.003** Cron | tâche planifiée | — | règle locale **100107** (FIM cron) | — |
| Accès initial / mouvement | **T1078** Valid Accounts | connexion après brute force | — | règle locale **100104** (succès après échecs) | pivot `authentication_success` de la corrélation |

## Lecture pédagogique : complémentarité NIDS ↔ HIDS

La matrice rend visible le principe central des deux TP :

- **Le NIDS voit le réseau, pas l'hôte.** Les techniques de reconnaissance et d'accès initial (T1046, T1595, T1190, T1110) laissent des traces réseau → Suricata et Zeek les détectent tôt.
- **Le HIDS voit l'hôte, pas le réseau chiffré.** Les techniques de persistance et d'élévation (T1505.003, T1136.001, T1548.003, T1098.004, T1053.003) sont des **actions locales invisibles au NIDS** → seul Wazuh (FIM + journaux) les détecte. C'est exactement l'angle mort que le TP2 comble.
- **La corrélation relie les deux.** Une même IP qui apparaît côté réseau (balayage) puis côté hôte (échecs d'authentification) en moins de 10 minutes reconstitue une **chaîne d'attaque multi-étapes** qu'aucune couche ne voit seule.

## Angles morts assumés (à mentionner dans l'analyse de couverture)

- **Sessions chiffrées** (HTTPS, tunnel SSH) : le NIDS ne voit que les métadonnées ; la détection repose alors sur le HIDS.
- **Agent arrêté par l'attaquant** : perte de visibilité hôte → à surveiller via l'alerte de déconnexion d'agent Wazuh.
- **Corrélation par IP** : contournable derrière NAT, proxy ou machine-relais.
