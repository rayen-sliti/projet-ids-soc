# Rapport TP1 — Détection d'intrusion réseau (NIDS)

**Auteur :** Rayen Sliti
**Date :** _à compléter_
**Dépôt :** https://github.com/rayen-sliti/projet-ids-soc

> Les passages marqués _à compléter_ dépendent des mesures faites dans le labo. Les tableaux de résultats se remplissent avec la sortie de `scripts/check-detections.sh` et des captures d'écran de Splunk et Grafana, à ranger dans `docs/captures/`.

---

## 1. Objectifs

- Mettre en place un NIDS qui surveille le réseau `192.168.10.0/24` depuis un capteur placé sur `eth0`.
- Détecter des attaques réseau courantes avec deux approches complémentaires :
  - **Suricata**, par signatures ;
  - **Zeek**, par analyse protocolaire et comportementale.
- Centraliser et exploiter les alertes : recherche et corrélation dans **Splunk**, visualisation dans **Grafana**.
- Comparer ce que chaque outil détecte et en tirer des conclusions.

## 2. Architecture

Voir [architecture.md](architecture.md) pour le schéma complet et la justification des choix techniques.

| Machine | Adresse IP | Rôle |
|---|---|---|
| Sonde NIDS | capture sans IP + 192.168.20.11 | Suricata, Zeek, Universal Forwarder |
| Splunk | 192.168.20.30 | indexation, recherches, corrélation |
| Grafana | 192.168.20.40 | tableaux de bord (plugin Infinity) |
| Attaquant (Kali) | 192.168.10.10 | génération des attaques (`attack-tests.sh`) |
| Cible | 192.168.10.20 (+ 192.168.20.20) | services exposés : _à compléter_ (HTTP/DVWA, SSH, FTP…) |

Versions utilisées : Suricata _à compléter_, Zeek _à compléter_, Splunk _à compléter_, Grafana 11.6.0 avec le plugin Infinity (yesoreyeram-infinity-datasource).

## 3. Mise en œuvre

La procédure détaillée est dans [installation.md](installation.md).

### 3.1 Suricata
- Capture AF_PACKET sur `eth0`, `HOME_NET = 192.168.10.0/24`.
- Règles :
  - **ET Open** : jeu communautaire, téléchargé avec `suricata-update`.
  - **24 règles locales** : `suricata/rules/local.rules`. Trois règles imposées (SID 1000001 balayage SYN, 1000002 Nikto, 1000003 injection SQL UNION) et compléments (SID 1000010 à 1000061).
- Sorties : `eve.json` (alertes et métadonnées HTTP, DNS, TLS, flux) et `fast.log`.

| Catégorie | SID | Technique de détection |
|---|---|---|
| **Règles imposées** | **1000001-1000003** | **balayage SYN (`flags:S` + `threshold`), User-Agent Nikto, injection SQL `UNION SELECT` dans `http.uri`** |
| ICMP | 1000010-1000012 | type ICMP, taille (`dsize`), seuil par source (`threshold`) |
| Scans furtifs / UDP | 1000020-1000023 | combinaisons de flags TCP (XMAS, NULL, FIN), rafale UDP par source |
| Brute force / services | 1000030-1000033 | `detection_filter` par source ; code FTP 530 ; Telnet ; RDP |
| Attaques web | 1000040-1000044 | contenu de l'URI (`http.uri`, `http.uri.raw`), expressions régulières (PCRE) |
| Outils d'attaque | 1000050-1000052 | `http.user_agent` (sqlmap, NSE, gobuster) |
| Politique | 1000060-1000061 | login FTP anonyme, requête DNS `.onion` |

### 3.2 Zeek
- Mode `standalone` sur `eth0`, logs au format JSON.
- **Scripts standards** activés, avec des seuils abaissés :
  - brute force SSH (5 tentatives) ;
  - injection SQL (5 requêtes) ;
  - traceroute ;
  - certificats TLS.
- **Module `TP1`** : sept détections personnalisées.
  - `Port_Scan` : critère imposé — plus de **15 connexions TCP échouées (S0/REJ) en 30 secondes** depuis une même source (fenêtre glissante sur `connection_rejected`/`connection_attempt`). `Ping_Sweep` repose sur SumStats (hôtes distincts pingés).
  - `Telnet_Usage`, `Attack_Tool_User_Agent`, `Web_Attack`, `FTP_Anonymous_Login` et `DNS_Onion_Query` analysent les événements de connexion, HTTP, FTP et DNS.

### 3.3 Splunk
- Les logs sont envoyés par un **Universal Forwarder** (sonde → Splunk `:9997`, `sourcetype = _json`).
- Application `tp1_nids` :
  - index `nids_suricata` et `nids_zeek` ;
  - noms de champs communs aux deux outils (`src_ip`, `dest_ip`, `signature`, `severity`…).
- Recherches SPL (NIDS-01 à NIDS-08) et alertes planifiées imposées (toutes les 5 min) :
  - **balayage de ports** (Suricata 1000001 ou Zeek `TP1::Port_Scan`) ;
  - **attaque web** (outil d'attaque ou injection SQL).
- Tableau de bord Splunk « TP1 NIDS - Vue d'ensemble ».

### 3.4 Grafana
- Grafana n'héberge aucune donnée : via le plugin **Infinity**, il interroge l'**API REST de Splunk** (`https://192.168.20.30:8089`), qui exécute une recherche SPL et renvoie le résultat en JSON.
- Datasource et trois tableaux de bord provisionnés au démarrage ; le tableau NIDS « Supervision NIDS - Suricata & Zeek » compte 11 panneaux (période, IP source, sévérité ; rafraîchissement 30 s).

## 4. Scénarios d'attaque

Tous les scénarios sont lancés depuis la machine attaquante avec `scripts/attack-tests.sh <ip_cible>`.

| # | Scénario | Commande principale | Détection attendue |
|---|---|---|---|
| 1 | Ping et ping sweep | `ping`, `nmap -sn -PE 192.168.10.0/24` | SID 1000010-1000012, `TP1::Ping_Sweep` |
| 2 | Scan SYN (S1) | `nmap -sS -sV -p 1-1000` | **SID 1000001**, `TP1::Port_Scan` |
| 3 | Scans furtifs | `nmap -sX`, `-sN`, `-sF` | SID 1000020-1000022 |
| 4 | Scan UDP | `nmap -sU --top-ports 50` | SID 1000023 |
| 5 | Brute force SSH | `hydra ssh://` | SID 1000030, `SSH::Password_Guessing` |
| 6 | Brute force FTP | `hydra ftp://` | SID 1000031 |
| 7 | Injection SQL (S3) | `sqlmap` / `curl` `UNION SELECT` et `OR 1=1` | **SID 1000003**, 1000040, `HTTP::SQL_Injection_*` |
| 8 | XSS, traversal, LFI, injection de commande | `curl --path-as-is` | SID 1000041-1000044, `TP1::Web_Attack` |
| 9 | Outils d'attaque (S2 Nikto) | `curl -A` (Nikto, sqlmap, NSE, Gobuster) | **SID 1000002**, 1000050-1000052, `TP1::Attack_Tool_User_Agent` |
| 10 | FTP anonyme | `curl ftp:// --user anonymous` | SID 1000060, `TP1::FTP_Anonymous_Login` |
| 11 | Telnet | `nc -z <cible> 23` | SID 1000032, `TP1::Telnet_Usage` (si le port est ouvert) |
| 12 | DNS .onion | `dig tp1test.onion` | SID 1000061, `TP1::DNS_Onion_Query` |

## 5. Résultats

### 5.1 Bilan des détections

Sortie de `sudo ./scripts/check-detections.sh` après les tests :

```
_à compléter : coller ici la sortie du script_
```

| Catégorie | Suricata | Zeek | Remarques |
|---|---|---|---|
| Ping / ICMP | _à compléter_ | _à compléter_ | |
| Scan SYN | _à compléter_ | _à compléter_ | |
| Scans XMAS / NULL / FIN | _à compléter_ | — | |
| Scan UDP | _à compléter_ | — | |
| Brute force SSH | _à compléter_ | _à compléter_ | |
| Brute force FTP | _à compléter_ | — | |
| Telnet | _à compléter_ | _à compléter_ | |
| Injection SQL | _à compléter_ | _à compléter_ | |
| XSS / traversal / passwd / cmd | _à compléter_ | _à compléter_ | |
| Outils (User-Agent) | _à compléter_ | _à compléter_ | |
| FTP anonyme | _à compléter_ | _à compléter_ | |
| DNS .onion | _à compléter_ | _à compléter_ | |

### 5.2 Captures d'écran

À placer dans `docs/captures/` :
- tableau de bord Splunk « TP1 NIDS - Vue d'ensemble » ;
- alertes déclenchées dans Splunk, en particulier la corrélation des scans ;
- tableaux de bord Grafana (NIDS / HIDS / SOC) ;
- extrait de `fast.log` et de `notice.log`.

### 5.3 Faux positifs observés

_à compléter_ : alertes déclenchées par du trafic légitime pendant les tests (par exemple la règle 1000010 sur les pings de supervision, ou la règle 1000023 sur un fort trafic UDP).

## 6. Analyse : Suricata ou Zeek

Pistes à développer à partir des résultats :

| Critère | Suricata | Zeek |
|---|---|---|
| Approche | signatures : motif connu → alerte | analyse protocolaire et scripts : décrit tout, alerte par logique |
| Point fort | précision sur les attaques connues, grand jeu de règles communautaire (ET Open) | contexte riche (conn, http, dns…), détections sur la durée (SumStats), inventaire du réseau |
| Limite | ne voit que ce qu'une règle décrit ; seuils par paquet ou par flux | moins de détections prêtes à l'emploi ; demande d'écrire du code |
| Scans furtifs XMAS / NULL / FIN | détectés directement par les flags TCP | comptés dans `Port_Scan` seulement si le seuil est atteint |
| Brute force SSH | nombre de connexions (le chiffrement cache les échecs) | identifie les échecs d'authentification à partir du comportement des sessions |

**Conclusion sur la complémentarité :** _à compléter_. Utiliser les deux outils ensemble, comme le fait la corrélation Splunk, renforce la confiance dans une alerte et réduit les faux positifs.

## 7. Limites et améliorations

- **Couverture** : le capteur ne voit que le trafic qui passe par `eth0`. Le trafic chiffré (HTTPS, SSH) n'est analysable que par ses métadonnées.
- **Seuils** : ils ont été abaissés pour le TP. En production, ils seraient à recalibrer sur le trafic réel pour limiter les faux positifs.
- **Mode** : Suricata est en mode IDS (détection seule). Un passage en IPS (inline, NFQUEUE) permettrait de bloquer les attaques.
- **Pistes d'amélioration** :
  - enrichir les alertes (GeoIP, réputation d'adresses IP) ;
  - envoyer des notifications (email, webhook) depuis Splunk ou Grafana ;
  - ajouter les règles ET Pro ;
  - tester sur des captures publiques (pcap de malwares).

## 8. Conclusion

_à compléter_
