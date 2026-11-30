# Architecture du projet IDS (TP1 NIDS et TP2 HIDS)

## Vue d'ensemble

Un capteur unique écoute le trafic du réseau `192.168.10.0/24` sur son interface `eth0`. Deux moteurs analysent ce trafic en parallèle :

- **Suricata** détecte les attaques connues grâce à des signatures.
- **Zeek** décrit le trafic et applique des scripts de détection comportementale.

Leurs logs JSON sont ensuite exploités par deux chaînes indépendantes :

- **Splunk** pour la recherche, la corrélation et les alertes.
- **Grafana**, alimenté par Loki, pour la visualisation.

```mermaid
flowchart LR
    subgraph LAN["Réseau surveillé 192.168.10.0/24"]
        ATT["Machine attaquante<br/>(ex. Kali)"]
        CIB["Machine(s) cible(s)<br/>web, SSH, FTP..."]
    end

    ATT -- "trafic d'attaque" --> CIB
    LAN -. "copie du trafic<br/>(port miroir / mode promiscuité)" .-> ETH0

    subgraph CAPTEUR["Capteur NIDS"]
        ETH0(["eth0"])
        SUR["Suricata<br/>signatures"]
        ZEEK["Zeek<br/>analyse protocolaire"]
        EVE[("eve.json<br/>fast.log")]
        ZLOG[("conn, dns, http,<br/>notice... .log")]
        ETH0 --> SUR --> EVE
        ETH0 --> ZEEK --> ZLOG

        SPL["Splunk<br/>app tp1_nids"]
        ALLOY["Alloy"] --> LOKI["Loki"] --> GRAF["Grafana :3000"]
        EVE --> SPL
        ZLOG --> SPL
        EVE --> ALLOY
        ZLOG --> ALLOY
    end

    ANALYSTE(["Analyste"]) --> SPL
    ANALYSTE --> GRAF
```

## Composants

| Composant | Rôle | Configuration | Sortie |
|---|---|---|---|
| Suricata | IDS à signatures : règles ET Open et 24 règles locales | `suricata/suricata.yaml`, `suricata/rules/local.rules` | `/var/log/suricata/eve.json`, `fast.log` |
| Zeek | Analyse du trafic, inventaire, détections par script | `zeek/local.zeek`, `node.cfg`, `networks.cfg` | `/opt/zeek/logs/current/*.log` (JSON) |
| Splunk | Indexation, recherches, alertes, corrélation Suricata / Zeek | `splunk/tp1_nids/` | index `suricata`, `zeek` |
| Alloy | Collecte des logs vers Loki | `grafana/alloy/config.alloy` | — |
| Loki | Stockage des logs pour Grafana (30 jours) | `grafana/loki/loki-config.yaml` | — |
| Grafana | Tableau de bord | `grafana/provisioning/`, `grafana/dashboards/` | `http://<capteur>:3000` |

## Flux de données

1. **Capture** : le trafic arrive sur `eth0`, par un port miroir (SPAN) sur le switch ou en mode promiscuité sur le réseau virtuel. Les offloads de la carte (GRO, LRO, TSO, GSO) sont désactivés pour que les deux moteurs voient les paquets tels qu'ils circulent.
2. **Détection** :
   - Suricata lit le trafic en AF_PACKET et écrit chaque événement (alerte, flux, HTTP, DNS…) en une ligne JSON dans `eve.json`.
   - Zeek écrit un fichier par protocole et place ses détections dans `notice.log`.
3. **Collecte** : Splunk (`inputs.conf`) et Alloy suivent les mêmes fichiers. Chaque événement garde son horodatage d'origine : `timestamp` pour Suricata, `ts` pour Zeek.
4. **Exploitation** : Splunk et Grafana présentent les mêmes indicateurs, et Splunk ajoute les corrélations entre les deux moteurs.

## Choix techniques

| Choix | Raison |
|---|---|
| Deux moteurs complémentaires | Suricata reconnaît des motifs précis (signatures). Zeek voit des comportements sur la durée (nombre de ports ou d'hôtes contactés, échecs de login). Comparer les deux fait partie des objectifs du TP. |
| Source `any` dans les règles locales | La machine attaquante du labo est dans `192.168.10.0/24`. Une règle limitée à `$EXTERNAL_NET` ne la verrait pas. |
| Seuils abaissés (SSH : 5, SQLi : 5, scan : 20 ports) | Les attaques de test sont courtes. Avec les seuils par défaut (par exemple 50 requêtes SQLi pour Zeek), elles ne déclencheraient rien. |
| Logs Zeek en JSON | Le même format que Suricata, lu directement par Splunk et Loki. |
| Loki pour Grafana | Grafana ne peut interroger Splunk qu'avec Grafana Enterprise. Loki est gratuit et léger. |
| Étiquettes Loki limitées (`job`, `event_type`, `log_type`) | Peu d'étiquettes gardent Loki rapide. Les autres champs sont extraits au moment de la requête avec `\| json`. |
| Zeek sans `geo-data` ni `detect-MHR` | Ces scripts ont besoin d'une base GeoIP ou d'un accès DNS à Internet, souvent absents d'un labo. |

---

# TP2 : HIDS Wazuh et corrélation NIDS + HIDS

## Vue d'ensemble

Le TP2 ajoute une détection **sur les hôtes**. Un agent Wazuh, installé sur chaque machine surveillée, envoie au **manager Wazuh** ses journaux, l'état de ses fichiers sensibles et son inventaire. Le manager applique les règles Wazuh et les règles locales du TP2, puis écrit ses alertes dans `alerts.json`.

Splunk reçoit ces alertes dans l'index `wazuh` et les **corrèle** avec les détections réseau du TP1 (index `suricata` et `zeek`). Le lien se fait de deux façons :
- par l'**IP de l'attaquant**, qui apparaît à la fois dans le NIDS (`src_ip`) et dans Wazuh (`data.srcip`) ;
- par l'**IP de l'hôte visé**, qui est le `dest_ip` du NIDS et l'IP de l'agent Wazuh (`agent.ip`).

```mermaid
flowchart LR
    subgraph LAN["Réseau surveillé 192.168.10.0/24"]
        ATT["Machine attaquante"]
        subgraph HOTES["Hôtes surveillés"]
            AG1["Agent Wazuh<br/>serveur web"]
            AG2["Agent Wazuh<br/>autre hôte"]
        end
    end

    ATT -- "attaques" --> HOTES
    LAN -. "copie du trafic" .-> CAPT

    CAPT["Capteur NIDS (TP1)<br/>Suricata + Zeek"]
    MGR["Manager Wazuh<br/>règles + local_rules.xml"]
    AG1 -- "1514/tcp" --> MGR
    AG2 -- "1514/tcp" --> MGR
    MGR -. "réponse active<br/>firewall-drop" .-> HOTES

    subgraph SPLUNK["Splunk"]
        IDX1[("index suricata / zeek<br/>app tp1_nids")]
        IDX2[("index wazuh<br/>app tp2_hids")]
        CORR{{"Corrélation<br/>NIDS + HIDS"}}
        IDX1 --> CORR
        IDX2 --> CORR
    end

    CAPT -- "eve.json, notice.log..." --> IDX1
    MGR -- "alerts.json" --> IDX2
    ANALYSTE(["Analyste"]) --> SPLUNK
```

## Composants ajoutés

| Composant | Rôle | Configuration | Sortie |
|---|---|---|---|
| Agent Wazuh | Collecte sur l'hôte : journaux, intégrité des fichiers (FIM), rootkits, inventaire, audit CIS | `wazuh/shared/default/agent.conf`, poussé par le manager | envoi au manager sur le port 1514/tcp |
| Manager Wazuh | Décodage, règles, alertes, réponse active | `wazuh/ossec.conf`, `wazuh/rules/local_rules.xml` | `/var/ossec/logs/alerts/alerts.json` |
| Splunk `tp2_hids` | Index `wazuh`, macros, corrélations, tableau de bord | `splunk/tp2_hids/` | alertes « TP2 - … », tableau de bord `tp2_correlation` |

## Ce que voit chaque couche

| Étape d'une attaque | NIDS (Suricata / Zeek) | HIDS (Wazuh) |
|---|---|---|
| Reconnaissance (scan) | voit le scan | ne voit rien, aucun log sur l'hôte |
| Brute force SSH | voit des connexions répétées vers le port 22 | voit chaque échec d'authentification dans `auth.log` |
| Connexion réussie | une connexion SSH chiffrée, impossible à distinguer d'un échec | voit **le succès** et le compte utilisé |
| Attaque web | voit la requête (URI, User-Agent) | voit la ligne du log d'accès **et le code de réponse** (200 = réussie) |
| Persistance (utilisateur, sudoers, clé SSH, cron, webshell) | ne voit rien, cela se passe sur l'hôte | voit le changement de fichier en temps réel (FIM) |

Les deux couches se complètent. Le NIDS voit la phase d'approche, y compris vers des machines sans agent. Le HIDS voit ce qui réussit et ce qui se passe après. La corrélation transforme « une IP a attaqué » en « une IP a attaqué **puis** s'est connectée », ce qui est beaucoup plus grave.

## Corrélations Splunk

| Alerte | Logique | Fenêtre |
|---|---|---|
| Brute force SSH NIDS et HIDS | même attaquant vu par Suricata ou Zeek **et** par Wazuh | 15 min |
| Compromission probable | connexion réussie (Wazuh) depuis une IP **déjà** repérée par le NIDS | 60 min |
| Attaque web NIDS et HIDS | même attaquant vu sur le réseau **et** dans les logs du serveur web | 15 min |
| Webshell ou attaque réussie | fichier de script dans la racine web, ou attaque web avec code 200, sur un serveur visé **juste avant** par une attaque web réseau | 60 min |
| Alertes Wazuh critiques | niveau 12 ou plus | 5 min |

## Choix techniques du TP2

| Choix | Raison |
|---|---|
| Configuration des agents centralisée (`agent.conf`) | Une seule configuration à maintenir sur le manager, poussée automatiquement à tous les agents du groupe `default`. |
| FIM en temps réel sur les fichiers sensibles | Les actions de persistance (`sudoers`, `authorized_keys`, cron, webshell) sont détectées en quelques secondes, et non au scan suivant. |
| `/etc/shadow` surveillé sans copie des différences | Copier les différences recopierait des empreintes de mots de passe dans les alertes, donc dans Splunk. |
| Règles locales enfants des règles Wazuh | Les règles TP2 s'appuient sur les décodeurs et règles officiels (5763, 40112, 31103…). Elles relèvent le niveau quand la source est dans `192.168.10.0/24` et ajoutent les techniques MITRE ATT&CK. |
| Réponse active limitée au brute force SSH, 10 min | Montre le blocage automatique sans risquer de couper durablement une machine. Les IP du manager et du capteur doivent être dans `<white_list>`. |
| Champs Splunk harmonisés (`src_ip`, `dest_ip`) | Les mêmes noms dans les trois index rendent les corrélations simples : un `stats ... BY attaquant` ou `BY dest_ip` suffit. |
