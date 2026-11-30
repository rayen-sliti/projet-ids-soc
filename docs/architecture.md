# Architecture du projet IDS (TP1 NIDS et TP2 HIDS)

## Deux réseaux

Le labo sépare le trafic surveillé du trafic d'administration du SOC :

- **Réseau surveillé `192.168.10.0/24`** : la machine attaquante (Kali `192.168.10.10`) et le serveur cible (`192.168.10.20`). C'est ce trafic que le NIDS analyse.
- **Réseau de gestion SOC `192.168.20.0/24`** : la sonde, Splunk, Grafana et le manager Wazuh. L'analyste n'y expose aucune interface au réseau surveillé.

Le serveur cible est **bi-domicilié** : `eth0 = 192.168.10.20` (réseau surveillé) et `eth1 = 192.168.20.20` (gestion), pour que son agent Wazuh joigne le manager sans passer par le réseau surveillé.

| Machine | Réseau surveillé | Réseau de gestion | Rôle |
|---|---|---|---|
| Kali | `192.168.10.10` | — | Attaquant (tests) |
| Serveur cible | `192.168.10.20` | `192.168.20.20` | Victime : web, SSH, FTP + agent Wazuh |
| Sonde NIDS | `eth0` sans IP (promiscuité) | `192.168.20.11` | Suricata + Zeek + Universal Forwarder |
| Splunk | — | `192.168.20.30` | Indexation, recherches, corrélation (`:8000`, réception `:9997`, API `:8089`) |
| Grafana | — | `192.168.20.40` | Tableaux de bord (`:3000`) |
| Manager Wazuh | — | `192.168.20.10` | Règles HIDS, réponse active, Universal Forwarder |

## TP1 : NIDS

La sonde reçoit une copie du trafic du réseau surveillé sur une interface sans IP, en mode promiscuité (port miroir / SPAN du switch, ou réseau virtuel en promiscuité). Deux moteurs l'analysent en parallèle :

- **Suricata** détecte les attaques connues par signatures.
- **Zeek** décrit le trafic et applique des scripts de détection comportementale.

Leurs logs JSON sont envoyés à **Splunk** par un Universal Forwarder (port 9997). **Grafana** ne stocke rien : il interroge l'API REST de Splunk (8089) à l'affichage, via le plugin gratuit **Infinity**.

```mermaid
flowchart LR
    subgraph LAN["Réseau surveillé 192.168.10.0/24"]
        ATT["Kali 192.168.10.10"]
        CIB["Cible 192.168.10.20<br/>web, SSH, FTP"]
    end

    ATT -- "trafic d'attaque" --> CIB
    LAN -. "copie du trafic<br/>(port miroir / promiscuité)" .-> ETH0

    subgraph SONDE["Sonde NIDS (gestion 192.168.20.11)"]
        ETH0(["interface de capture<br/>(sans IP)"])
        SUR["Suricata<br/>signatures"]
        ZEEK["Zeek<br/>analyse protocolaire"]
        EVE[("eve.json")]
        ZLOG[("conn, dns, http,<br/>notice... .log")]
        UF1["Universal Forwarder"]
        ETH0 --> SUR --> EVE --> UF1
        ETH0 --> ZEEK --> ZLOG --> UF1
    end

    subgraph SOC["Réseau de gestion SOC 192.168.20.0/24"]
        SPL["Splunk 192.168.20.30<br/>app tp1_nids<br/>nids_suricata / nids_zeek"]
        GRAF["Grafana 192.168.20.40<br/>plugin Infinity"]
    end

    UF1 -- "9997" --> SPL
    GRAF -- "API REST 8089 (SPL)" --> SPL
    ANALYSTE(["Analyste"]) --> SPL
    ANALYSTE --> GRAF
```

### Composants

| Composant | Rôle | Configuration | Sortie |
|---|---|---|---|
| Suricata | IDS à signatures : ET Open + règles locales (3 imposées, SID 1000001-1000003, et compléments) | `suricata/suricata.yaml`, `suricata/rules/local.rules` | `/var/log/suricata/eve.json` |
| Zeek | Analyse du trafic, inventaire, détections par script | `zeek/local.zeek`, `node.cfg`, `networks.cfg` | `/opt/zeek/logs/current/*.log` (JSON) |
| Universal Forwarder (sonde) | Envoi des logs vers Splunk, sourcetype `_json` | `splunk/forwarder/sonde-nids/` | flux vers `192.168.20.30:9997` |
| Splunk | Indexation, recherches, alertes, corrélation | `splunk/tp1_nids/` | index `nids_suricata`, `nids_zeek` |
| Grafana + Infinity | Tableaux de bord sur l'API REST de Splunk | `grafana/provisioning/`, `grafana/dashboards/` | `http://192.168.20.40:3000` |

### Flux de données

1. **Capture** : le trafic arrive sur l'interface de capture (sans IP, promiscuité). Les offloads de la carte (GRO, LRO, TSO, GSO) sont désactivés pour que les deux moteurs voient les paquets tels qu'ils circulent.
2. **Détection** :
   - Suricata lit le trafic en AF_PACKET et écrit chaque événement (alerte, flux, HTTP, DNS…) en une ligne JSON dans `eve.json`.
   - Zeek écrit un fichier par protocole et place ses détections dans `notice.log`.
3. **Collecte** : l'Universal Forwarder suit ces fichiers et les envoie à Splunk en `sourcetype = _json`. Chaque événement garde son horodatage d'origine : `timestamp` pour Suricata, `ts` pour Zeek.
4. **Exploitation** : Splunk indexe, cherche et corrèle ; Grafana interroge l'API REST de Splunk à chaque rafraîchissement (le plugin Infinity envoie une recherche SPL et met en table le JSON renvoyé).

### Choix techniques

| Choix | Raison |
|---|---|
| Deux moteurs complémentaires | Suricata reconnaît des motifs précis (signatures). Zeek voit des comportements sur la durée (connexions échouées, hôtes contactés). Comparer les deux fait partie des objectifs du TP. |
| Source `any` dans les règles locales | La machine attaquante du labo (`192.168.10.10`) est dans le réseau surveillé. Une règle limitée à `$EXTERNAL_NET` ne la verrait pas. |
| Balayage Zeek : >15 connexions échouées (S0/REJ) en 30 s | Critère imposé par l'énoncé. Fenêtre glissante sur `connection_rejected` / `connection_attempt`, horodatée à l'échec. |
| Seuils abaissés (SSH : 5, SQLi Zeek : 5, scan SYN : 20/5 s) | Les attaques de test sont courtes ; avec les seuils par défaut elles ne déclencheraient rien. |
| Logs Zeek en JSON | Même format que Suricata, lu directement par le forwarder en `_json`. |
| Grafana via le plugin Infinity sur l'API REST de Splunk | Le connecteur Splunk officiel de Grafana exige Grafana Enterprise. Infinity est gratuit, interroge l'API REST (8089) et garde Splunk comme seule source de vérité : aucune copie des logs, pas de second moteur de stockage à maintenir. |
| Universal Forwarder plutôt que lecture locale | Architecture distribuée imposée : la sonde et le manager n'hébergent pas Splunk ; ils transmettent leurs logs à l'indexeur du SOC. |
| Zeek sans `geo-data` ni `detect-MHR` | Ces scripts ont besoin d'une base GeoIP ou d'un accès DNS à Internet, souvent absents d'un labo. |

---

# TP2 : HIDS Wazuh et corrélation NIDS + HIDS

## Vue d'ensemble

Le TP2 ajoute une détection **sur les hôtes**. Un agent Wazuh, installé sur le serveur cible, envoie au **manager Wazuh** (`192.168.20.10`) ses journaux, l'état de ses fichiers sensibles et son inventaire. Le manager applique les règles Wazuh et les règles locales du TP2, puis écrit ses alertes dans `alerts.json`, qu'un Universal Forwarder transmet à Splunk.

Splunk reçoit ces alertes dans l'index `hids_wazuh` et les **corrèle** avec les détections réseau du TP1 (`nids_suricata`, `nids_zeek`). Le lien se fait de deux façons :
- par l'**IP de l'attaquant**, présente dans le NIDS (`src_ip`) et dans Wazuh (`data.srcip`) ;
- par l'**hôte visé** : le `dest_ip` du NIDS (`192.168.10.20`) et l'agent Wazuh (`agent.ip = 192.168.20.20`) désignent la même machine bi-domiciliée ; la macro `tp2_cible` les ramène à une identité commune.

```mermaid
flowchart LR
    subgraph LAN["Réseau surveillé 192.168.10.0/24"]
        ATT["Kali 192.168.10.10"]
        CIB["Cible 192.168.10.20<br/>+ agent Wazuh"]
    end

    ATT -- "attaques" --> CIB
    LAN -. "copie du trafic" .-> CAPT

    CAPT["Sonde NIDS (TP1)<br/>Suricata + Zeek"]
    MGR["Manager Wazuh 192.168.20.10<br/>règles + local_rules.xml"]
    CIB -- "1514/tcp (via 192.168.20.20)" --> MGR
    MGR -. "réponse active<br/>firewall-drop 300 s" .-> CIB

    subgraph SPLUNK["Splunk 192.168.20.30"]
        IDX1[("nids_suricata / nids_zeek<br/>app tp1_nids")]
        IDX2[("hids_wazuh<br/>app tp2_hids")]
        CORR{{"Corrélation<br/>NIDS + HIDS"}}
        IDX1 --> CORR
        IDX2 --> CORR
    end

    CAPT -- "UF 9997" --> IDX1
    MGR -- "UF 9997 (alerts.json)" --> IDX2
    GRAF["Grafana 192.168.20.40<br/>3 tableaux de bord"] -- "API REST 8089" --> SPLUNK
    ANALYSTE(["Analyste"]) --> SPLUNK
    ANALYSTE --> GRAF
```

## Composants ajoutés

| Composant | Rôle | Configuration | Sortie |
|---|---|---|---|
| Agent Wazuh | Collecte sur l'hôte : journaux, intégrité des fichiers (FIM), rootkits, inventaire, audit CIS | `wazuh/shared/default/agent.conf`, poussé par le manager | envoi au manager sur `1514/tcp` |
| Manager Wazuh | Décodage, règles, alertes, réponse active (manager seul, sans indexer) | `wazuh/ossec.conf`, `wazuh/rules/local_rules.xml` | `/var/ossec/logs/alerts/alerts.json` |
| Universal Forwarder (manager) | Envoi des alertes vers Splunk, sourcetype `_json` | `splunk/forwarder/wazuh-manager/` | flux vers `192.168.20.30:9997` |
| Splunk `tp2_hids` | Index `hids_wazuh`, macros, corrélations | `splunk/tp2_hids/` | alertes « HIDS - … », « Corrélation SOC - … » |
| Grafana | Tableaux de bord NIDS, HIDS et SOC unifié | `grafana/dashboards/` | `http://192.168.20.40:3000` |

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

| Recherche | Logique | Fenêtre |
|---|---|---|
| **Corrélation SOC - Reconnaissance NIDS suivie d'attaque HIDS** (imposée) | une IP vue par Suricata en balayage SYN **et** par Wazuh en échec d'authentification | 10 min |
| Force brute SSH réseau et hôte | même attaquant vu par Suricata/Zeek **et** par Wazuh | 15 min |
| Compromission après reconnaissance | connexion SSH réussie (Wazuh) depuis une IP **déjà** repérée par le NIDS | 60 min |
| Attaque web NIDS puis webshell HIDS | fichier PHP déposé dans `/var/www/html` **après** une attaque web vue sur le réseau, sur la même cible (macro `tp2_cible`) | 30 min |

L'événement hôte qui porte l'IP de l'attaquant est l'**authentification réussie** : les actions suivantes (création de compte, modification de `sudoers`) n'ont pas de `srcip`, d'où le choix de ce pivot pour la corrélation de compromission.

## Choix techniques du TP2

| Choix | Raison |
|---|---|
| Manager Wazuh seul (indexer et détection de vulnérabilités désactivés) | L'architecture n'héberge pas le Wazuh indexer ; Splunk et Grafana assurent la centralisation et la visualisation. La détection de vulnérabilités, qui exige l'indexer depuis Wazuh 4.8, est donc désactivée. |
| Configuration des agents centralisée (`agent.conf`) | Une seule configuration à maintenir sur le manager, poussée automatiquement aux agents du groupe `default`. |
| FIM temps réel + `report_changes` sur `/etc` et `/var/www/html` | Critère imposé : les actions de persistance sont détectées en quelques secondes, avec le détail des différences. |
| `/etc/shadow` et `/etc/gshadow` surveillés sans copie des différences (`nodiff`) | Copier les différences recopierait des empreintes de mots de passe dans les alertes, donc dans Splunk. |
| Règles imposées 100101 et 100102 | 100101 : fichier PHP créé/modifié dans `/var/www/html` (webshell, T1505.003). 100102 : création d'un compte local (T1136.001). Compléments : brute force, sudoers, clés SSH, cron, Apache. |
| Réponse active limitée au brute force SSH, **300 s** | Montre le blocage automatique sans couper durablement une machine. Les réseaux du SOC et Kali sont en `<white_list>` (Kali le temps des tests, pour laisser aller la connexion réussie). |
| Champs Splunk harmonisés (`src_ip`, `dest_ip`, `rule.groups`) | Les mêmes noms dans les trois index rendent les corrélations simples ; `rule.groups` est indispensable à la corrélation imposée. |
