# Architecture du TP1 NIDS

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
