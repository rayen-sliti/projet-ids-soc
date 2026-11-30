# Rapport d'architecture — SOC de laboratoire (NIDS + HIDS)

**Auteur :** Rayen Sliti
**Dépôt :** https://github.com/rayen-sliti/projet-ids-soc

Ce rapport présente l'architecture globale du SOC construit dans les deux TP : détection réseau (TP1, Suricata + Zeek), détection hôte (TP2, Wazuh) et corrélation dans un SIEM (Splunk) avec visualisation (Grafana). Le détail par TP et la justification fine des choix sont dans [architecture.md](architecture.md).

---

## 1. Objectifs d'architecture

- **Séparer** le trafic surveillé du trafic d'administration du SOC (deux réseaux distincts).
- **Observer passivement** le réseau surveillé, sans y exposer d'interface d'administration.
- **Centraliser** toutes les détections (réseau et hôte) dans un SIEM unique, seule source de vérité.
- **Corréler** les couches NIDS et HIDS pour qualifier un incident, et le **restituer** sur des tableaux de bord.
- **Réagir** automatiquement sur l'hôte attaqué (réponse active), de façon maîtrisée (liste blanche, temporisation).

## 2. Schéma global

```mermaid
flowchart TB
    subgraph SURV["Réseau surveillé — 192.168.10.0/24"]
        direction LR
        KALI["Kali — attaquant<br/>192.168.10.10"]
        CIBLE["Serveur cible<br/>eth0 192.168.10.20<br/>web (DVWA), SSH, FTP<br/>+ agent Wazuh"]
        KALI -->|"attaques"| CIBLE
    end

    subgraph SOC["Réseau de gestion SOC — 192.168.20.0/24"]
        direction TB
        SONDE["Sonde NIDS<br/>capture sans IP + gestion 192.168.20.11<br/>Suricata + Zeek + Universal Forwarder"]
        WAZUH["Manager Wazuh<br/>192.168.20.10<br/>règles + réponse active + Universal Forwarder"]
        SPLUNK["Splunk — 192.168.20.30<br/>index nids_suricata / nids_zeek / hids_wazuh<br/>recherches + corrélation<br/>web 8000 · réception 9997 · API 8089"]
        GRAFANA["Grafana — 192.168.20.40<br/>plugin Infinity · 3000"]
    end

    SURV -. "1. copie du trafic<br/>(port miroir / promiscuité)" .-> SONDE
    CIBLE -. "2. agent → manager<br/>1514 / 1515 (via 192.168.20.20)" .-> WAZUH
    WAZUH -. "réponse active<br/>firewall-drop 300 s" .-> CIBLE
    SONDE -->|"3. logs NIDS (_json) → 9997"| SPLUNK
    WAZUH -->|"4. alerts.json (_json) → 9997"| SPLUNK
    GRAFANA -->|"5. recherche SPL via API REST → 8089"| SPLUNK
    ANALYSTE(["Analyste SOC"]) --> SPLUNK
    ANALYSTE --> GRAFANA
```

**Légende des flux.** (1) la sonde reçoit une copie du trafic du réseau surveillé sur une interface sans IP ; (2) l'agent Wazuh de la cible joint le manager par le réseau de gestion ; la réponse active revient bloquer l'IP attaquante sur la cible ; (3) et (4) les Universal Forwarders envoient les logs NIDS et les alertes HIDS à Splunk ; (5) Grafana interroge l'API REST de Splunk à l'affichage. L'analyste consulte Splunk et Grafana.

> Version image (pour un rapport bureautique) : [`architecture-globale.svg`](architecture-globale.svg) — vectoriel, s'ouvre dans un navigateur et s'insère dans Word/LibreOffice/PDF. Conversion en PNG si besoin : `rsvg-convert -w 2000 docs/architecture-globale.svg -o architecture.png` (ou avec Inkscape).

![Schéma global du SOC](architecture-globale.svg)

## 3. Zones et plan d'adressage

| Zone | Réseau | Rôle |
|---|---|---|
| Réseau surveillé | `192.168.10.0/24` | cibles et attaquant ; c'est ce trafic qui est analysé |
| Réseau de gestion SOC | `192.168.20.0/24` | sonde, SIEM, visualisation, manager HIDS ; isolé du réseau surveillé |

| Machine | Réseau surveillé | Réseau de gestion | Rôle |
|---|---|---|---|
| Kali | `192.168.10.10` | — | attaquant (tests) |
| Serveur cible | `192.168.10.20` | `192.168.20.20` | victime : web (DVWA), SSH, FTP + agent Wazuh |
| Sonde NIDS | capture sans IP (promiscuité) | `192.168.20.11` | Suricata + Zeek + Universal Forwarder |
| Splunk | — | `192.168.20.30` | indexation, recherches, corrélation |
| Grafana | — | `192.168.20.40` | tableaux de bord |
| Manager Wazuh | — | `192.168.20.10` | règles HIDS, réponse active, Universal Forwarder |

Le serveur cible est **bi-domicilié** : son agent Wazuh joint le manager par `192.168.20.20` sans passer par le réseau surveillé. Côté SIEM, le NIDS le voit en `192.168.10.20` et Wazuh en `192.168.20.20` ; la macro Splunk `tp2_cible` ramène ces deux adresses à une identité d'hôte unique pour la corrélation.

## 4. Composants

| Composant | Couche | Rôle | Sortie |
|---|---|---|---|
| Suricata | NIDS | détection par signatures (ET Open + règles locales) | `/var/log/suricata/eve.json` |
| Zeek | NIDS | analyse protocolaire, inventaire, détections comportementales | `/opt/zeek/logs/current/*.log` (JSON) |
| Agent Wazuh | HIDS | FIM temps réel, journaux, rootkits, inventaire, audit CIS | envoi au manager (1514/tcp) |
| Manager Wazuh | HIDS | décodage, règles, alertes, réponse active (manager seul) | `/var/ossec/logs/alerts/alerts.json` |
| Universal Forwarder (×2) | collecte | envoi des logs/alertes à Splunk en `sourcetype = _json` | flux → `192.168.20.30:9997` |
| Splunk | SIEM | indexation, recherches SPL, alertes, corrélation NIDS + HIDS | index `nids_suricata`, `nids_zeek`, `hids_wazuh` |
| Grafana + Infinity | visualisation | 3 tableaux de bord sur l'API REST de Splunk | `http://192.168.20.40:3000` |

## 5. Flux de données, de bout en bout

1. **Capture** — la sonde reçoit une copie du trafic du réseau surveillé (port miroir / promiscuité) sur une interface sans IP ; les offloads de la carte sont désactivés.
2. **Détection réseau** — Suricata (signatures) et Zeek (comportement) écrivent leurs journaux JSON.
3. **Détection hôte** — l'agent Wazuh de la cible envoie journaux et événements d'intégrité au manager, qui applique les règles et écrit `alerts.json`.
4. **Collecte** — deux Universal Forwarders transmettent logs NIDS et alertes HIDS à Splunk (port 9997, `sourcetype = _json`) ; chaque événement garde son horodatage d'origine.
5. **Analyse et corrélation** — Splunk indexe dans trois index, exécute les recherches et les alertes, et corrèle NIDS + HIDS (notamment la recherche imposée : balayage SYN puis échecs d'authentification depuis la même IP en < 10 min).
6. **Réaction** — sur un brute force SSH, le manager déclenche `firewall-drop` (300 s) sur la cible, hors machines en liste blanche.
7. **Restitution** — Grafana interroge l'API REST de Splunk (8089) via le plugin Infinity et affiche les tableaux NIDS, HIDS et SOC unifié ; l'analyste y accède ainsi qu'à l'interface web de Splunk.

## 6. Ports et protocoles

| De | Vers | Port | Usage |
|---|---|---|---|
| Sonde / Manager (UF) | Splunk | 9997/tcp | envoi des logs et alertes |
| Grafana | Splunk | 8089/tcp (HTTPS) | API REST, recherches SPL |
| Agent Wazuh | Manager | 1514/tcp | remontée des événements |
| Agent Wazuh | Manager | 1515/tcp | enrôlement |
| Analyste | Splunk | 8000/tcp | interface web |
| Analyste | Grafana | 3000/tcp | tableaux de bord |

## 7. Choix d'architecture et sécurité

| Choix | Raison |
|---|---|
| Deux réseaux séparés | Isoler l'administration du SOC du trafic surveillé : la sonde capture sans exposer d'IP, et le SIEM n'est pas joignable depuis le réseau attaqué. |
| Sonde passive, interface sans IP | Analyse en promiscuité sans être une cible ni modifier le trafic (mode IDS). |
| Architecture distribuée (forwarders) | La sonde et le manager n'hébergent pas Splunk ; ils transmettent leurs logs à un indexeur central, conforme à un vrai déploiement SOC. |
| SIEM unique, source de vérité | Toutes les détections convergent dans Splunk ; la corrélation NIDS + HIDS y est possible et unique. |
| Grafana via le plugin Infinity (API REST Splunk) | Gratuit, sans Grafana Enterprise ni duplication des logs (contrairement à une pile Loki/Alloy) ; réutilise les recherches SPL. |
| Manager Wazuh seul (sans indexer) | Splunk et Grafana assurent déjà la centralisation et la visualisation ; la détection de vulnérabilités, qui exigerait l'indexer, est désactivée. |
| Réponse active bornée (300 s + liste blanche) | Démontre le blocage automatique sans couper durablement une machine ni l'infrastructure du SOC. |
| Cible bi-domiciliée + macro `tp2_cible` | L'agent joint le manager hors du réseau surveillé ; la corrélation reste possible malgré les deux adresses de la cible. |

## 8. Limites et évolutivité

- **Angle mort chiffré** : HTTPS et SSH ne sont analysables par le NIDS que via leurs métadonnées ; c'est le HIDS qui voit le résultat sur l'hôte.
- **Couverture HIDS** : un hôte sans agent n'est vu que par le NIDS ; un agent arrêté par un attaquant génère une alerte de déconnexion à surveiller.
- **Corrélation par IP** : fragile derrière du NAT, un proxy ou un rebond. 
- **Montée en charge** : l'architecture distribuée permet d'ajouter des sondes et des agents sans changer le SIEM ; au-delà, Splunk peut passer en indexeurs multiples et le manager Wazuh en cluster.

---

Pour le détail des règles, des recherches et des scénarios, voir [rapport-tp1.md](rapport-tp1.md) (NIDS), [rapport-tp2.md](rapport-tp2.md) (HIDS + corrélation) et [architecture.md](architecture.md) (schémas par TP et choix techniques).
