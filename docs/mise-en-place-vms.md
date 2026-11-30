# Mise en place des machines virtuelles (VMware, 16 Go de RAM)

Guide de l'**Étape 1** du TP1 : créer les réseaux et les VM du laboratoire sous **VMware Workstation / Player**, sur un PC de **16 Go de RAM**. Une fois les VM prêtes, la suite (installation des logiciels et déploiement des configs) est dans [installation.md](installation.md).

> Objectif : deux réseaux isolés — **surveillé** `192.168.10.0/24` (Kali + cible) et **gestion SOC** `192.168.20.0/24` (sonde, Splunk, Grafana, Wazuh) — et 5 VM. Voir le schéma dans [rapport-architecture.md](rapport-architecture.md).

---

## 1. Plan mémoire pour 16 Go

On laisse ~4 Go à Windows. Pour tenir, on **co-héberge le manager Wazuh et Grafana** sur une seule VM (l'énoncé TP2 l'autorise) et on réduit Splunk au minimum viable.

| VM | Rôle | RAM | Disque | vCPU |
|---|---|---|---|---|
| **Splunk** | SIEM | 4 Go | 50 Go | 2 |
| **soc-services** | Wazuh manager **+** Grafana (co-hébergés) | 2,5 Go | 30 Go | 2 |
| **Sonde NIDS** | Suricata + Zeek + UF | 2 Go | 25 Go | 2 |
| **Serveur cible** | web (DVWA), SSH, FTP + agent Wazuh | 1,5 Go | 20 Go | 1 |
| **Kali** | attaquant | 2 Go | 25 Go | 2 |
| **Total en marche** | | **≈ 12 Go** | | |

**Astuce 16 Go :** tu n'as pas besoin de tout démarrer en même temps pendant l'installation. Monte et configure les VM **une par une**. Tu ne lances les 5 ensemble que pour le **test final de bout en bout** (ferme alors Chrome et les applis lourdes). Si c'est trop juste, descends Splunk à 3 Go.

### ISO à télécharger
- **Ubuntu Server 24.04 LTS** (pour sonde, cible, Splunk, soc-services) — léger, sans bureau.
- **Kali Linux** (image VMware prête à l'emploi « Kali Linux VMware » = la plus rapide).

---

## 2. Créer les deux réseaux isolés (VMware « LAN Segments »)

Le plus simple et le plus propre sous VMware est le **LAN Segment** : un commutateur virtuel privé, isolé, que tu attribues carte par carte dans les réglages de chaque VM (fonctionne dans Workstation Pro **et** Player 17).

Tu créeras, au moment d'ajouter les cartes réseau, deux segments :
- **`surveille`** → réseau surveillé `192.168.10.0/24`
- **`gestion`** → réseau de gestion `192.168.20.0/24`

Pour **installer les paquets** (accès Internet), chaque VM reçoit **en plus une carte NAT temporaire** (réseau `NAT` par défaut de VMware), que tu **retireras ou désactiveras avant les tests d'attaque** (exigence d'éthique de l'énoncé).

> Pourquoi un LAN Segment et pas NAT/host-only pour le labo ? Parce qu'il est totalement isolé (aucun lien avec ton Windows ni Internet), ce qui est exactement ce que demande un labo d'attaque.

---

## 3. Cartes réseau par VM

Dans **VM → Settings → Network Adapter → Add**, puis « LAN Segment » → choisis/crée le segment. Chaque VM a 1 ou 2 cartes « labo » + 1 NAT temporaire.

| VM | Carte 1 | Carte 2 | Carte 3 (temporaire) |
|---|---|---|---|
| **Kali** | LAN `surveille` → `192.168.10.10` | — | NAT (install) |
| **Serveur cible** | LAN `surveille` → `192.168.10.20` | LAN `gestion` → `192.168.20.20` | NAT (install) |
| **Sonde NIDS** | LAN `surveille` → **aucune IP** (capture) | LAN `gestion` → `192.168.20.11` | NAT (install) |
| **Splunk** | LAN `gestion` → `192.168.20.30` | — | NAT (install) |
| **soc-services** | LAN `gestion` → `192.168.20.10` **et** `.40` (alias) | — | NAT (install) |

**Co-hébergement Wazuh + Grafana (`soc-services`) :** la VM garde les deux IP documentées via un **alias** sur la même carte — le manager Wazuh répond en `.10`, Grafana en `.40` — ainsi **aucune config du dépôt n'est à changer**. Voir le netplan ci-dessous.

---

## 4. Promiscuité (capture sur la sonde)

Bonne nouvelle : sous **VMware Workstation/Player**, le commutateur virtuel **inonde** le trafic vers une carte en mode promiscuous du même segment. La sonde, branchée sur le LAN `surveille` **sans IP**, voit donc tout le trafic Kali ↔ cible.

Côté sonde (après installation), le script s'en charge :
```bash
sudo ./scripts/install-capteur.sh ens33     # nom réel de la carte « surveille »
```
Il met la carte en promiscuous et coupe les offloads. Vérification :
```bash
sudo tcpdump -i ens33 -c 20 -n net 192.168.10.0/24 and not host 192.168.20.11
# puis, depuis Kali : ping 192.168.10.20  → tu dois voir passer l'ICMP
```

> Sous VMware, les cartes Linux s'appellent souvent `ens33`, `ens34`… (et non `eth0`). Repère-les avec `ip -br link`. Adapte alors `interface=` dans `zeek/node.cfg` et le nom passé à `install-capteur.sh`.

---

## 5. Adresses IP fixes (Ubuntu = netplan)

Sur chaque VM Ubuntu, édite `/etc/netplan/00-installer-config.yaml` (le nom peut varier) puis `sudo netplan apply`. Exemples :

**Splunk** (`192.168.20.30`, carte `ens33` sur `gestion`) :
```yaml
network:
  version: 2
  ethernets:
    ens33:
      addresses: [192.168.20.30/24]
```

**Serveur cible** (deux réseaux) :
```yaml
network:
  version: 2
  ethernets:
    ens33: { addresses: [192.168.10.20/24] }   # surveille
    ens34: { addresses: [192.168.20.20/24] }   # gestion
```

**Sonde NIDS** (capture sans IP + gestion) :
```yaml
network:
  version: 2
  ethernets:
    ens33: { dhcp4: no }                        # surveille : AUCUNE IP
    ens34: { addresses: [192.168.20.11/24] }    # gestion
```

**soc-services** (Wazuh `.10` + Grafana `.40` sur la même carte) :
```yaml
network:
  version: 2
  ethernets:
    ens33:
      addresses: [192.168.20.10/24, 192.168.20.40/24]
```

**Kali** (`192.168.10.10`) : via l'icône réseau (NetworkManager) ou `/etc/network/interfaces`, IP statique `192.168.10.10/24`.

> Pendant l'installation des paquets, la carte NAT donne Internet (DHCP). Une fois tout installé, **retire la carte NAT** de chaque VM et prends un **snapshot** « propre » avant les attaques.

---

## 6. Ordre de montage conseillé

Monte et valide **une VM à la fois** (économie de RAM) :

1. **Splunk** → installe Splunk Enterprise, crée les index, active la réception 9997 ([installation.md §3](installation.md)).
2. **soc-services** → Wazuh manager (manager seul) + Grafana/Infinity + leurs UF.
3. **Sonde** → `install-capteur.sh` + `deploy-configs.sh suricata zeek` + UF.
4. **Serveur cible** → web/SSH/FTP + agent Wazuh pointant `192.168.20.10`.
5. **Kali** → outils (`nmap`, `nikto`, `sqlmap`, `hydra`).
6. **chrony** partout (`sudo apt install chrony`) — indispensable à la corrélation.
7. **Snapshot** de chaque VM, cartes NAT retirées.

Ensuite seulement : les tests (`run-all-tests.sh`, `check-detections.sh`).

---

## 7. Récapitulatif des adresses

| Machine | surveillé 192.168.10.0/24 | gestion 192.168.20.0/24 |
|---|---|---|
| Kali | `.10` | — |
| Serveur cible | `.20` | `.20` |
| Sonde NIDS | capture (sans IP) | `.11` |
| Splunk | — | `.30` |
| soc-services (Wazuh + Grafana) | — | `.10` (Wazuh) + `.40` (Grafana) |

Accès web une fois en marche : Splunk `http://192.168.20.30:8000`, Grafana `http://192.168.20.40:3000`.

---

Quand les 5 VM sont montées et joignables entre elles (teste avec `ping`), passe à [installation.md](installation.md) pour déployer les configs, puis lance les scénarios. Colle-moi ensuite la sortie de `check-detections.sh` : je remplis le registre des tests avec tes vraies données.
