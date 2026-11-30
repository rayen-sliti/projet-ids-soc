# Installation et validation

## Prérequis

| Machine | Système | Logiciels |
|---|---|---|
| Capteur | Ubuntu 22.04 / 24.04 ou Debian 12, 4 Go de RAM minimum (8 Go avec Splunk) | installés par `install-capteur.sh` ; Docker pour Grafana ; Splunk Enterprise (téléchargement sur splunk.com) |
| Attaquant | Kali Linux ou toute distribution avec `nmap`, `curl`, `nc` | `hydra` et `dig` conseillés |
| Cible(s) | Une machine du réseau avec des services : web (port 80), SSH, et si possible FTP et Telnet | — |

Le capteur doit recevoir le trafic du réseau sur `eth0` :
- **VirtualBox** : réglage « Mode promiscuité : Allow All » sur la carte.
- **VMware / Proxmox** : « Promiscuous mode » autorisé sur le vSwitch ou le bridge.
- **Matériel physique** : port miroir (SPAN) sur le switch.

## 1. Installer les outils du capteur

```bash
git clone https://github.com/rayen-sliti/projet-ids-soc.git ~/projet-ids
cd ~/projet-ids
sudo ./scripts/install-capteur.sh eth0
```

**Splunk** s'installe à part, à partir du paquet `.deb` téléchargé :
```bash
sudo dpkg -i splunk-*.deb
sudo /opt/splunk/bin/splunk start --accept-license
```

## 2. Déployer les configurations

```bash
cp grafana/.env.example grafana/.env
nano grafana/.env                      # mot de passe admin Grafana
sudo ./scripts/deploy-configs.sh       # suricata zeek splunk grafana
```

Le script copie chaque configuration à sa place, la teste (`suricata -T`, `zeekctl check`, `splunk btool check`), puis redémarre le service. Les fichiers remplacés sont sauvegardés en `.bak.<date>`. Pour ne déployer qu'un composant :
```bash
sudo ./scripts/deploy-configs.sh suricata
```

Si Zeek ne vient pas du dépôt openSUSE et n'est donc pas dans `/opt/zeek`, adapte les chemins des logs :
- `splunk/tp1_nids/default/inputs.conf` et la section `[source::...]` de `props.conf` ;
- `ZEEK_LOG_DIR` dans `grafana/.env`.

## 3. Vérifier que tout fonctionne

```bash
sudo systemctl status suricata
sudo /opt/zeek/bin/zeekctl status
sudo tail -n 5 /var/log/suricata/eve.json
ls /opt/zeek/logs/current/
docker compose -f grafana/docker-compose.yml ps
```

- **Splunk** : `http://<capteur>:8000`, app « TP1 NIDS ». La recherche `index=suricata OR index=zeek | stats count by sourcetype` doit renvoyer des résultats.
- **Grafana** : `http://<capteur>:3000`, tableau de bord « TP1 NIDS - Vue d'ensemble ».

## 4. Lancer les attaques de test

Sur la machine attaquante :
```bash
sudo ./scripts/attack-tests.sh <ip_cible>               # tous les tests
sudo ./scripts/attack-tests.sh <ip_cible> scan web      # une sélection
```

Tests disponibles : `icmp`, `scan`, `bruteforce`, `web`, `tools`, `ftp`, `telnet`, `dns`. Le script refuse toute cible hors de `192.168.10.0/24`.

## 5. Contrôler les détections

Environ une minute après les tests, sur le capteur :
```bash
sudo ./scripts/check-detections.sh 30      # événements des 30 dernières minutes
```

Le script affiche, pour chaque catégorie d'attaque, le nombre d'alertes Suricata et de notices Zeek. Ce tableau sert de base à la partie résultats du rapport (`docs/rapport-tp1.md`).

## Dépannage

| Symptôme | Piste |
|---|---|
| Aucune alerte Suricata | `sudo suricata -T -c /etc/suricata/suricata.yaml -v` ; vérifier que `eth0` reçoit bien le trafic (`sudo tcpdump -i eth0 host <ip_cible>`) |
| Seulement le trafic du capteur visible | Mode promiscuité ou port miroir non configuré |
| Alertes en double ou paquets « trop grands » | Offloads encore actifs : `sudo ethtool -k eth0 \| grep offload` |
| Pas de `notice.log` Zeek | Normal tant qu'aucune détection n'a eu lieu ; consulter `zeekctl diag` en cas d'erreur |
| Pas de `SSH::Password_Guessing` | `hydra` absent sur l'attaquant ou SSH fermé sur la cible : seules des connexions TCP ont eu lieu, pas de vraies tentatives de login |
| Splunk ne reçoit rien | `sudo /opt/splunk/bin/splunk list monitor` ; droits de lecture sur `/var/log/suricata` et `/opt/zeek/logs` |
| Grafana vide | `docker logs tp1-alloy` ; page de debug d'Alloy : `http://127.0.0.1:12345` |
