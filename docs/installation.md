# Installation et validation (TP1 et TP2)

> **Tu n'as pas encore créé les VM ?** Commence par [mise-en-place-vms.md](mise-en-place-vms.md) (création des réseaux et des machines sous VMware), puis reviens ici pour déployer les logiciels.

L'architecture est **distribuée** sur le réseau de gestion `192.168.20.0/24` : la sonde, Splunk, Grafana et le manager Wazuh sont des machines distinctes (voir `docs/architecture.md`). Elles peuvent être regroupées sur une seule VM dotée d'assez de mémoire, mais les commandes ci-dessous supposent la séparation.

## Prérequis

| Machine | Adresses | Système | Logiciels |
|---|---|---|---|
| Sonde NIDS | capture sans IP + `192.168.20.11` | Ubuntu 22.04/24.04 ou Debian 12, 4 Go | `install-capteur.sh` (Suricata, Zeek) + Splunk Universal Forwarder |
| Splunk | `192.168.20.30` | 8 Go | Splunk Enterprise (téléchargement sur splunk.com) |
| Grafana | `192.168.20.40` | 2 Go | Docker, ou Grafana + plugin Infinity |
| Manager Wazuh | `192.168.20.10` | 4 Go (manager seul) | installeur Wazuh 4.x + Universal Forwarder |
| Kali (attaquant) | `192.168.10.10` | Kali | `nmap`, `curl`, `nc` ; `hydra`, `nikto`, `sqlmap`, `dig` conseillés |
| Serveur cible | `192.168.10.20` + `192.168.20.20` | Debian/Ubuntu | web (DVWA sur port 80), SSH, FTP + agent Wazuh |

La sonde doit recevoir le trafic du réseau surveillé sur son interface de capture, **sans IP** et en promiscuité :
- **VirtualBox** : « Mode promiscuité : Allow All » sur la carte reliée au réseau `192.168.10.0/24`.
- **VMware / Proxmox** : « Promiscuous mode » autorisé sur le vSwitch / bridge.
- **Matériel physique** : port miroir (SPAN) sur le switch.

**Horloge** : synchronise toutes les machines (`sudo apt install chrony`), sinon les corrélations, qui comparent des horodatages, échouent.

---

# TP1 : NIDS

## 1. Préparer la sonde

```bash
git clone https://github.com/rayen-sliti/projet-ids-soc.git ~/projet-ids
cd ~/projet-ids
sudo ./scripts/install-capteur.sh <interface_de_capture>   # ex. eth0
```

Le script installe Suricata et Zeek et désactive les offloads de la carte. Vérifie que l'interface voit bien le trafic du réseau surveillé, pas seulement le sien :
```bash
sudo tcpdump -i <interface> -c 20 -n net 192.168.10.0/24 and not host 192.168.20.11
```
Si tu ne vois que du trafic vers `192.168.20.11`, la promiscuité / le port miroir n'est pas en place.

## 2. Déployer les configurations Suricata et Zeek

```bash
sudo ./scripts/deploy-configs.sh suricata zeek
```

Le script copie chaque configuration, la teste (`suricata -T`, `zeekctl check`) puis redémarre le service ; les fichiers remplacés sont sauvegardés en `.bak.<date>`. Adapte l'interface dans `zeek/node.cfg` au besoin.

Si Zeek ne vient pas du dépôt openSUSE (donc pas dans `/opt/zeek`), adapte les chemins de logs dans `splunk/forwarder/sonde-nids/inputs.conf` et `props.conf`.

## 3. Installer Splunk (192.168.20.30)

```bash
sudo dpkg -i splunk-*.deb
sudo /opt/splunk/bin/splunk start --accept-license
sudo /opt/splunk/bin/splunk enable boot-start
```

Déployer les applications et activer la réception sur 9997 :
```bash
cd ~/projet-ids
sudo ./scripts/deploy-configs.sh splunk        # copie tp1_nids + tp2_hids
sudo /opt/splunk/bin/splunk restart
```
L'app `tp1_nids` crée les index `nids_suricata` et `nids_zeek` et ouvre la réception `[splunktcp://9997]`.

Créer un compte en lecture seule pour Grafana (API REST, étape 5) :
```bash
sudo /opt/splunk/bin/splunk add user grafana -password '<motdepasse>' -role power -auth admin:<motdepasse_admin>
```

## 4. Installer le Universal Forwarder sur la sonde

```bash
sudo dpkg -i splunkforwarder-*.deb
sudo /opt/splunkforwarder/bin/splunk start --accept-license
sudo cp splunk/forwarder/sonde-nids/* /opt/splunkforwarder/etc/system/local/
sudo /opt/splunkforwarder/bin/splunk restart
sudo /opt/splunkforwarder/bin/splunk list forward-server    # « Active : 192.168.20.30:9997 »
```
(`deploy-configs.sh forwarder-nids` fait la copie.) Le forwarder lit `eve.json` et les logs Zeek et les envoie en `sourcetype = _json`.

## 5. Installer Grafana + le plugin Infinity (192.168.20.40)

Avec Docker :
```bash
cd ~/projet-ids/grafana
cp .env.example .env
nano .env        # GRAFANA_ADMIN_PASSWORD, SPLUNK_USER=grafana, SPLUNK_PASSWORD
docker compose up -d
```
Le conteneur installe le plugin `yesoreyeram-infinity-datasource`, provisionne la datasource « Splunk (Infinity) » (API REST `https://192.168.20.30:8089`) et les trois tableaux de bord.

Sans Docker :
```bash
sudo grafana-cli plugins install yesoreyeram-infinity-datasource
# renseigner SPLUNK_URL/USER/PASSWORD dans /etc/default/grafana-server,
# copier grafana/provisioning et grafana/dashboards sous /etc/grafana et /var/lib/grafana
sudo systemctl restart grafana-server
```

## 6. Vérifier que tout fonctionne

```bash
sudo systemctl status suricata
sudo /opt/zeek/bin/zeekctl status
sudo tail -n 5 /var/log/suricata/eve.json
```

- **Splunk** (`http://192.168.20.30:8000`, app « TP1 NIDS ») : `index=nids_suricata OR index=nids_zeek | stats count by index` doit renvoyer des résultats.
- **Grafana** (`http://192.168.20.40:3000`) : tableau de bord « Supervision NIDS - Suricata & Zeek ». Un panneau rempli prouve que la chaîne Grafana → Infinity → API REST Splunk fonctionne.

## 7. Lancer les attaques de test

Depuis la Kali (`192.168.10.10`), vers la cible `192.168.10.20` :
```bash
sudo ./scripts/attack-tests.sh 192.168.10.20              # tous les tests
sudo ./scripts/attack-tests.sh 192.168.10.20 scan web     # une sélection
```
Tests : `icmp`, `scan`, `bruteforce`, `web`, `tools`, `ftp`, `telnet`, `dns`. Le script refuse toute cible hors de `192.168.10.0/24`. Scénarios de l'énoncé : `scan` (`nmap -sS -sV -p 1-1000`), `tools` (Nikto), `web` (sqlmap UNION SELECT sur DVWA).

## 8. Contrôler les détections

Environ une minute après, sur la sonde :
```bash
sudo ./scripts/check-detections.sh 30
```
Le tableau donne, par catégorie, le nombre d'alertes Suricata et de notices Zeek (base de la partie résultats de `docs/rapport-tp1.md`).

## Dépannage TP1

| Symptôme | Piste |
|---|---|
| Aucune alerte Suricata | `sudo suricata -T -c /etc/suricata/suricata.yaml -v` ; `sudo tcpdump -i <interface> host 192.168.10.20` |
| Seulement le trafic de la sonde visible | Mode promiscuité / port miroir non configuré |
| Alertes en double ou paquets « trop grands » | Offloads encore actifs : `sudo ethtool -k <interface> \| grep offload` |
| Pas de `notice.log` Zeek | Normal tant qu'aucune détection n'a eu lieu ; sinon `zeekctl diag` |
| Pas de `SSH::Password_Guessing` | `hydra` absent sur la Kali ou SSH fermé : seules des connexions TCP, pas de vraies tentatives |
| Splunk ne reçoit rien | sur la sonde `sudo /opt/splunkforwarder/bin/splunk list forward-server` ; sur Splunk, réception 9997 active |
| Grafana vide | datasource « Splunk (Infinity) » en erreur : vérifier `SPLUNK_URL`/compte, et que le pare-feu laisse passer 8089 ; un panneau renvoie l'erreur Splunk en clair |

---

# TP2 : Wazuh (HIDS) et corrélation

## Prérequis supplémentaires

| Machine | Système | Logiciels |
|---|---|---|
| Manager Wazuh (`192.168.20.10`) | Ubuntu 22.04/24.04, 4 Go | installeur Wazuh 4.x (manager seul) + Universal Forwarder |
| Serveur cible (`192.168.10.20` / `192.168.20.20`) | Debian/Ubuntu | agent Wazuh de la **même version que le manager, ou plus ancienne** ; `sshpass` sur la Kali |

Ports vers le manager : **1514/tcp** (agents) et **1515/tcp** (enrôlement). Le forwarder du manager envoie `alerts.json` à Splunk sur 9997.

## 1. Installer le manager Wazuh (manager seul)

```bash
curl -sO https://packages.wazuh.com/4.x/wazuh-install.sh
sudo bash wazuh-install.sh --wazuh-server wazuh-manager   # manager seul, sans indexer ni dashboard
```
`wazuh/ossec.conf` désactive déjà `<vulnerability-detection>` et `<indexer>`, qui exigeraient le Wazuh indexer absent de cette architecture.

## 2. Déployer la configuration du manager

La `<white_list>` de `wazuh/ossec.conf` contient déjà le réseau de gestion `192.168.20.0/24` et la Kali `192.168.10.10` (le temps des tests, pour laisser aboutir la connexion réussie). Puis :
```bash
cd ~/projet-ids
sudo ./scripts/deploy-configs.sh wazuh          # sur le manager
```
Le script teste les règles (`wazuh-analysisd -t`) et `agent.conf` (`verify-agent-conf`) avant de redémarrer le manager.

## 3. Installer le Universal Forwarder du manager

```bash
sudo dpkg -i splunkforwarder-*.deb
sudo /opt/splunkforwarder/bin/splunk start --accept-license
sudo cp splunk/forwarder/wazuh-manager/* /opt/splunkforwarder/etc/system/local/
# droit de lecture sur les alertes Wazuh
sudo setfacl -m u:splunkfwd:rx /var/ossec/logs/alerts
sudo setfacl -m u:splunkfwd:r  /var/ossec/logs/alerts/alerts.json
sudo /opt/splunkforwarder/bin/splunk restart
```
(`deploy-configs.sh forwarder-wazuh` fait la copie.) Les alertes arrivent dans l'index `hids_wazuh` en `sourcetype = _json`.

## 4. Installer l'agent sur la cible

```bash
sudo WAZUH_MANAGER=192.168.20.10 ./scripts/install-wazuh-agent.sh 192.168.20.10
# version fixée si le manager n'est pas en dernière version :
sudo WAZUH_VERSION=4.x.y WAZUH_MANAGER=192.168.20.10 ./scripts/install-wazuh-agent.sh 192.168.20.10
```
Vérification sur le manager :
```bash
sudo /var/ossec/bin/agent_control -l        # l'agent doit être « Active »
```
`agent.conf` (FIM temps réel sur `/etc` et `/var/www/html`, logs Apache, SCA) arrive sur l'agent quelques minutes après la connexion.

## 5. Vérifier la chaîne

```bash
sudo /var/ossec/bin/wazuh-logtest           # coller une ligne de log pour tester une règle
sudo tail -n 3 /var/ossec/logs/alerts/alerts.json
```
- **Splunk** : `index=hids_wazuh | stats count BY rule.id` doit renvoyer des résultats.
- **Grafana** : tableaux « Supervision HIDS - Wazuh » et « SOC unifié - Corrélation NIDS + HIDS ».

## 6. Lancer les scénarios du TP2

**Réponse active** : dès le 8e échec SSH, Wazuh bloque l'IP de l'attaquant **300 s** (règle 5763 / 100103). L'alerte « connexion après brute force » (100104) a justement besoin des échecs **puis** du succès : la Kali doit donc être en `<white_list>` pendant ce scénario (déjà le cas). Pour démontrer ensuite le blocage automatique (règle 100111), retire `192.168.10.10` de la liste, redéploie, et relance `attack-tests.sh 192.168.10.20 bruteforce`.

Sur la cible, un compte de test dédié (scénario de l'énoncé : `student`) :
```bash
sudo useradd -m student && sudo passwd student
```

Depuis la Kali :
```bash
# S1 reconnaissance + S3 force brute SSH puis connexion réussie
sudo SSH_TEST_USER=student SSH_TEST_PASS='<mot_de_passe>' ./scripts/attack-tests.sh 192.168.10.20 compromission
# S2 attaque web (sqlmap) vue par Wazuh dans les logs Apache
sudo ./scripts/attack-tests.sh 192.168.10.20 web
```

Sur la cible (persistance S4 : utilisateur, sudoers, clé SSH, cron, webshell PHP ; simulés puis nettoyés) :
```bash
sudo ./scripts/hids-tests.sh
```

## 7. Contrôler les détections

```bash
sudo ./scripts/check-detections.sh 30      # sur le manager : tableau TP2 (Wazuh)
sudo ./scripts/check-detections.sh 30      # sur la sonde : tableau TP1 (NIDS)
```
Dans Splunk, les alertes « HIDS - … » et « Corrélation SOC - … » apparaissent dans « Alertes déclenchées » après leur exécution planifiée (toutes les 5 min). La corrélation imposée « Reconnaissance NIDS suivie d'attaque HIDS » doit lister l'IP `192.168.10.10`.

## Dépannage TP2

| Symptôme | Piste |
|---|---|
| Agent « Never connected » / « Disconnected » | ports 1514/1515 bloqués ; `sudo tail /var/ossec/logs/ossec.log` sur l'agent |
| `wazuh-analysisd -t` échoue | syntaxe de `local_rules.xml`, ou règle parente absente de la version installée |
| Pas d'alerte FIM (100101, 100105-100108) | `agent.conf` pas encore reçu (`/var/ossec/etc/shared/agent.conf` sur l'agent) ; un fichier créé avant réception n'alerte qu'au scan suivant |
| Pas d'alerte 100104 (connexion après brute force) | il faut ≥ 8 échecs avant le succès ; l'IP était peut-être bloquée (réponse active) : vérifier la `<white_list>` |
| Pas d'alerte web côté Wazuh | log d'accès Apache non lu : vérifier le chemin dans `agent.conf` |
| `netstat` / `last` sans résultat | `logcollector.remote_commands=1` absent de `local_internal_options.conf` sur l'agent |
| Index `hids_wazuh` vide dans Splunk | le forwarder n'a pas le droit de lire `/var/ossec/logs/alerts/` (voir `setfacl` à l'étape 3) |
| Corrélations vides | les trois index doivent couvrir la même période ; horloges synchronisées (chrony) ; `index=hids_wazuh data.srcip=*` doit renvoyer des événements |
