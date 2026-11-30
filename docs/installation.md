# Installation et validation (TP1 et TP2)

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

---

# TP2 : Wazuh (HIDS) et corrélation

## Prérequis supplémentaires

| Machine | Système | Logiciels |
|---|---|---|
| Manager Wazuh | Ubuntu 22.04 / 24.04, **8 Go de RAM** pour l'installation all-in-one (manager, indexer et dashboard) | installeur officiel Wazuh 4.x |
| Hôtes surveillés | Ubuntu / Debian (script fourni), ou Windows (MSI Wazuh) | agent Wazuh de la **même version que le manager, ou plus ancienne** |
| Attaquant | comme au TP1 | `sshpass` pour le scénario compromission |

Ports à ouvrir vers le manager : **1514/tcp** (communication avec les agents) et **1515/tcp** (enrôlement).

Le manager peut être la même machine que le capteur et Splunk si elle a assez de mémoire. Sinon, installe un Splunk Universal Forwarder sur le manager pour envoyer `alerts.json` à Splunk (voir `splunk/tp2_hids/default/inputs.conf`).

## 1. Installer le manager Wazuh

```bash
curl -sO https://packages.wazuh.com/4.x/wazuh-install.sh
sudo bash wazuh-install.sh -a        # all-in-one ; noter le mot de passe admin affiché
```

Si tu installes le manager seul, sans indexer, passe à `<enabled>no</enabled>` les sections `<vulnerability-detection>` et `<indexer>` de `wazuh/ossec.conf`.

## 2. Adapter puis déployer la configuration du manager

Avant de déployer, ajoute dans `<white_list>` de `wazuh/ossec.conf` les IP qui ne doivent **jamais** être bloquées par la réponse active :
- le manager ;
- le capteur ;
- pendant les tests, la machine attaquante (voir la section 5).

```bash
cd ~/projet-ids
sudo ./scripts/deploy-configs.sh wazuh      # sur le manager
sudo ./scripts/deploy-configs.sh splunk     # sur la machine Splunk : tp1_nids + tp2_hids
```

`deploy-configs.sh wazuh` teste les règles (`wazuh-analysisd -t`) et `agent.conf` (`verify-agent-conf`) avant de redémarrer le manager.

## 3. Installer les agents

Sur chaque hôte Linux surveillé, par exemple le serveur web cible :
```bash
sudo ./scripts/install-wazuh-agent.sh <ip_manager>
# version fixée si le manager n'est pas en dernière version :
sudo WAZUH_VERSION=4.x.y ./scripts/install-wazuh-agent.sh <ip_manager>
```

Pour un hôte Windows, installe le MSI officiel avec `WAZUH_MANAGER=<ip_manager>`. Sysmon est conseillé, car `agent.conf` lit son journal.

Vérification sur le manager :
```bash
sudo /var/ossec/bin/agent_control -l        # les agents doivent être « Active »
```

La configuration `agent.conf` arrive sur les agents quelques minutes après leur connexion.

## 4. Vérifier la chaîne

```bash
# Manager : une alerte de test (échec de login sur un hôte surveillé)
ssh utilisateur-inexistant@<hôte_surveillé>
sudo tail -n 3 /var/ossec/logs/alerts/alerts.json

# Tester une règle sans attaquer : coller une ligne de log
sudo /var/ossec/bin/wazuh-logtest
```

- **Splunk** : `index=wazuh | stats count BY rule.id` doit renvoyer des résultats.
- **Tableau de bord** : app « TP2 HIDS + NIDS », vue `tp2_correlation`.

## 5. Lancer les scénarios du TP2

**Attention à la réponse active.** Dès le 8e échec SSH, Wazuh bloque l'IP de l'attaquant pendant 10 minutes (règle 5763 / 100201). Or l'alerte « connexion après brute force » (100202) a justement besoin d'au moins 8 échecs avant la connexion réussie : sans précaution, la connexion est bloquée et le scénario `compromission` ne peut pas aboutir.

**Pendant les tests, ajoute donc l'IP de la Kali dans `<white_list>`** de `wazuh/ossec.conf`, puis redéploie avec `sudo ./scripts/deploy-configs.sh wazuh`. Pour montrer ensuite le blocage automatique (règle 100230), retire-la, redéploie, et relance `attack-tests.sh <ip_cible> bruteforce`.

Sur la cible, crée un compte de test dédié, à supprimer après le TP :
```bash
sudo useradd -m tp2user && sudo passwd tp2user
```

Sur la machine attaquante :
```bash
sudo SSH_TEST_USER=tp2user SSH_TEST_PASS='<mot_de_passe>' ./scripts/attack-tests.sh <ip_cible> compromission
sudo ./scripts/attack-tests.sh <ip_cible> bruteforce web
```

Sur l'hôte surveillé (persistance et webshell simulés, puis nettoyés) :
```bash
sudo ./scripts/hids-tests.sh
```

## 6. Contrôler les détections

```bash
sudo ./scripts/check-detections.sh 30      # sur le manager : tableau TP2 (Wazuh)
sudo ./scripts/check-detections.sh 30      # sur le capteur : tableau TP1 (NIDS)
```

Si tout est sur une seule machine, les deux tableaux s'affichent ensemble. Dans Splunk, les alertes de corrélation « TP2 - … » apparaissent dans « Alertes déclenchées » après leur exécution planifiée, toutes les 5 minutes.

## Dépannage TP2

| Symptôme | Piste |
|---|---|
| Agent « Never connected » ou « Disconnected » | ports 1514 et 1515 bloqués vers le manager ; `sudo tail /var/ossec/logs/ossec.log` sur l'agent |
| `wazuh-analysisd -t` échoue | erreur de syntaxe dans `local_rules.xml`, ou règle parente absente de la version de Wazuh installée |
| Pas d'alerte FIM (règles 100211-100222) | `agent.conf` pas encore reçu (`/var/ossec/etc/shared/agent.conf` sur l'agent) ; un dossier créé après le démarrage de l'agent n'est surveillé qu'au scan suivant |
| Pas d'alerte 100202 (connexion après brute force) | il faut au moins 8 échecs avant le succès ; l'IP était peut-être déjà bloquée (réponse active) |
| Pas d'alerte d'attaque web côté Wazuh | le log d'accès du serveur web n'est pas lu : vérifier le chemin dans `agent.conf` (Apache ou Nginx) |
| Commandes `netstat` / `last` sans résultat | `logcollector.remote_commands=1` absent de `local_internal_options.conf` sur l'agent |
| Index `wazuh` vide dans Splunk | Splunk ou le forwarder n'a pas le droit de lire `/var/ossec/logs/alerts/` (groupe `wazuh`) |
| Corrélations vides | les trois index doivent contenir des données sur la même période ; vérifier aussi que `data.srcip` est présent (`index=wazuh src_ip=*`) |
