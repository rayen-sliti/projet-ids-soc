# Configuration des Universal Forwarders

| Dossier | Machine | Fichiers lus | Index Splunk |
|---|---|---|---|
| `sonde-nids/` | sonde NIDS (192.168.20.11) | `/var/log/suricata/eve.json`, `/opt/zeek/logs/current/*.log` | `nids_suricata`, `nids_zeek` |
| `wazuh-manager/` | manager Wazuh (192.168.20.10) | `/var/ossec/logs/alerts/alerts.json` | `hids_wazuh` |

Les trois fichiers d'un dossier vont dans `/opt/splunkforwarder/etc/system/local/`
de la machine correspondante, puis :

```bash
sudo /opt/splunkforwarder/bin/splunk restart
sudo /opt/splunkforwarder/bin/splunk list forward-server   # « Active forwards : 192.168.20.30:9997 »
```

`scripts/deploy-configs.sh forwarder-nids` ou `forwarder-wazuh` fait la copie.

Le forwarder lit ces fichiers avec l'utilisateur `splunkfwd` (ou `splunk`) :
il doit pouvoir les lire (`setfacl -m u:splunkfwd:r /var/ossec/logs/alerts/alerts.json`,
idem pour `/var/ossec/logs/alerts` en `rx`). Voir `docs/installation.md`.
