# Registre des tests — SOC de laboratoire

Registre demandé par les deux énoncés (TP1 §5 et TP2 §5). Pour **chaque scénario** : la commande exacte, l'horodatage de début, les identifiants d'alertes générées (Suricata / Zeek / Wazuh), le délai d'apparition dans Splunk/Grafana et les ajustements apportés (faux positifs).

Les colonnes **Détection attendue** sont pré-remplies à partir de la configuration du dépôt (faits vérifiables). Les colonnes **Horodatage**, **Délai** et **Observations** sont à compléter pendant tes tests réels.

> Préparation : désactiver les interfaces NAT, prendre un snapshot, lancer `scripts/check-detections.sh` en parallèle pour relever les alertes. Toutes les commandes partent de Kali (192.168.10.10) vers la cible (192.168.10.20).

---

## TP1 — NIDS

### S1 — Reconnaissance réseau (T1046)
- **Commande :** `nmap -sS -sV -p 1-1000 192.168.10.20`
- **Détection attendue :** Suricata SID **1000001** (« LOCAL NIDS - Balayage SYN Nmap detecte ») + signatures ET Scan ; Zeek `conn.log` sessions S0/REJ + Notice **`Scan::Port_Scan`** (`tp1.port_scan`) dans `notice.log`.
- **Horodatage début :** `__________`
- **IDs d'alertes relevés :** Suricata `__________` · Zeek notice `__________`
- **Délai Splunk / Grafana :** `______ s`
- **Observations / faux positifs / ajustements :** `__________`

### S2 — Énumération Web (T1595.002)
- **Commande :** `nikto -h http://192.168.10.20/dvwa/`
- **Détection attendue :** Suricata SID **1000002** (User-Agent Nikto) ; Zeek `http.log` (requêtes complètes).
- **Horodatage début :** `__________`
- **IDs d'alertes relevés :** `__________`
- **Délai Splunk / Grafana :** `______ s`
- **Observations :** `__________`

### S3 — Exploitation Web / SQLi (T1190)
- **Commande :** `sqlmap -u "http://192.168.10.20/dvwa/vulnerabilities/sqli/?id=1&Submit=Submit" --batch`
- **Détection attendue :** Suricata SID **1000003** (UNION SELECT) + SID 1000050 (User-Agent sqlmap) ; Zeek `http.log`.
- **Horodatage début :** `__________`
- **IDs d'alertes relevés :** `__________`
- **Délai Splunk / Grafana :** `______ s`
- **Observations :** `__________`

---

## TP2 — chaîne complète NIDS + HIDS + corrélation

### S1+S2 — Reconnaissance puis force brute SSH (T1046 + T1110)
- **Commandes :**
  1. `nmap -sS -p 22,80 192.168.10.20`
  2. `hydra -l student -P /usr/share/wordlists/rockyou.txt ssh://192.168.10.20`
- **Détection attendue :** NIDS — Suricata SID 1000001 (scan), SID 1000030 (brute SSH), Zeek `ssh.log` ; HIDS — Wazuh **5710/5763** (échecs SSH) + règle locale **100103** ; **réponse active** `firewall-drop` 300 s ; SIEM — alerte **`Corrélation SOC - Reconnaissance NIDS suivie d'attaque HIDS`**.
- **Horodatage début :** `__________`
- **IDs d'alertes :** Suricata `____` · Wazuh `____` · Corrélation déclenchée `oui/non`
- **IP bloquée (réponse active) :** `__________` — vérifier `iptables -L -n | grep 192.168.10.10`
- **Délai corrélation Splunk :** `______ s`
- **Observations :** `__________`

### S3 — Attaque Web et dépôt de webshell (T1190 + T1505.003)
- **Commandes :**
  1. Exploitation via `sqlmap` / DVWA
  2. Création d'un fichier `shell.php` dans `/var/www/html`
- **Détection attendue :** NIDS — Suricata SID 1000003 + Zeek `http.log` ; HIDS — erreurs Apache + règle locale **100101** (FIM fichier PHP) ; corrélation **`Attaque web NIDS puis webshell HIDS`**.
- **Horodatage début :** `__________`
- **IDs d'alertes :** Suricata `____` · Wazuh `100101` à `t=____` · chemin FIM `__________`
- **Délai Splunk / Grafana :** `______ s`
- **Observations :** `__________`

### S4 — Persistance post-compromission (T1136.001)
- **Commandes :** connexion SSH, `sudo useradd backdoor`, modification de `/etc/sudoers`
- **Détection attendue :** Wazuh règle locale **100102** (création de compte) + alerte FIM critique **100105** sur `/etc/sudoers` ; remontée dans la vue SOC unifiée.
- **Horodatage début :** `__________`
- **IDs d'alertes :** Wazuh `100102` / `100105` — `__________`
- **Délai Splunk / Grafana :** `______ s`
- **Observations :** `__________`

---

## Synthèse de couverture (à compléter après les tests)

| Scénario | Détecté ? | Délai moyen | Faux positifs | Ajustement appliqué |
|---|---|---|---|---|
| S1 recon | ☐ | | | |
| S2 énum web | ☐ | | | |
| S3 SQLi | ☐ | | | |
| S1+S2 brute SSH | ☐ | | | |
| S3 webshell | ☐ | | | |
| S4 persistance | ☐ | | | |

**Étape non détectée identifiée :** `__________`
**Amélioration mesurée après ajustement (délai / précision) :** `__________`
