# Runbook SOC — procédures de réponse par alerte

Guide opérationnel pour l'analyste : pour chaque alerte produite par la plateforme, quoi vérifier, où regarder, et comment réagir. Complète le registre des tests ([registre-tests.md](registre-tests.md)) et la matrice MITRE ([matrice-mitre.md](matrice-mitre.md)).

Convention de gravité (niveau Wazuh / sévérité Suricata) : **12+ = critique**, **7-11 = élevé**, **< 7 = à surveiller**.

---

## 1. Balayage de ports (Suricata SID 1000001 / notice Zeek `Scan::Port_Scan`)
- **Signifie :** une IP source sonde plusieurs ports de la cible (reconnaissance, T1046).
- **Vérifier :** dans Splunk, `index=nids_suricata "Balayage SYN"` → relever `src_ip` et le nombre de ports ; croiser avec Zeek `index=nids_zeek sources=conn log` (sessions S0/REJ).
- **Réagir :** si l'IP n'est pas une machine d'administration connue, la surveiller ; vérifier si une **alerte de corrélation** suit (étape suivante de l'attaque). Pas de blocage automatique à ce stade (reconnaissance seule).

## 2. Attaque web / SQLi (Suricata SID 1000003, 1000040-1000044)
- **Signifie :** tentative d'exploitation applicative (T1190).
- **Vérifier :** `index=nids_suricata alert.signature="*SQL*"` ; côté hôte, erreurs Apache `index=hids_wazuh rule.groups="apache"`.
- **Réagir :** confirmer si la requête a abouti (code 200 vs 403/500 dans `http.log`) ; surveiller l'apparition d'un **webshell** (alerte 100101) dans les minutes qui suivent.

## 3. Dépôt de webshell (Wazuh règle 100101, niveau 12)
- **Signifie :** un fichier `.php` a été créé/modifié dans `/var/www/html` (T1505.003) — **critique**.
- **Vérifier :** `index=hids_wazuh rule.id=100101` → champ `syscheck.path` (le fichier) ; corrélation `Attaque web NIDS puis webshell HIDS` pour relier à l'attaque réseau.
- **Réagir :** isoler le fichier, inspecter son contenu, chercher l'IP d'origine via la corrélation, vérifier les accès Apache à ce fichier.

## 4. Force brute SSH (Wazuh 5763 / règle locale 100103)
- **Signifie :** échecs d'authentification SSH répétés depuis une IP (T1110).
- **Vérifier :** `index=hids_wazuh rule.groups="authentication_failed"` → `data.srcip` ; côté réseau SID 1000030.
- **Réagir :** la **réponse active** `firewall-drop` bloque déjà l'IP 300 s (hors liste blanche). Vérifier le blocage : `iptables -L -n`. Surveiller un **succès après échecs** (règle 100104 = compromission probable).

## 5. Succès d'authentification après force brute (Wazuh règle 100104, niveau 14)
- **Signifie :** connexion réussie après une série d'échecs — **compromission probable** (T1078).
- **Réagir :** incident majeur. Identifier le compte (`dstuser`) et l'IP (`srcip`), couper la session, changer le mot de passe, rechercher la persistance (étapes 6-7).

## 6. Création de compte / modification de privilèges (Wazuh 100102, 100105)
- **Signifie :** `useradd` ou modification de `/etc/sudoers`/`passwd`/`shadow` (T1136.001 / T1548.003) — persistance et élévation.
- **Vérifier :** `index=hids_wazuh rule.id IN (100102,100105)` ; `report_changes` donne le diff du fichier.
- **Réagir :** supprimer le compte illégitime, restaurer le fichier, corréler avec une connexion SSH suspecte (étape 5).

## 7. Clé SSH ou tâche planifiée ajoutée (Wazuh 100106, 100107)
- **Signifie :** mécanisme de persistance (T1098.004 / T1053.003).
- **Réagir :** vérifier la légitimité de la clé/tâche, la retirer si non autorisée.

---

## Alerte de corrélation SOC (toute entrée dans `tp2_soc`)
- **Signifie :** une même IP a laissé des traces **réseau ET hôte** dans la fenêtre temporelle → chaîne d'attaque multi-étapes confirmée.
- **Réagir :** c'est le signal le plus fiable. Ouvrir la **vue SOC unifiée** Grafana, suivre la chronologie de l'attaquant (table « Chronologie de l'attaquant »), et dérouler les étapes 1→7 ci-dessus selon les techniques observées.

## Perte de visibilité (agent Wazuh déconnecté)
- **Signifie :** l'agent ne remonte plus — panne ou neutralisation par l'attaquant.
- **Réagir :** traiter comme suspect si cela suit d'autres alertes ; vérifier l'hôte directement.
