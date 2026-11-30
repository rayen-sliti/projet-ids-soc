# Dossier de rendu — SOC de laboratoire (NIDS + HIDS)

**Binôme :** Rayen Sliti — _(coéquipier : à compléter)_
**Filière :** SSIR — Module : Détection d'intrusions et gestion d'alertes
**TP 1 :** NIDS Suricata/Zeek + Splunk + Grafana · **TP 2 :** HIDS Wazuh + corrélation SOC
**Dépôt :** https://github.com/rayen-sliti/projet-ids-soc · **Commit remis :** `__________`
**Date de remise :** `__________`

---

## Livrables (TP1 + TP2 consolidés)

| N° | Livrable | Format | Où | État |
|---|---|---|---|---|
| **L1** | Rapport technique consolidé | PDF | `docs/rapport-tp1.md`, `docs/rapport-tp2.md`, `docs/rapport-architecture.md` (→ PDF) | ☐ |
| **L2** | Dossier de configuration complet | ZIP | `livrables/TP1_configurations.zip`, `livrables/TP2_configurations_completes.zip` (`./scripts/make-livrables.sh`) | ☐ |
| **L3** | Tableaux de bord + alertes | JSON + PNG | `livrables/dashboards-grafana/*.json`, `livrables/recherches-spl/*.conf`, captures `docs/captures/*.png` | ☐ |
| **L4** | Démonstration finale | Soutenance | scénario de bout en bout en direct | ☐ |

Annexes qui renforcent le rendu : [matrice de conformité](conformite-tp.md), [matrice MITRE ATT&CK](matrice-mitre.md), [registre des tests](registre-tests.md), [runbook SOC](runbook-soc.md).

---

## Checklist avant dépôt

**Documents (L1)**
- ☐ Rapport TP1 : résultats illustratifs « (ex.) » remplacés par mes vraies mesures
- ☐ Rapport TP2 : idem + score SCA réel et 3 recommandations
- ☐ Date, versions (Suricata, Zeek, Splunk, Wazuh), services de la cible renseignés
- ☐ Rapports exportés en PDF

**Configurations (L2)**
- ☐ `./scripts/make-livrables.sh` lancé → 2 archives ZIP générées dans `livrables/`

**Tableaux de bord et preuves (L3)**
- ☐ 3 dashboards Grafana exportés en JSON (faits par le script)
- ☐ Captures PNG dans `docs/captures/` : Splunk (champs extraits, recherches), Grafana (3 vues), alerte de corrélation déclenchée, `iptables` de la réponse active
- ☐ Registre des tests (`docs/registre-tests.md`) rempli

**Infrastructure**
- ☐ Interfaces NAT désactivées avant les tests, snapshots pris
- ☐ chrony synchronisé sur toutes les VM
- ☐ Agent Wazuh enrôlé et actif (`agent_control -l`)
- ☐ Réponse active vérifiée (IP attaquante bloquée 300 s)

**Soutenance (L4)**
- ☐ Scénario de bout en bout répété : recon → attaque → détection NIDS + HIDS → corrélation Splunk → vue Grafana

---

## Procédure pour finaliser (à lancer dans le labo)

```bash
# 1. Déployer les configurations (sur chaque machine, selon le composant)
sudo ./scripts/deploy-configs.sh

# 2. Lancer les scénarios. Le plus simple : run-all-tests.sh détecte le rôle
#    de la machine et lance la bonne étape (une commande par machine).
sudo ./scripts/run-all-tests.sh      # sur Kali -> attaques ; sur l'hôte -> HIDS ;
                                     # sur la sonde/manager -> vérification
#    (équivalent manuel, si tu préfères piloter chaque étape :)
#    sudo ./scripts/attack-tests.sh 192.168.10.20   # depuis Kali — TP1
#    sudo ./scripts/hids-tests.sh                   # sur l'hôte surveillé — TP2
#    sudo ./scripts/check-detections.sh 30          # sur la sonde / le manager
#   → noter dans docs/registre-tests.md : horodatage, IDs d'alertes, délais

# 3. Captures d'écran → docs/captures/ (Splunk, Grafana x3, corrélation, iptables)

# 4. Générer les archives de livrables (L2 + L3)
./scripts/make-livrables.sh          # → livrables/

# 5. Exporter les rapports en PDF (installer pandoc + LaTeX une fois)
sudo apt-get install -y pandoc texlive-latex-recommended texlive-fonts-recommended
for r in rapport-architecture rapport-tp1 rapport-tp2; do
  pandoc "docs/$r.md" -o "livrables/$r.pdf" --toc -V geometry:margin=2cm
done
```

> Astuce : si LaTeX est trop lourd, `pandoc docs/rapport-tp1.md -o livrables/rapport-tp1.html --standalone` puis, dans le navigateur, **Imprimer → Enregistrer en PDF**. Le schéma `architecture-globale.svg` s'insère directement.
