# Feuille de route d'évolution — Tscan

> **Version :** 1.0
> **Date :** 30/11/2026
> **Périmètre :** plateforme d'analyse, de corrélation et de validation de vulnérabilités web (Tscan 0.1.0)
> **Statut :** document de planification, non contractuel
> **Public :** équipe SIT/CIRT, encadrants, futurs contributeurs

---

## 1. Objet du document

Ce document détaille l'ensemble des évolutions envisagées pour Tscan après la version 0.1.0. Chaque évolution est découpée en **lots** autonomes, planifiables, testables et livrables indépendamment. Un lot peut être reporté ou annulé sans bloquer les autres, sauf dépendance explicitement indiquée.

Les lots sont regroupés en quatre phases :

| Phase | Version cible | Thème | Nombre de lots |
|---|---|---|---|
| A | 0.2.0 | Suivi, diffusion et fiabilisation | 9 |
| B | 0.3.0 | Passage à l'échelle opérationnelle | 8 |
| C | 1.0.0 | Plateforme multi-utilisateurs | 7 |
| D | transverse | Qualité et industrialisation | 3 |

---

## 2. Invariants à préserver

Toute évolution doit respecter les invariants suivants. Un lot qui les remet en cause doit être explicitement arbitré et documenté.

| Réf. | Invariant |
|---|---|
| I1 | **Moteur ≠ règles** : aucune règle de détection codée en dur ; les règles restent des fichiers YAML versionnés. |
| I2 | **Un seul point réseau** : hors `knowledge_base/update_manager.py` (et les clients de connaissances à la demande), aucun module ne fait de réseau sortant. Un scan et un rapport doivent rester possibles hors-ligne. |
| I3 | **Historique inaltérable** : seul `status.py::change_status` écrit dans `StatusHistory` ; aucune mise à jour directe du statut ailleurs. |
| I4 | **Pas de verdict automatique** : le moteur ne produit jamais `confirmed` ni `false_positive` ; au mieux `probable` ou `potential_false_positive`. |
| I5 | **Non-destructivité** : scan actif GET-only, charges bénignes à nonce, familles à risque exclues par défaut (ES-04), autorisation explicite obligatoire (ES-01), périmètre borné (ES-02), journalisation (ES-05). |
| I6 | **Filtrage non destructif** : la whitelist et les filtres anti-faux-positifs ne suppriment jamais une donnée ; ils annotent ou écartent avec trace. |
| I7 | **Abstention documentée** : en cas de doute, le moteur s'abstient et consigne une observation pour revue analytique. |
| I8 | **Cache avec sentinelle** : les données de connaissances sont mises en cache et ne sont jamais réinterrogées pendant un scan ou un rapport. |
| I9 | **Preuve brute conservée** : le résultat d'origine (Nuclei/ZAP/Nessus) reste intact et consultable. |
| I10 | **Traçabilité** : chaque décision automatique (score, statut, filtre) doit être explicable et rejouable à partir des preuves stockées. |

---

## 3. Conventions de planification

### 3.1 Identifiants et priorités

- **LOT-XX** : identifiant stable du lot.
- **Priorité** : `P0` (bloquant pour la valeur), `P1` (fort impact), `P2` (confort/qualité), `P3` (exploratoire).
- **Effort** : jours-homme indicatifs, hors rédaction et validation finale.
- **Dépendances** : lots qui doivent être livrés avant.

### 3.2 Définition de « terminé » globale

Un lot est terminé lorsque :

1. le code est couvert par des tests automatisés et la suite complète est verte ;
2. `ruff` est propre et `pip-audit` ne signale aucune vulnérabilité critique nouvelle ;
3. les migrations de base sont additives, idempotentes et testées sur une base existante ;
4. la documentation utilisateur et technique est mise à jour ;
5. `CHANGELOG.md` contient une entrée ;
6. les invariants du chapitre 2 sont vérifiés ;
7. aucun chemin hors-ligne n'effectue de requête réseau non sollicitée ;
8. les compteurs documentaires (règles, modules, tests) sont cohérents avec le code.

### 3.3 Prérequis transverses

- **Versionnement des migrations** : introduire un mécanisme de version de schéma (Alembic ou table `schema_version`) avant la phase C, les migrations actuelles étant additives à l'initialisation.
- **Drapeaux de fonctionnalité** : toute évolution risquée est activable via configuration (`features:` dans le fichier de config), désactivée par défaut.
- **Versionnement des rapports** : les formats HTML, Markdown, PDF et SARIF portent une version de schéma.
- **Compatibilité** : politique de dépréciation sur deux versions mineures minimum pour la CLI et les formats d'import.

---

## 4. Vue d'ensemble des lots

| Lot | Titre | Phase | Priorité | Effort | Dépendances |
|---|---|---|---|---|---|
| LOT-01 | Export PDF | A | P0 | 3 j | — |
| LOT-02 | Export SARIF | A | P0 | 2 j | — |
| LOT-03 | Diff de scans | A | P0 | 6 j | — |
| LOT-04 | EPSS + KEV dans le risque | A | P1 | 3 j | LOT-16 (modèle de risque) |
| LOT-05 | Statistiques de faux positifs par règle | A | P1 | 2 j | — |
| LOT-06 | Preuves enrichies (HAR, captures) | A | P2 | 5 j | — |
| LOT-07 | Sentinelle anti soft-404 étendue | A | P1 | 5 j | — |
| LOT-08 | CI GitHub Actions | A | P0 | 1 j | — |
| LOT-09 | Packs de règles versionnés et signés | A | P2 | 4 j | — |
| LOT-10 | Scan authentifié | B | P0 | 10 j | — |
| LOT-11 | Cibles, périmètres et engagements | B | P0 | 8 j | — |
| LOT-12 | Planification et notifications | B | P1 | 8 j | LOT-03, LOT-11 |
| LOT-13 | Corrélation des résultats du scan actif | B | P1 | 4 j | — |
| LOT-14 | Corroboration inversée | B | P1 | 4 j | — |
| LOT-15 | Importeurs supplémentaires | B | P1 | 8 j | — |
| LOT-16 | Scoring de risque v2 et SLA | B | P0 | 6 j | LOT-04 |
| LOT-17 | Internationalisation FR/EN | B | P2 | 6 j | — |
| LOT-18 | API REST, UI web et RBAC | C | P1 | 20 j | LOT-11 |
| LOT-19 | Scan distribué (workers) | C | P2 | 12 j | LOT-18 |
| LOT-20 | Intégrations ticketing et SIEM | C | P2 | 10 j | LOT-18 |
| LOT-21 | Cartographie de conformité | C | P2 | 8 j | LOT-16 |
| LOT-22 | SDK de plugins de détection | C | P2 | 10 j | LOT-09 |
| LOT-23 | Détection OOB locale sûre | C | P3 | 10 j | LOT-11 |
| LOT-24 | Durcissement et distribution | C | P1 | 12 j | LOT-18 |
| LOT-25 | Couverture, mutation et E2E GUI | D | P1 | 8 j | — |
| LOT-26 | Fuzzing des parseurs et reprise de scan | D | P2 | 6 j | — |
| LOT-27 | Documentation, ADR et cohérence | D | P1 | 5 j | — |

**Effort total indicatif :** environ 186 jours-homme pour un développeur seul, hors rédaction et validation. Les phases A et B sont parallélisables partiellement.

---

## 5. Détail des lots

---

# Phase A — Version 0.2.0 : suivi, diffusion et fiabilisation

## LOT-01 — Export PDF

- **Priorité :** P0
- **Effort :** 3 j
- **Dépendances :** aucune
- **Invariants concernés :** I2, I8, I9

### Objectif
Produire un rapport PDF autonome, archivable et présentable, sans dépendance à un outil externe (pas de pandoc, pas de service en ligne).

### Périmètre fonctionnel
- Nouvelle valeur de format : `tscan report --format pdf`.
- Option PDF dans la boîte de dialogue de rapport de la GUI.
- Structure : page de garde, résumé exécutif, tableau des constats, détail par constat, preuves, recommandations sourcées, annexe méthodologique.
- En-têtes et pieds de page, pagination, table des matières, mention de classification et date de génération.
- Métadonnées PDF : titre, auteur, sujet, mots-clés, date.

### Conception technique
- Réutiliser l'approche de `scripts/manuel_to_pdf.py` : `QTextDocument` + `QPrinter`/`QPdfWriter` (PySide6 déjà dépendance).
- `render_html.py` reste la source unique de contenu ; ajouter une feuille de style d'impression (`@page`, sauts de page, en-têtes).
- Créer `src/tscan_core/reporting/render_pdf.py` et exposer un sélecteur dans `reporting/__init__.py`.
- Aucune ressource distante : polices et logos uniquement locaux, jamais d'URL externe.
- Limiter la mémoire : rendu par sections, mise en page différée pour les gros rapports.

### Critères d'acceptation
- Le PDF s'ouvre dans un lecteur standard, texte sélectionnable.
- Aucune requête réseau pendant la génération.
- Rendu identique depuis la CLI et la GUI.
- Taille raisonnable : moins de 5 Mo pour 500 constats.
- Génération reproductible à contenu identique (hors date).

### Tests
- Test de fumée Qt en mode offscreen.
- Extraction du texte et comptage de pages avec `pypdf`.
- Vérification de l'absence d'URL externes.
- Test avec un rapport vide et un rapport volumineux.

### Risques et contraintes
- Impression Qt en mode headless et dans un exécutable PyInstaller : prévoir un repli `QPdfWriter`.
- Disponibilité des polices : embarquer une police libre.
- Temps de génération sur les gros rapports : mesurer et plafonner.

---

## LOT-02 — Export SARIF

- **Priorité :** P0
- **Effort :** 2 j
- **Dépendances :** aucune
- **Invariants concernés :** I4, I9

### Objectif
Exporter les constats au format SARIF 2.1.0 pour l'intégration dans un SIEM, un tableau de bord de vulnérabilités ou GitHub Code Scanning.

### Périmètre fonctionnel
- `tscan report --format sarif --output rapport.sarif`.
- Un `run` par cible, métadonnées d'outil et règles issues des YAML.
- Chaque `Finding` devient un `result` : `ruleId`, `level`, `message`, localisation, propriétés.

### Conception technique
- Créer `src/tscan_core/reporting/sarif.py`.
- Mapping : `critical/high → error`, `medium → warning`, `low/info → note`.
- Localisation : `artifactLocation.uri` avec encodage correct ; pas de région (pas de numéro de ligne).
- Propriétés : `status`, `confidenceScore`, `riskScore`, `category`, `cwe`, `cve`, `evidence`, `sources`.
- Les règles YAML fournissent `id`, `name`, `shortDescription`, `fullDescription`, `helpUri`, `defaultConfiguration.level`.
- Validation par schéma JSON en test (dépendance de développement uniquement).

### Critères d'acceptation
- Fichier conforme au schéma SARIF 2.1.0.
- Import possible dans GitHub Code Scanning et un lecteur SARIF standard.
- Rapport vide valide.
- Aucune donnée sensible non maîtrisée dans les propriétés.

### Tests
- Validation `jsonschema`.
- Test de mapping gravité/statut.
- Test d'encodage des URI et des caractères non ASCII.
- Fichier de référence (golden file) tolérant aux dates.

### Risques et contraintes
- Les consommateurs SARIF attendent parfois des chemins physiques : documenter l'usage d'URI web.
- Normalisation des titres et identifiants déjà alignée sur ZAP : conserver `RULE_ID` stable.

---

## LOT-03 — Diff de scans

- **Priorité :** P0
- **Effort :** 6 j
- **Dépendances :** aucune
- **Invariants concernés :** I3, I4, I10

### Objectif
Comparer deux scans d'une même cible et identifier les constats **nouveaux**, **persistants**, **corrigés**, **réouverts** et **modifiés**, pour transformer Tscan en outil de suivi dans le temps.

### Périmètre fonctionnel
- `tscan diff --target <url> --last 2` ou `tscan diff --from-scan <id> --to-scan <id>`.
- Formats de sortie : tableau lisible, JSON, Markdown.
- Section « Évolution depuis le dernier scan » dans le rapport HTML/Markdown/PDF.
- Vue de comparaison dans la GUI avec badges de statut.
- Filtres : gravité, catégorie, statut, source.

### Conception technique
- Ajouter une empreinte stable au modèle `Finding` : `fingerprint` (SHA-256) et `fingerprint_version`.
- Composition de l'empreinte : `rule_id | category | normalized_target | normalized_location | normalized_title`, avec repli documenté si `rule_id` absent.
- Migration additive : ajout de colonne + index + commande de reconstruction `tscan db reindex-fingerprints`.
- Créer `src/tscan_core/history/diff.py` avec une fonction pure `compute_diff(scan_a, scan_b) -> ScanDiff`.
- Ne jamais modifier les statuts : le diff est en lecture seule.
- Catégories d'évolution : `new`, `persisting`, `fixed`, `reopened`, `status_changed`, `severity_changed`.

### Critères d'acceptation
- Deux scans identiques produisent un diff vide.
- Un constat corrigé puis réapparu est marqué `reopened`.
- L'identité ne dépend pas du statut ni du score.
- Le diff est calculable sur des scans importés et des scans actifs.
- Aucune écriture en base pendant l'affichage.

### Tests
- Scans synthétiques couvrant chaque catégorie.
- Stabilité de l'empreinte entre deux imports du même rapport.
- Changement de titre sans changement de `rule_id` : pas de faux « nouveau ».
- Commande de reconstruction idempotente.

### Risques et contraintes
- Une évolution de règle peut changer l'empreinte : versionner la formule et conserver l'ancienne pour l'historique.
- Les titres importés peuvent varier selon la langue : s'appuyer sur `rule_id` et la catégorie normalisée.

---

## LOT-04 — EPSS et KEV dans l'évaluation du risque

- **Priorité :** P1
- **Effort :** 3 j
- **Dépendances :** LOT-16 pour l'intégration au modèle de risque
- **Invariants concernés :** I2, I8, I10

### Objectif
Enrichir la priorisation avec la probabilité d'exploitation (EPSS) et le catalogue des vulnérabilités activement exploitées (CISA KEV), sans modifier le score de confiance de détection.

### Périmètre fonctionnel
- Client EPSS avec cache local et commande `tscan update-epss`.
- `tscan lookup-cve` affiche CVSS, EPSS (score et percentile) et présence KEV.
- Rapport : badges KEV et percentile EPSS, tri par risque.
- Mode hors-ligne : utilisation exclusive du cache, avec date de fraîcheur affichée.

### Conception technique
- Créer `src/tscan_core/knowledge_base/epss_client.py` sur le modèle de `nvd_client.py` et `kev_client.py`.
- Stockage dans `KnowledgeEntry` avec types `epss` et `kev`, TTL 24 h, sentinelle de cache.
- Garde-fous d'intégrité : taille maximale, validation du format CVE, parsing tolérant.
- Séparer explicitement `confidence_score` (fiabilité de la détection) de `risk_score` (priorité métier).
- Toute erreur réseau produit une observation, jamais un échec du scan.

### Critères d'acceptation
- Aucune requête réseau pendant un scan ou un rapport.
- Un cache absent ou périmé n'empêche pas la génération du rapport.
- Les valeurs affichées portent leur date de récupération.
- Le score de confiance reste inchangé par l'EPSS.

### Tests
- Client simulé (HTTP mock) : succès, erreur, réponse malformée, dépassement de taille.
- Vérification de la sentinelle de cache.
- Test d'absence de réseau dans le chemin de scan.
- Déterminisme du calcul de risque à données égales.

### Risques et contraintes
- Disponibilité et limites de débit des API externes.
- Volume du fichier EPSS : mise à jour incrémentale ou complète selon la taille.
- Attribution et licence des données : mentionner les sources dans le rapport.

---

## LOT-05 — Statistiques de faux positifs par règle

- **Priorité :** P1
- **Effort :** 2 j
- **Dépendances :** aucune
- **Invariants concernés :** I3, I4, I10

### Objectif
Exploiter l'historique des verdicts d'analyste pour produire des indicateurs de qualité par règle, sans aucun auto-ajustement des scores.

### Périmètre fonctionnel
- Commande `tscan stats --by rule|status|target|severity --since <date> --format table|json|markdown`.
- Indicateurs : nombre de constats revus, confirmés, faux positifs, potentiels faux positifs, taux de FP.
- Intervalle de confiance de Wilson optionnel pour les faibles volumes.
- Vue « Statistiques » dans la GUI.
- Annexe statistique dans le rapport.

### Conception technique
- Agrégation SQL en lecture seule sur `Finding`, `StatusHistory` et `Scan`.
- Distinguer le statut automatique initial du verdict final d'analyste.
- Calcul : `fp_rate = false_positive / (false_positive + confirmed)` sur les constats effectivement revus.
- Aucune écriture, aucune modification de score, aucun apprentissage automatique.

### Critères d'acceptation
- Les constats non revus ne diluent pas le taux.
- Un constat corrigé plusieurs fois n'est compté qu'une fois par période.
- Les résultats sont reproductibles et expliqués dans la sortie.

### Tests
- Historiques synthétiques avec plusieurs transitions.
- Filtrage temporel.
- Constats sans historique d'analyste.
- Vérification de l'absence d'écriture en base.

### Risques et contraintes
- Risque d'interprétation abusive : afficher clairement la taille d'échantillon et l'incertitude.
- Ne jamais automatiser la modification des scores à partir de ces statistiques (I4).

---

## LOT-06 — Preuves enrichies (HAR et captures d'écran)

- **Priorité :** P2
- **Effort :** 5 j
- **Dépendances :** aucune
- **Invariants concernés :** I5, I8, I9

### Objectif
Renforcer la valeur probante des constats avec un journal HTTP exportable et, en option, des captures d'écran.

### Périmètre fonctionnel
- Export HAR 1.2 des requêtes liées à un constat ou à un scan.
- Capture d'écran optionnelle des pages concernées.
- Commande `tscan evidence export <finding_id>` et `tscan evidence prune --older-than`.
- Stockage local sous `data_root()/evidence/<finding_id>/`.
- Mention de la politique de capture dans le rapport.

### Conception technique
- Construire le HAR depuis `RequestHistory` (déjà alimenté par le moteur).
- Masquer systématiquement `Authorization`, `Cookie`, `Set-Cookie` et les paramètres sensibles.
- Capture via Playwright en dépendance optionnelle `[capture]` ; en cas d'absence, dégradation gracieuse.
- `Evidence.content_path` existe déjà : l'utiliser plutôt que dupliquer les fichiers en base.
- Manifeste `manifest.json` par constat : fichiers, dates, empreintes, politique de rétention.
- Aucune ressource distante autre que la cible autorisée.

### Critères d'acceptation
- HAR valide et lisible par un outil standard.
- Aucun secret dans les preuves exportées.
- Le scan fonctionne sans Playwright installé.
- Purge effective et journalisée.

### Tests
- Structure HAR, horodatages, entrées.
- Test de masquage des en-têtes sensibles.
- Comportement sans navigateur.
- Purge et absence de fichiers orphelins.

### Risques et contraintes
- Poids des captures et durée de scan : capture uniquement sur demande explicite.
- Conformité : les captures peuvent contenir des données personnelles ; documenter la rétention.

---

## LOT-07 — Sentinelle anti soft-404 étendue

- **Priorité :** P1
- **Effort :** 5 j
- **Dépendances :** aucune
- **Invariants concernés :** I5, I7, I10

### Objectif
Étendre le contrôle négatif anti soft-404 aux familles dont les verdicts « 200 » restent exposés au piège de la page générique.

### Périmètre fonctionnel
- Établir un contrôle négatif par famille : SSTI, injection de commande, traversée de chemins, en complément de SQLi, XSS, fichiers sensibles et listing déjà couverts.
- Comparer statut, longueur normalisée, titre, empreinte du corps et réflexion.
- En cas de réponse indiscernable du contrôle : aucun constat, observation consignée.

### Conception technique
- Étendre `src/tscan_core/scan/detections/sentinel.py`.
- Réutiliser `knowledge/fp_signatures.yaml` et les mécanismes de `probe_info` rejouables.
- Stocker le résultat de la sentinelle dans `observations["anti_fp"]` avec la requête de contrôle.
- Ne jamais écarter une sonde sur la seule réflexion du chemin (règle déjà acquise).

### Critères d'acceptation
- Aucun nouveau faux positif sur les routes du laboratoire qui renvoient une page générique en 200.
- Les constats réellement présents restent détectés.
- Les décisions de la sentinelle sont rejouables et expliquées.

### Tests
- Routes de laboratoire avec page générique 200.
- Routes avec réflexion seule.
- Routes vulnérables réelles.
- Absence de régression sur les familles déjà couvertes.

### Risques et contraintes
- Une sentinelle trop stricte peut provoquer des abstentions sur des expositions réelles : compromis assumé (I7).
- Coût additionnel en requêtes : borner et journaliser.

---

## LOT-08 — Intégration continue GitHub Actions

- **Priorité :** P0
- **Effort :** 1 j
- **Dépendances :** aucune
- **Invariants concernés :** aucun directement, mais garantit leur non-régression

### Objectif
Automatiser la vérification de la qualité à chaque poussée et à chaque pull request.

### Périmètre fonctionnel
- Workflow `.github/workflows/ci.yml`.
- Matrice Python 3.11, 3.12, 3.13 et systèmes Windows et Ubuntu.
- Étapes : installation, `ruff check`, `pytest`, `pip-audit`, construction du paquet.
- Cache des dépendances, annulation des exécutions obsolètes, artefacts de test.
- Badge de statut dans le README.

### Critères d'acceptation
- Toute pull request déclenche le workflow.
- Un échec de lint, de test ou d'audit bloque la fusion (protection de branche documentée).
- Durée cible inférieure à dix minutes.

### Tests
- Vérification du workflow sur une branche de test.
- Test d'échec volontaire pour valider le blocage.

### Risques et contraintes
- Les tests GUI doivent être exécutés en mode offscreen (`QT_QPA_PLATFORM=offscreen`).
- Les tests réseau doivent utiliser exclusivement le laboratoire local.

---

## LOT-09 — Packs de règles versionnés et signés

- **Priorité :** P2
- **Effort :** 4 j
- **Dépendances :** aucune
- **Invariants concernés :** I1, I10

### Objectif
Distribuer les règles indépendamment du code, avec version, empreinte et signature optionnelle, pour permettre à l'équipe SIT/CIRT de faire évoluer les détections sans reconstruire l'application.

### Périmètre fonctionnel
- Manifeste `rules/manifest.yaml` : nom, version, version de schéma, liste des règles, empreintes.
- Signature optionnelle Ed25519 avec clé publique configurée.
- Commandes `tscan rules list`, `tscan rules verify`, `tscan rules install --from <dossier>`.
- Détection des identifiants en doublon et des incompatibilités de schéma.

### Conception technique
- Étendre `rule_engine/schema.py` avec une version de schéma explicite.
- Étendre `rule_engine/loader.py` : ordre de chargement, conflits, vérification d'empreinte et de signature.
- Aucune exécution de code provenant d'un pack : uniquement des données déclaratives.
- Configuration des répertoires de packs supplémentaires.
- Compatibilité ascendante : le pack noyau reste embarqué.

### Critères d'acceptation
- Un pack modifié après signature est rejeté.
- Un doublon de `RULE_ID` est signalé explicitement.
- Sans clé configurée, la vérification de signature est ignorée avec avertissement.
- Le chargement des règles historiques reste inchangé.

### Tests
- Pack valide, pack altéré, pack incomplet, doublon.
- Absence de clé publique.
- Chargement de plusieurs packs.

### Risques et contraintes
- Complexité de gestion des clés pour un utilisateur non technique : proposer un mode sans signature.
- Ne pas transformer le chargeur en exécuteur de code arbitraire.

---

# Phase B — Version 0.3.0 : passage à l'échelle opérationnelle

## LOT-10 — Scan authentifié

- **Priorité :** P0
- **Effort :** 10 j
- **Dépendances :** aucune
- **Invariants concernés :** I2, I5, I10

### Objectif
Permettre l'analyse des zones authentifiées d'une application, principale limite opérationnelle actuelle.

### Périmètre fonctionnel
- Profils d'authentification : formulaire, Basic, Bearer, cookie, en-têtes personnalisés.
- Détection de succès : sélecteur, expression régulière ou redirection.
- Renouvellement de session sur expiration.
- Commandes `tscan auth add|list|test|remove`, option `scan --auth <profil>`.
- Sélecteur de profil dans la GUI.
- Documentation des limites : MFA non pris en charge, CAPTCHA non contourné.

### Conception technique
- Modèle `AuthProfile` en base (nom, type, cible, références de secrets, règles de succès, TTL).
- Créer `src/tscan_core/scan/auth.py` : amorçage de session via le client borné, conservation des cookies, ré-authentification.
- Les secrets ne sont jamais stockés en clair dans les fichiers YAML : références à des variables d'environnement ou au keyring système.
- Masquage systématique des secrets dans les logs et `RequestHistory`.
- Le profil est appliqué avant la reconnaissance, puis vérifié avant les détections.

### Critères d'acceptation
- Connexion réussie sur le laboratoire local.
- Mauvais identifiants : erreur claire, aucun scan lancé.
- Expiration de session : renouvellement automatique et journalisé.
- Aucun secret en clair dans les logs, la base ou les rapports.

### Tests
- Laboratoire avec formulaire de connexion.
- Identifiants invalides.
- Session expirée en cours de scan.
- Vérification de l'absence de fuite de secret.

### Risques et contraintes
- Les applications à MFA ou CAPTCHA restent hors périmètre : documenter.
- Risque de verrouillage de compte : limiter les tentatives et avertir l'utilisateur.

---

## LOT-11 — Cibles, périmètres et engagements

- **Priorité :** P0
- **Effort :** 8 j
- **Dépendances :** aucune
- **Invariants concernés :** I5, I10

### Objectif
Remplacer le simple drapeau `--authorized` par une autorisation traçable et un périmètre vérifié, pour renforcer ES-01 et ES-02.

### Périmètre fonctionnel
- Entités `Target`, `Engagement`, `ScopeRule`.
- `Target` : URL normalisée, hôte, tags, criticité, propriétaire.
- `Engagement` : référence du mandat, client, validité, auteur de l'autorisation, débit maximal, hôtes et chemins autorisés, exclusions, notes.
- Commandes `tscan target add|list|show|remove` et `tscan engagement add|list|show|remove`.
- Option `scan --engagement <id>` ; le drapeau `--authorized` historique reste accepté en dépréciation.
- Refus et journalisation de toute requête hors périmètre, y compris après redirection.

### Conception technique
- Migration additive avec nouvelles tables et relations optionnelles vers `Scan`.
- Contrôle du périmètre au démarrage et à chaque requête dans `scan/blocking.py`.
- Normalisation des hôtes : minuscules, punycode, ports explicites, interdiction des redirections hors périmètre.
- Expiration vérifiée à chaque scan ; un engagement expiré bloque le lancement.
- Journal d'audit des refus.

### Critères d'acceptation
- Impossible de lancer un scan actif sans engagement actif ou autorisation explicite.
- Une redirection vers un hôte hors périmètre est bloquée et tracée.
- Un engagement expiré est refusé avec un message explicite.
- Les scans historiques restent consultables.

### Tests
- Correspondance de sous-domaines, ports, IDN et punycode.
- Redirection hors périmètre.
- Engagement expiré.
- Absence d'engagement.

### Risques et contraintes
- Ne pas casser le parcours de démonstration : prévoir une migration des données existantes.
- Le périmètre doit rester simple à configurer pour un analyste non administrateur.

---

## LOT-12 — Planification et notifications

- **Priorité :** P1
- **Effort :** 8 j
- **Dépendances :** LOT-03, LOT-11
- **Invariants concernés :** I2, I4, I5

### Objectif
Passer d'un outil ponctuel à une surveillance récurrente, avec alerte uniquement sur les nouveautés pertinentes.

### Périmètre fonctionnel
- Modèle `Schedule` : cible, engagement, profil d'authentification, fréquence, types de tests, activation.
- Commandes `tscan schedule add|list|remove|run-due`, mode `tscan schedule daemon`.
- Intégration documentée avec le Planificateur de tâches Windows.
- Modèle `NotificationRule` : événement (scan terminé, nouveaux constats, dépassement de SLA), seuil de gravité, canaux.
- Canaux : webhook générique, SMTP, Slack ou Teams par webhook entrant.
- Notification sur les nouveaux constats uniquement, calculés via le diff (LOT-03).

### Conception technique
- Implémenter une boucle de planification légère sans dépendance lourde ; option worker externe plus tard (LOT-19).
- `src/tscan_core/notifications/` avec interface de canal, file d'attente locale, réessais avec repli exponentiel.
- Déduplication par empreinte de constat et type d'événement.
- Secrets de canaux par références, jamais en clair.
- Mode hors-ligne : les notifications sont mises en file et envoyées plus tard.

### Critères d'acceptation
- Un scan planifié se lance à l'échéance et produit un rapport.
- Aucune alerte en double pour un même constat.
- Un échec d'envoi n'interrompt pas le scan.
- Un scan sans nouveauté n'envoie rien.

### Tests
- Serveur SMTP et webhook simulés.
- Déduplication.
- Réessai après échec.
- File hors-ligne.

### Risques et contraintes
- Un démon local doit pouvoir être arrêté proprement.
- Éviter les scans concurrents sur une même cible : verrou par cible.

---

## LOT-13 — Corrélation des résultats du scan actif

- **Priorité :** P1
- **Effort :** 4 j
- **Dépendances :** aucune
- **Invariants concernés :** I3, I4, I10

### Objectif
Intégrer les constats du scan actif dans la corrélation multi-sources, sans jamais rétrograder un verdict d'analyste.

### Périmètre fonctionnel
- `run_correlation` inclut les constats du scan actif.
- Fusion par empreinte ou par catégorie et emplacement normalisés.
- Liste des sources alimentant chaque constat.
- Bonus multi-source plafonné, statut jamais confirmé automatiquement.
- Les constats `confirmed` et `false_positive` ne sont ni modifiés ni rétrogradés.

### Conception technique
- Modifier `src/tscan_core/correlation/service.py` et `scoring.py`.
- Définir une priorité de source et une règle de fusion explicite.
- Conserver l'idempotence : relancer la corrélation ne duplique rien.
- Journaliser les décisions de fusion.

### Critères d'acceptation
- Un constat présent dans ZAP et dans le scan actif remonte avec deux sources.
- Un constat confirmé reste confirmé.
- La corrélation répétée est stable.
- Les tests existants qui excluaient le scan actif sont mis à jour et justifiés.

### Tests
- Fusion import plus scan actif.
- Non-régression des verdicts d'analyste.
- Idempotence.
- Absence de doublon.

### Risques et contraintes
- Risque de sur-confiance : plafonner et documenter.
- Une divergence de titres entre sources ne doit pas créer de doublon.

---

## LOT-14 — Corroboration inversée

- **Priorité :** P1
- **Effort :** 4 j
- **Dépendances :** aucune
- **Invariants concernés :** I4, I7, I10

### Objectif
Cesser de classer d'emblée en « potentiel faux positif » tout constat non reproduit, et prioriser plutôt les alertes à revoir.

### Périmètre fonctionnel
- Statut de corroboration explicite : `reproduced`, `not_reproduced`, `contradicted`, `error`, `skipped`.
- Seule une contradiction explicite (404 ou 410, contenu décisif disparu) produit `potential_false_positive`.
- Un constat non reproduit reçoit un indicateur de priorité de revue, sans changement de statut automatique.
- Filtre « à revoir en priorité » dans la CLI, la GUI et le rapport.

### Conception technique
- Étendre `importers/reobserve_service.py` et les métadonnées de constat.
- Conserver l'historique de corroboration et la preuve de la requête.
- Mettre à jour la documentation et les messages utilisateur.

### Critères d'acceptation
- Un constat non reproduit sans contradiction reste `probable` avec priorité de revue.
- Un constat contredit passe en `potential_false_positive`.
- Aucun `false_positive` automatique.
- Le rapport distingue clairement les deux situations.

### Tests
- Ressource supprimée (404).
- Ressource présente mais contenu différent.
- Sonde en erreur.
- Absence de réponse.

### Risques et contraintes
- Modification de comportement visible : documenter dans le changelog et le manuel.
- Les démonstrations existantes doivent être adaptées.

---

## LOT-15 — Importeurs supplémentaires

- **Priorité :** P1
- **Effort :** 8 j
- **Dépendances :** aucune
- **Invariants concernés :** I1, I9, I10

### Objectif
Élargir la couverture des sources de scanners pour réduire le travail manuel des analystes.

### Périmètre fonctionnel
- Nouveaux formats : Burp Suite XML, SARIF, Acunetix, DefectDojo (API optionnelle).
- Détection automatique du format (`--format auto`) par inspection du contenu.
- Normalisation vers `Finding` avec conservation du brut.
- Documentation des correspondances de champs et des limites.

### Conception technique
- Créer `importers/burp.py`, `importers/sarif_import.py`, `importers/acunetix.py`, `importers/defectdojo.py`.
- Contrat commun : parseur pur, erreurs explicites, aucun accès réseau sauf API explicitement demandée.
- Registre de formats dans `importers/service.py`.
- Fixtures de test pour chaque format, y compris fichiers malformés.

### Critères d'acceptation
- Chaque format produit des constats normalisés et consultables.
- Le brut est conservé.
- Un fichier corrompu produit une erreur claire sans plantage.
- Aucun import ne déclenche de scan.

### Tests
- Fixtures valides et invalides.
- Détection automatique du format.
- Champs manquants et encodages variés.

### Risques et contraintes
- Les formats évoluent : versionner les parseurs et documenter la version supportée.
- Dépendances XML : limiter les entités externes (sécurité XML).

---

## LOT-16 — Scoring de risque v2 et SLA

- **Priorité :** P0
- **Effort :** 6 j
- **Dépendances :** LOT-04
- **Invariants concernés :** I4, I10

### Objectif
Séparer la confiance de détection de la priorité métier, et introduire des engagements de délai de remédiation.

### Périmètre fonctionnel
- `confidence_score` inchangé : fiabilité de la détection.
- Nouveau `risk_score` de 0 à 100, accompagné de `risk_band` et `risk_factors`.
- Facteurs : gravité, CVSS, EPSS, KEV, criticité de l'actif, exposition, authentification requise, sensibilité des données.
- SLA configurables par gravité : échéance, statut `ok`, `at_risk`, `breached`.
- Affichage dans la CLI, la GUI et le rapport.
- Modèle de risque versionné (`risk_model_version`).

### Conception technique
- Créer `src/tscan_core/risk/model.py` avec une fonction pure et documentée.
- Stocker le détail des facteurs en JSON pour l'explicabilité.
- Calcul à l'import, au scan, à la génération de rapport et à la demande.
- Aucun impact sur les statuts.

### Critères d'acceptation
- Un même constat produit le même score à données égales.
- Le détail du calcul est consultable.
- Modifier un paramètre de SLA ne modifie pas le score de confiance.
- Le rapport explique la priorité.

### Tests
- Déterminisme.
- Sensibilité de chaque facteur.
- Cas limites : CVE absente, EPSS absent, actif non classé.
- Calcul des échéances et des dépassements.

### Risques et contraintes
- Éviter la « boîte noire » : documenter la formule et exposer les facteurs.
- Ne pas confondre priorité et certitude : message explicite dans l'interface.

---

## LOT-17 — Internationalisation FR/EN

- **Priorité :** P2
- **Effort :** 6 j
- **Dépendances :** aucune
- **Invariants concernés :** I1, I10

### Objectif
Rendre la CLI, la GUI et les rapports utilisables en français et en anglais, sans dupliquer les règles.

### Périmètre fonctionnel
- Détection de la langue et option `--lang`.
- Catalogues de traduction pour l'interface et les rapports.
- Traductions des titres, descriptions et recommandations des règles, séparées des YAML canoniques.
- Formats de date et de nombre localisés.

### Conception technique
- Module `src/tscan_core/i18n.py` basé sur gettext.
- GUI : traducteur Qt et fichiers de traduction.
- `rules/i18n/fr.yaml` et `rules/i18n/en.yaml` pour les libellés.
- Repli sur le français en cas de clé manquante.

### Critères d'acceptation
- Aucune chaîne d'interface codée en dur.
- Le rapport est intégralement traduit.
- Une clé manquante ne casse pas l'affichage.
- Les identifiants de règles restent stables.

### Tests
- Pseudo-locale.
- Couverture des clés.
- Rapport dans les deux langues.

### Risques et contraintes
- Charge de maintenance des traductions : externaliser et documenter.
- Les titres alignés sur ZAP doivent rester reconnaissables.

---

# Phase C — Version 1.0.0 : plateforme multi-utilisateurs

## LOT-18 — API REST, interface web et RBAC

- **Priorité :** P1
- **Effort :** 20 j
- **Dépendances :** LOT-11
- **Invariants concernés :** I2, I3, I4, I10

### Objectif
Passer d'une application mono-utilisateur à une plateforme centralisée accessible par plusieurs analystes.

### Périmètre fonctionnel
- API REST versionnée `/api/v1` : cibles, engagements, scans, constats, imports, rapports, statistiques, authentification.
- Authentification locale ou OAuth2, jetons JWT.
- Rôles : administrateur, analyste, lecteur.
- Interface web minimale rendue côté serveur, avec mises à jour partielles.
- Progression des scans en temps réel.
- Journal d'audit des actions.

### Conception technique
- Nouveau paquet `src/tscan_api/` avec FastAPI et schémas Pydantic.
- Réutilisation stricte de `tscan_core` : aucune logique métier dupliquée.
- SQLite par défaut, PostgreSQL en option via SQLAlchemy.
- Introduire Alembic pour les migrations versionnées.
- File de tâches locale pour les opérations longues.
- Interface web : Jinja2 et HTMX pour limiter la pile technique.

### Critères d'acceptation
- Parité fonctionnelle avec la CLI pour les opérations principales.
- Matrice de permissions testée pour chaque endpoint.
- Toute écriture de statut passe par `status.py::change_status`.
- Documentation OpenAPI accessible.
- Migration d'une base SQLite existante.

### Tests
- Client de test FastAPI.
- Matrice RBAC.
- Migration et retour arrière.
- Absence de fuite d'information entre rôles.

### Risques et contraintes
- Sécurité web de l'interface : XSS, CSRF, en-têtes de sécurité.
- Complexité opérationnelle : proposer un déploiement simple par défaut.
- Ne pas casser la CLI ni la GUI : elles restent des clients directs du cœur.

---

## LOT-19 — Scan distribué (workers)

- **Priorité :** P2
- **Effort :** 12 j
- **Dépendances :** LOT-18
- **Invariants concernés :** I2, I5, I10

### Objectif
Paralléliser les scans sur plusieurs cibles et rendre le service résilient aux interruptions.

### Périmètre fonctionnel
- Mode worker : `tscan worker --queue <file>`.
- File locale par défaut, Redis en option.
- Bail de tâche, battement de cœur, réessai, annulation, clé d'idempotence.
- Reprise après arrêt brutal sans doublon de constats.

### Conception technique
- Extraire la boucle d'orchestration dans un composant exécutable par un worker.
- Persister l'état des tâches et des étapes.
- Verrou par cible pour éviter les scans concurrents.

### Critères d'acceptation
- Deux workers traitent des cibles distinctes.
- Un worker arrêté voit sa tâche reprise.
- Aucun constat dupliqué.
- Annulation propre et journalisée.

### Tests
- Deux workers simulés.
- Perte de worker.
- Annulation.
- Idempotence.

### Risques et contraintes
- Complexité de distribution : conserver un mode mono-processus par défaut.
- Sécurité des communications inter-processus.

---

## LOT-20 — Intégrations ticketing et SIEM

- **Priorité :** P2
- **Effort :** 10 j
- **Dépendances :** LOT-18
- **Invariants concernés :** I2, I9, I10

### Objectif
Insérer Tscan dans le flux opérationnel du CERT : création de tickets, partage d'indicateurs, export vers un SIEM.

### Périmètre fonctionnel
- Connecteurs : Jira, TheHive, MISP, webhook générique, export STIX 2.1.
- Configuration de mapping par fichier YAML.
- Création idempotente avec identifiant externe conservé.
- Mode simulation (dry-run).
- Isolation des échecs : une intégration indisponible ne bloque pas le scan.

### Conception technique
- `src/tscan_core/integrations/` avec interface commune.
- Secrets par références.
- File de réessai et journal d'audit.

### Critères d'acceptation
- Un constat confirmé crée un ticket une seule fois.
- Une intégration en panne n'interrompt rien.
- Le dry-run affiche la charge utile sans envoi.
- Aucune donnée envoyée sans action explicite.

### Tests
- Serveurs simulés.
- Idempotence.
- Panne et réessai.
- Dry-run.

### Risques et contraintes
- Fuite de données vers un tiers : opt-in explicite et périmètre documenté.
- Versions d'API externes : isoler chaque connecteur.

---

## LOT-21 — Cartographie de conformité

- **Priorité :** P2
- **Effort :** 8 j
- **Dépendances :** LOT-16
- **Invariants concernés :** I1, I10

### Objectif
Relier chaque constat à des référentiels de conformité pour produire des rapports orientés audit.

### Périmètre fonctionnel
- Correspondances vers OWASP ASVS 4.0, ISO/IEC 27001:2022 (annexe A) et PCI DSS 4.0.
- Rapport de couverture et de lacunes.
- Références sources pour chaque correspondance.

### Conception technique
- Fichiers `knowledge/compliance/asvs.yaml`, `iso27001.yaml`, `pci_dss.yaml`.
- Schéma validé, versions des référentiels explicites.
- Aucune correspondance sans source vérifiable.

### Critères d'acceptation
- Chaque correspondance cite sa source.
- Le rapport de couverture est reproductible.
- Les référentiels sont versionnés.

### Tests
- Validation de schéma.
- Constats non mappés.
- Rapport de lacunes.

### Risques et contraintes
- Risque de surinterprétation normative : mentionner les limites et faire relire par un expert.

---

## LOT-22 — SDK de plugins de détection

- **Priorité :** P2
- **Effort :** 10 j
- **Dépendances :** LOT-09
- **Invariants concernés :** I1, I5, I10

### Objectif
Permettre à l'équipe d'ajouter des familles de détection sans modifier le cœur, tout en gardant le contrôle sur la sécurité.

### Périmètre fonctionnel
- Points d'entrée Python `tscan.detections`.
- Manifeste `plugin.yaml` : nom, version, version d'API, capacités, répertoire de règles.
- Chargement validé, contrôle de compatibilité, refus des plugins non conformes.
- Plugin d'exemple documenté.

### Conception technique
- Interface stable et versionnée avec la signature de détection existante.
- Capacités déclarées : accès au client HTTP uniquement, pas de sous-processus, pas d'écriture hors répertoire de travail.
- Isolation par import contrôlé et validation du manifeste.
- Aucun plugin activé par défaut.

### Critères d'acceptation
- Un plugin d'exemple détecte une route du laboratoire.
- Un plugin incompatible est refusé avec un message clair.
- Les règles d'un plugin suivent le même schéma que le pack noyau.
- Aucune exécution implicite.

### Tests
- Chargement, incompatibilité, manifeste invalide.
- Isolation des capacités.

### Risques et contraintes
- Un plugin est du code tiers : documenter le risque et proposer un mode signé.
- Maintenir la compatibilité de l'API sur plusieurs versions.

---

## LOT-23 — Détection OOB locale sûre

- **Priorité :** P3
- **Effort :** 10 j
- **Dépendances :** LOT-11
- **Invariants concernés :** I5, I10

### Objectif
Détecter les vulnérabilités à déclenchement aveugle (SSRF, XXE) sans aucun réseau sortant, via un collaborateur local.

### Périmètre fonctionnel
- Collaborateur HTTP et DNS sur boucle locale, port éphémère, jetons de corrélation.
- Activation explicite uniquement (`--oob local`).
- Familles concernées désactivées par défaut (ES-04).
- Nettoyage systématique des enregistrements.

### Conception technique
- Serveur local dédié, écoute strictement sur `127.0.0.1`.
- Association jeton vers constat et requête émettrice.
- Vérification automatisée de l'absence de trafic sortant.

### Critères d'acceptation
- Aucun paquet ne sort de la machine pendant le test.
- Le jeton reçu est corrélé à la bonne sonde.
- Les familles restent désactivées sans activation explicite.
- Nettoyage complet après scan.

### Tests
- Laboratoire avec redirection interne.
- Blocage réseau validé.
- Nettoyage.

### Risques et contraintes
- Frontière éthique : ne jamais transformer cet outil en plateforme d'exploitation.
- Documentation stricte du caractère opt-in et du périmètre.

---

## LOT-24 — Durcissement et distribution

- **Priorité :** P1
- **Effort :** 12 j
- **Dépendances :** LOT-18
- **Invariants concernés :** I2, I3, I10

### Objectif
Rendre le déploiement professionnel : secrets protégés, base chiffrée, mises à jour signées, conteneurisation et traçabilité renforcée.

### Périmètre fonctionnel
- Références de secrets via le keyring système ; aucun secret en clair.
- Chiffrement de la base en option (SQLCipher ou chiffrement applicatif des champs sensibles).
- Journal d'audit en chaîne de hachage.
- Mise à jour automatique avec manifeste signé.
- Image Docker et fichier Compose.
- SBOM CycloneDX et vérification des dépendances.
- Construction reproductible et vérification de signature des exécutables.

### Conception technique
- Couche de configuration des secrets commune à la CLI, la GUI et l'API.
- Migration chiffrée avec sauvegarde et restauration documentées.
- Documentation de modèle de menace.

### Critères d'acceptation
- Aucun secret dans les logs, la base ou les rapports.
- Une base chiffrée ne s'ouvre pas sans la clé.
- Une mise à jour non signée est refusée.
- Déploiement Docker documenté et testé.

### Tests
- Non-fuite de secrets.
- Ouverture avec clé correcte et incorrecte.
- Signature de mise à jour.
- Démarrage du conteneur.

### Risques et contraintes
- Complexité pour l'utilisateur : chiffrement optionnel et guidé.
- Ne pas dégrader le mode hors-ligne.

---

# Phase D — Qualité et industrialisation (transverse)

## LOT-25 — Couverture, mutation et tests GUI de bout en bout

- **Priorité :** P1
- **Effort :** 8 j
- **Dépendances :** aucune
- **Invariants concernés :** garantit I1 à I10

### Objectif
Mesurer objectivement la qualité et automatiser les parcours GUI jusqu'ici manuels.

### Périmètre fonctionnel
- Mesure de couverture avec seuils par paquet.
- Tests de mutation sur le cœur (corrélation, scoring, statuts).
- Tests GUI de bout en bout pour UC1 à UC5 avec `pytest-qt`.
- Détection des tests instables.

### Conception technique
- Configuration `pytest-cov` et seuils dans la CI.
- Mutation testing ciblé sur `tscan_core`.
- Environnement Qt offscreen dans la CI.

### Critères d'acceptation
- Seuils de couverture appliqués en CI.
- Les parcours UC1 à UC5 sont automatisés.
- Aucun test instable toléré sur la branche principale.

### Tests
- Le pipeline lui-même.

### Risques et contraintes
- Temps d'exécution : paralléliser et limiter le périmètre de mutation.

---

## LOT-26 — Fuzzing des parseurs et reprise de scan

- **Priorité :** P2
- **Effort :** 6 j
- **Dépendances :** LOT-15
- **Invariants concernés :** I5, I9, I10

### Objectif
Fiabiliser l'import face à des fichiers corrompus et rendre les scans longs reprenables.

### Périmètre fonctionnel
- Tests par génération (Hypothesis) sur tous les parseurs d'import.
- Fuzzing optionnel avec Atheris.
- Points de reprise de scan et reprise après interruption.
- Concurrence bornée et mesures de performance.

### Conception technique
- Contrats de parseur : aucune exception non contrôlée.
- Sauvegarde périodique de l'état de scan et des étapes accomplies.
- Budget de performance documenté.

### Critères d'acceptation
- Aucun fichier malformé ne provoque de plantage.
- Un scan interrompu reprend sans refaire toutes les requêtes.
- Les budgets de performance sont respectés.

### Tests
- Corpus muté.
- Interruption et reprise.
- Mesures de performance.

### Risques et contraintes
- Le fuzzing peut révéler des problèmes de sécurité dans les dépendances : traiter séparément.

---

## LOT-27 — Documentation, ADR et cohérence

- **Priorité :** P1
- **Effort :** 5 j
- **Dépendances :** aucune
- **Invariants concernés :** I1, I10

### Objectif
Maintenir une documentation fiable et alignée sur le code, et tracer les décisions d'architecture.

### Périmètre fonctionnel
- Guides : écriture de règles, plugins, déploiement, API, contribution.
- Décisions d'architecture (ADR) pour les choix structurants.
- Automatisation du changelog.
- Test de cohérence documentaire : compteurs de règles, modules, tests, liens.
- Correction des écarts actuels : `rules/README.md` obsolète, mention de 54 règles au lieu de 55, `weak_hash.yaml` incohérent.

### Conception technique
- Script de vérification générant les compteurs depuis le code.
- Vérification des liens dans la CI.
- Modèle d'ADR versionné dans `docs/adr/`.

### Critères d'acceptation
- Les compteurs documentaires sont générés automatiquement.
- Les liens internes sont valides.
- Chaque décision structurante possède un ADR.
- Le README décrit l'état réel du dépôt.

### Tests
- Script de cohérence exécuté en CI.
- Vérification des liens.

### Risques et contraintes
- Documentation vivante : la génération automatique évite la dérive.

---

## 6. Jalons et séquencement proposé

### Jalon M1 — Tscan 0.2.0 « Suivi et diffusion » (6 à 8 semaines)
Ordre recommandé :

1. LOT-08 (CI, immédiat)
2. LOT-01 (PDF), LOT-02 (SARIF)
3. LOT-03 (diff), LOT-05 (statistiques FP)
4. LOT-04 (EPSS/KEV) après LOT-16 ou en préparation
5. LOT-07 (sentinelle), LOT-09 (packs), LOT-06 (preuves)

**Valeur démontrée :** rapports professionnels, export standard, suivi dans le temps, preuve de la démarche anti-faux-positifs.

### Jalon M2 — Tscan 0.3.0 « Opérationnel » (8 à 10 semaines)

1. LOT-11 (engagements), LOT-10 (authentification)
2. LOT-13 (corrélation scan actif), LOT-14 (corroboration inversée)
3. LOT-16 (risque et SLA)
4. LOT-12 (planification et notifications)
5. LOT-15 (importeurs), LOT-17 (i18n)

**Valeur démontrée :** scans authentifiés, périmètre traçable, surveillance récurrente, priorisation métier.

### Jalon M3 — Tscan 1.0.0 « Plateforme » (14 à 18 semaines)

1. LOT-18 (API et RBAC), LOT-24 (durcissement)
2. LOT-19 (workers), LOT-20 (intégrations)
3. LOT-21 (conformité), LOT-22 (plugins), LOT-23 (OOB)

**Valeur démontrée :** usage multi-analystes, intégration CERT/SIEM, extensibilité maîtrisée.

### Continu
LOT-25, LOT-26 et LOT-27 sont menés en continu, avec des points de contrôle à chaque jalon.

---

## 7. Risques transverses

| Risque | Impact | Mitigation |
|---|---|---|
| Dérive vers l'exploitation offensive | Éthique et légal | Non-destructivité stricte, ES-04, refus des familles destructives, revue de sécurité par lot |
| Fuite de secrets (authentification, notifications) | Critique | Références de secrets, keyring, masquage, tests dédiés |
| Migration de base sur données réelles | Perte de données | Sauvegarde automatique, migrations additives, retour arrière testé, Alembic en phase C |
| Complexité croissante de la configuration | Adoption | Valeurs par défaut sûres, mode mono-utilisateur, documentation progressive |
| Dépendances externes instables (EPSS, NVD, KEV) | Fonctionnalité dégradée | Cache, sentinelle, mode hors-ligne, messages explicites |
| Performance des scans volumineux | Expérience utilisateur | Bornes, reprise, concurrence limitée, budgets mesurés |
| Faux positifs introduits par les nouvelles détections | Crédibilité | Sentinelle, tests de laboratoire, abstention documentée, revue avant activation |
| Sécurité de l'interface web (phase C) | Compromission | Revue de sécurité, en-têtes, CSRF, tests d'autorisation |
| Conformité et données personnelles | Juridique | Politique de rétention, purge, documentation RGPD |
| Écart documentation/code | Confiance | LOT-27, génération automatique des compteurs |

---

## 8. Ce que la feuille de route exclut volontairement

- Exploitation active de vulnérabilités, élévation de privilèges, exfiltration.
- Force brute, pulvérisation de mots de passe, déni de service.
- Contournement de WAF, de CAPTCHA ou de MFA.
- Scan hors périmètre ou sans autorisation.
- Confirmation ou classification automatique en faux positif par le moteur.
- Ajustement automatique des scores à partir des verdicts d'analyste.
- Envoi de données à un service externe ou à un modèle d'IA sans action explicite et sans opt-in.

---

## 9. Backlog d'idées non planifiées

Ces idées ne sont pas engagées. Elles peuvent alimenter de futurs lots après arbitrage.

### Détection et analyse
- Analyse dédiée des API REST et GraphQL (schémas OpenAPI, introspection contrôlée).
- Analyse des jetons JWT (algorithmes faibles, absence d'expiration, signature non vérifiée).
- Détection de secrets exposés dans les réponses et les fichiers statiques.
- Analyse de la sécurité DNS : SPF, DKIM, DMARC, CAA.
- Surveillance de l'expiration des certificats TLS.
- Découverte de contenu et de paramètres avec listes de mots, sous contrôle de la sentinelle.
- Test HTTP/2 et WebSocket.
- Corrélation avec un inventaire d'actifs (CMDB) pour la criticité.
- Vérification de remédiation : re-scan automatique et proposition de clôture après confirmation analyste.
- Détection de limitation de débit et de comportements anti-bot, restituée comme observation.
- Analyse comparative des captures d'écran entre deux scans.

### Produit et exploitation
- Tableau de bord de tendances (constats par gravité, SLA, taux de FP) avec séries temporelles.
- Export Word et modèles de rapport personnalisables.
- Gestion de campagnes d'audit et de lots de cibles.
- Notifications mobiles.
- Mode multi-tenant pour plusieurs clients de l'ANTIC.
- Synchronisation bidirectionnelle avec un SIEM.
- Assistant de triage local, explicable, sans envoi de données.
- Benchmark reproductible face à ZAP et Nuclei sur un corpus étiqueté.
- Publication des règles en paquet indépendant avec dépôt dédié.
- Documentation interactive de l'API.

---

## 10. Indicateurs de succès

| Indicateur | Cible |
|---|---|
| Taux de couverture des tests du cœur | supérieur à 80 % |
| Nombre de formats d'import supportés | 8 |
| Temps de génération d'un rapport de 500 constats | moins de 10 s |
| Taux de faux positifs sur le corpus de laboratoire | en baisse à chaque jalon |
| Nombre de parcours GUI automatisés | 5 (UC1 à UC5) |
| Délai de détection d'une régression | immédiat en CI |
| Temps de mise en route d'un nouvel analyste | moins d'une heure avec le manuel |
| Nombre de règles documentées et traçables | 100 % |

---

*Fin du document.*
