# Changelog

Toutes les modifications notables de **Tscan**.

Format inspiré de [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/),
versionnement sémantique. Les entrées sont regroupées par jalon de stage :
chaque item est traçable dans l'historique Git (`git log --oneline`).

Version courante : **0.3.0** — Phases A (0.2.0), B (0.3.0) et D livrées.

---

## [Unreleased]

## [0.3.0] - 2026-12-09

### Ajouté — AJAX Spider & Scan actif avancé
- **Étape A1 (`src/tscan_core/scan/config.py`, `src/tscan_core/scan/ajax_spider.py`)** : options `ajax_spider`, `ajax_max_pages`, `ajax_timeout_ms` dans `ScanConfig` et moteur Playwright headless GET-only avec respect de `ScopePolicy`, `ScanInterrupt` et repli gracieux hors-ligne (`tests/test_ajax_spider.py`).
- **Étape A2 (`src/tscan_core/scan/orchestrator.py`)** : intégration de `run_ajax_spider` après le crawl statique, fusion dédupliquée des URLs SPA/XHR dans `pages`, journalisation dans `recon_observations["ajax_spider"]` et point de reprise `checkpoint` (`tests/test_ajax_spider.py`).
- **Étape A3 (`src/tscan_cli/main.py`, `src/tscan_gui/workbench.py`, `src/tscan_gui/dialogs.py`, `src/tscan_gui/main.py`)** : options CLI `--ajax-spider` / `--ajax-max-pages` et cases à cocher GUI dans *Scan actif rapide* et *Options avancées* (`tests/test_gui_zap_workbench.py`).
- **Étape B1 (`src/tscan_core/scan/config.py`, `src/tscan_core/scan/orchestrator.py`)** : garde-fous ES-01 / ES-03 pour `safe_mode=False` (`unsafe_confirmed=True` et `authorized=True` requis), `ScopePolicy` strict imposé par défaut, traçage dans `Scan.safe_mode` et `recon_observations["unsafe_mode"]` (`tests/test_unsafe_scan_guardrails.py`).
- **Étape B2 (`src/tscan_core/scan/detections/unsafe_forms.py`, `src/tscan_core/scan/detections/__init__.py`)** : sondes actives non-GET (`POST` formulaires pour CSRF actif / XSS / SQLi error-based et sondes `PUT`/`DELETE`) exécutées uniquement si `safe_mode=False` et `unsafe_confirmed=True`, sous contrôle `ScopePolicy` et journalisées dans `RequestHistory` (`tests/test_unsafe_scan_probes.py`).
- **Étape B3 (`src/tscan_cli/main.py`, `src/tscan_gui/workbench.py`, `src/tscan_gui/dialogs.py`, `src/tscan_gui/main.py`, `src/tscan_core/reporting/`)** : options CLI `--unsafe` + `--confirm-unsafe`, cases à cocher GUI avec double confirmation ES-03, et bandeau d'avertissement ES-03 dans les rapports HTML/Markdown (`tests/test_gui_zap_workbench.py`, `tests/test_unsafe_scan_guardrails.py`).
- **Étape C1 (Recette & Packaging 0.3.0)** : 499 tests `pytest` verts, `ruff` propre, `check_docs_consistency.py` OK, 5/5 mutants tués (`mutation_check.py`), exécutables `dist/tscan.exe` et `dist/tscan-gui.exe` recompilés.

### Amélioré — Interface graphique inspirée d'OWASP ZAP (`tscan_gui`)
- **Disposition 3 zones (`src/tscan_gui/main.py`, `src/tscan_gui/workbench.py`, `src/tscan_gui/theme.py`, `src/tscan_gui/viewmodel.py`)** :
  - barre de menus complète (*Fichier*, *Analyser*, *Rapport*, *Vue*) + barre d'outils ;
  - panneau gauche **Sites** (`SitesTreePanel`) regroupant cibles et scans avec filtrage au clic ;
  - panneau haut droite à onglets **Démarrage rapide** (`QuickStartPanel` : accueil par cartes + formulaire *Automated Scan* inline avec garde-fou ES-01), **Requête** et **Réponse** (`RequestResponsePanel`) ;
  - panneau bas à onglets **Alertes** (double vue *Tableau* + *Arbre ZAP* `AlertsTreePanel` avec drapeaux de gravité + fiche détail), **Historique des requêtes** et **Progression** ;
  - barre d'état avec compteurs et drapeaux de gravité en direct (`tests/test_gui_zap_workbench.py`).

### Ajouté — Phase D : LOT-26 (Fuzzing des parseurs et reprise de scan)
- **Fuzzing Hypothesis des parseurs (`tests/test_importers_fuzz_hypothesis.py`, `importers/service.py`)** : tests par génération sur les 8 formats d'import et `--format auto` (octets arbitraires + mutations structurelles JSON/XML) garantissant l'absence d'exception non contrôlée (`ValueError` explicite).
- **Points de reprise et reprise après interruption (`scan/checkpoint.py`, `scan/orchestrator.py`)** : sauvegarde de l'avancement par étape (`recon`, `crawl`, `checks`, `active_detections`, `confirm`, `done`) dans `recon_json['checkpoint']` et reprise ciblée via `resume_scan_id` sans re-crawler le site (`tests/test_scan_checkpoint_resume.py`).

### Ajouté — Phase D : LOT-25 (Couverture, mutation et E2E GUI)
- **Tests GUI de bout en bout UC1–UC5 (`tests/test_gui_e2e_uc1_uc5.py`)** : automatisation headless (`pytest-qt` + `QT_QPA_PLATFORM=offscreen`) des 5 parcours utilisateur (liste/filtres/détail, correction I3, import/corrélation, scan actif sur labo, rapport HTML).
- **Tests de mutation ciblés (`scripts/mutation_check.py`)** : 5 mutants critiques sur `status.py`, `correlation/scoring.py` et `risk/model.py` (5/5 tués).
- **Couverture CI (`pyproject.toml`, `.github/workflows/ci.yml`)** : activation de `pytest-cov` avec seuil `--cov-fail-under=60` et exécution de `mutation_check.py`.

### Ajouté — Phase D : LOT-27 (Documentation, ADR et cohérence 0.3.0)
- **Alignement de version `0.3.0`** : `tscan version` (`importlib.metadata`), `version_info.txt` et `installer/tscan.iss`.
- **Architecture Decision Records (`docs/adr/`)** : index, modèle `0000-template.md` et ADR 0001 à 0003.
- **Contrôle automatique de cohérence (`scripts/check_docs_consistency.py`, `tests/test_docs_consistency.py`)** : génération/vérification des compteurs dans `README.md`, validation des liens internes et des versions, intégré à `.github/workflows/ci.yml`.

### Ajouté — Renforcement anti-faux-positifs (Étape 3)
- **Mémoire inter-scans des faux positifs (`correlation/fp_memory.py`, `correlation/service.py`, `orchestrator.py`)** : pré-étiquetage en `POTENTIAL_FALSE_POSITIVE` (`review_priority="low"`, invariant I4) des constats récurrents déjà classés `FALSE_POSITIVE` par un analyste sur la même cible.
- **Benchmark étiqueté Précision/Rappel (`tests/test_anti_fp_boost_step3.py`)** : validation sur 5 pièges anti-FP et 2 vulnérabilités réelles (Précision 100 %, Rappel 100 %, 0 faux positif).

### Ajouté — Renforcement anti-faux-positifs (Étape 2)
- **Similarité structurelle DOM (`checks.py`)** : normalisation des jetons dynamiques (UUID, timestamps, hex) et comparaison du squelette DOM via `BeautifulSoup` / `SequenceMatcher` pour les soft-404 dynamiques.
- **Contexte DOM XSS (`xss.py`)** : `has_executable_xss_reflection` écarte les réflexions confinées à `<textarea>`, `<title>`, `<style>` ou au texte brut échappé.
- **Filtrage contextuel technologique (`tech_gating.py`, `orchestrator.py`)** : repérage non destructif (`POTENTIAL_FALSE_POSITIVE`, `review_priority="low"`) des constats contredits par la pile détectée (`tests/test_anti_fp_boost_step2.py`).

### Ajouté — Renforcement anti-faux-positifs (Étape 1)
- **Consommation `waf_pages` (`checks.py`, `sentinel.py`)** : détection des pages de challenge/blocage WAF (`cf-mitigated`, marqueurs URL/corps de `knowledge/fp_signatures.yaml`) pour éviter les faux positifs d'exposition et de sondes actives.
- **Contrôle `Content-Type` / `Content-Disposition` XSS (`xss.py`)** : abstention documentée si la réflexion est servie en `application/json`, `text/plain` ou `attachment`.
- **Sentinelle multi-préfixes (`sentinel.py`)** : calibration sectorielle par préfixe de premier niveau (`/api`, `/app`, etc.) en plus de la racine (`tests/test_anti_fp_boost_step1.py`).

### Ajouté — Lots Phase A de la feuille de route (03/12/2026)

- **LOT-08 — CI GitHub Actions** : workflow `.github/workflows/ci.yml` (matrice Windows/Ubuntu × Python 3.11/3.12/3.13, `ruff`, `pytest` en mode `QT_QPA_PLATFORM=offscreen`, `pip-audit`, `build`, artefacts et badge dans `README.md`).
- **LOT-01 — Export PDF** : nouveau module `src/tscan_core/reporting/render_pdf.py` (rendu autonome via `PySide6.QtGui.QPdfWriter`, page de garde, table des matières, résumé, détail, annexe méthodologique, sans ressource réseau externe), intégré dans `tscan report --format pdf` et `ReportDialog`/`report_task` de la GUI (`tests/test_report_pdf.py`).
- **LOT-02 — Export SARIF 2.1.0** : nouveau module `src/tscan_core/reporting/sarif.py` (`build_sarif` / `render_sarif`, un `run` par cible, mapping gravité/statut, encodage URI, règles YAML dans `tool.driver.rules`), intégré dans `tscan report --format sarif` et la GUI (`tests/test_report_sarif.py`).
- **LOT-03 — Diff de scans** : empreinte SHA-256 versionnée sur `Finding` (`fingerprint`, `fingerprint_version`, migration additive + index dans `db.py`), module lecture seule `src/tscan_core/history/diff.py`, commandes `tscan diff` et `tscan db reindex-fingerprints`, section d'évolution dans les rapports, vue `DiffDialog` dans la GUI (`tests/test_diff.py`, `tests/test_gui_diff_stats.py`).
- **LOT-05 — Statistiques de faux positifs par règle** : agrégation en lecture seule dans `src/tscan_core/history/stats.py` (`compute_fp_stats`, intervalle de Wilson optionnel, sans dilution par les constats non revus ni modification de score), commande `tscan stats`, vue `StatsDialog` dans la GUI et annexe statistique dans les rapports HTML/Markdown (`tests/test_stats.py`, `tests/test_gui_diff_stats.py`).
- **LOT-06 — Preuves enrichies (HAR 1.2 & captures optionnelles)** : module `src/tscan_core/evidence/` (`build_har`, `export_finding_evidence`, `prune_evidence`, `capture_screenshot` opt-in via `[capture]` Playwright avec dégradation gracieuse), masquage des en-têtes/paramètres sensibles (`[REDACTED]`), manifeste `manifest.json`, commandes `tscan evidence export|prune`, mention de politique dans les rapports (`tests/test_evidence_export.py`).
- **LOT-04 — EPSS et KEV dans l'évaluation du risque** : table `epss_entries`, client `src/tscan_core/knowledge_base/epss_client.py` (garde-fous ES-11), cache avec sentinelle et TTL 24 h, `compute_risk_score` distinct de `confidence_score`, commande `tscan update-epss`, enrichissement `lookup-cve` et rapports HTML/Markdown/SARIF hors-ligne (`tests/test_epss.py`).
- **LOT-07 — Sentinelle anti soft-404 étendue** : contrôle négatif étendu à `ssti.py`, `cmd_injection.py` et `path_traversal.py` avec trace dans `observations["anti_fp"]` et rattachement aux règles dans `_FAMILY_RULE_IDS` (`tests/test_sentinel_extended.py`).
- **LOT-09 — Packs de règles versionnés et signés** : manifeste `rules/manifest.yaml`, schéma `RULE_SCHEMA_VERSION = "1.0"`, module `src/tscan_core/rule_engine/packs.py` (SHA-256, vérification Ed25519 RFC 8032 sans dépendance externe, détection de doublons), commandes `tscan rules list|verify|install` (`tests/test_rule_packs.py`).
- **LOT-11 — Cibles, périmètres et engagements** : tables `targets`, `engagements`, `scope_rules` et `Scan.engagement_id` / `Scan.target_id`, module `src/tscan_core/scan/scope.py` (`ScopePolicy`, normalisation punycode/IDN, contrôle avant requête et après redirection dans `recon/client.py`, audit dans `recon_json`), commandes `tscan target add|list|show|remove`, `tscan engagement add|list|show|remove` et `tscan scan --engagement` (`tests/test_scope.py`).
- **LOT-10 — Scan authentifié** : table `auth_profiles` et `Scan.auth_profile_id`, module `src/tscan_core/scan/auth.py` (`AuthSessionManager` pour `form`, `basic`, `bearer`, `cookie`, `headers`, résolution `env:`/`keyring:` sans secret en clair en base, renouvellement automatique sur expiration, masquage dans `RequestHistory`), intégration `ScanConfig`/`orchestrator.py`, commandes `tscan auth add|list|test|remove` et `tscan scan --auth`, sélecteur dans `ScanDialog` (`tests/test_auth_scan.py`).
- **LOT-13 — Corrélation des résultats du scan actif** : colonne `Finding.corroborated_sources_json`, fusion par empreinte (`fingerprint`) ou catégorie + emplacement dans `correlation/matcher.py`, mise à jour idempotente des constats `tscan_engine` éligibles (bonus plafonné à 0,85, jamais `confirmed`, priorité explicite des sources) dans `correlation/service.py`, exposition dans les rapports (`tests/test_correlation_active.py`).
- **LOT-16 — Scoring de risque v2 et SLA** : module `src/tscan_core/risk/model.py` (`RISK_MODEL_VERSION = "2.0"`, `compute_risk_v2`, `compute_sla_status` avec états `ok`/`at_risk`/`breached`/`closed`), séparation stricte entre `confidence_score` et `risk_score` (0-100, `risk_band`, `risk_factors`), intégration dans `reporting` et `tscan show` (`tests/test_risk_v2.py`).
- **LOT-14 — Corroboration inversée** : `CorroborationStatus` (`reproduced`, `not_reproduced`, `contradicted`, `error`, `skipped`), indicateur `review_priority` et historique `corroboration_history_json` sur `Finding` (migration additive dans `db.py`), `targeted_reobserve_detail` dans `importers/reobserve_service.py` (seule une contradiction 404/410 pose `potential_false_positive`), filtre `--priority-review` dans la CLI, case « À revoir en priorité » dans la GUI et distinction dans les rapports (`tests/test_corroboration_inverted.py`).
- **LOT-12 — Planification et notifications** : modèles `Schedule`, `NotificationRule` et `NotificationDelivery`, module `src/tscan_core/notifications/` (canaux `webhook`, `slack`, `teams`, `smtp` avec références de secrets, file locale, déduplication et repli exponentiel), planificateur `src/tscan_core/scan/scheduler.py` (verrou par cible, alerte sur nouveautés via diff LOT-03, mode démon), commandes `tscan schedule` et `tscan notify` (`tests/test_schedule_notifications.py`).
- **LOT-15 — Importeurs supplémentaires** : parseurs XML sécurisés sans XXE (`xml_safe.py`, `burp.py`, `acunetix.py`), `sarif_import.py`, `defectdojo.py` (fichier + API optionnelle), détection automatique `--format auto` (`detect_import_format` dans `importers/service.py`) (`tests/test_importers_extra.py`).
- **LOT-17 — Internationalisation FR/EN** : module `src/tscan_core/i18n.py` (gettext, `t()`, pseudo-locale, formatage date/nombre, `TscanQtTranslator`), catalogues de règles `rules/i18n/fr.yaml` et `en.yaml`, option `--lang` en CLI et rapports localisés (`tests/test_i18n.py`).
- **Correctifs moteur & rapports** : correction `UnboundLocalError` dans `ssrf.py` et exclusion des statuts `false_positive` / `potential_false_positive` des compteurs de gravité dans `reporting/__init__.py::_counters`.
- **Dépendances (ES-12)** : mise à jour de `brotli`, `certifi`, `filelock`, `msgpack`, `pillow`, `setuptools`, `soupsieve` (`pip-audit` propre) et plancher `brotli>=1.2.1` dans `pyproject.toml`.
- **Correctif re-vérification (`confirmation.py`)** : `open_redirect` re-vérifié sans suivi de redirections externes (`follow_redirects=False`) et ajout des familles passives dans `_CODE_RUNNERS` (`tests/test_s11_scenarios.py` rétabli au vert).

### Ajouté — Règle « other » pour les avis d'observation importés (29/10/2026)

Les avis passifs ZAP 10111/10112 (« Authentication Request Identified »,
« Session Management Response Identified »), rattachés à la catégorie `other`
a l'import, n'avaient aucune règle : le scoring leur appliquait le score de
base prudent 0,30 plus la pénalité `other` (−0,15), soit 0,15 — sous le seuil
du passage automatique en `Probable` (0,55) — et le constat restait bloqué en
`unvalidated` à chaque corrélation.

- **Nouvelle règle `rules/info_alerts.yaml`** (`RULE-INFO-ALERT-001`,
  catégorie `other`) : seule règle de la catégorie, score de base **0,75**
  dimensionné pour franchir le seuil malgré la pénalité pré-filtre de −0,15
  (score final 0,60 ≥ 0,55) → le constat importé passe automatiquement en
  `Probable` à la corrélation suivante. L'avis reste une trace d'observation
  (pas une vulnérabilité) : recommandation orientée revue d'authentification.- **Portée étendue en règle générique (1.1.0)** : `RULE-INFO-ALERT-001`
  est désormais la règle fourre-tout de la catégorie `other` — tout constat
  importé non rattachable à une famille de menace (avis ZAP 10111/10112 ou
  alerte exotique d'un scanner) est scoré avec elle (le moteur résout la
  règle par catégorie ; les mots-clés ne servent qu'à départager le jour où
  la catégorie porterait plusieurs règles). Vérifié : une alerte entièrement
  nouvelle en `other` reçoit 0,60 → `Probable`.
- **Comptes ajustés** : 55 règles ; `tests/test_rule_engine.py`
  (3 assertions + catégories attendues), README, `docs/architecture.md`,
  `docs/guide_utilisateur.md`.
- **Périmètre** : les autres causes de `unvalidated` constatées au diagnostic
  (base_score des règles de parité ZAP sous 0,55…) sont inchangées et
  traitées séparément.

### Corrigé — Pré-filtrage : la catégorie `information_disclosure` est reconnue (29/10/2026)

`correlation/prefilter.py` ne reconnaissait que les six familles du MVP :
tout constat importé en catégories « information_disclosure » était pénalisé
(−0,10) bien que 17 règles YAML portent cette catégorie et que les parseurs
d'import produisent celle-ci. Oubli de mise à jour du pré-filtrage quand les
familles complémentaires sont arrivées.

- **Effet mesuré** sur la base réelle : les constats importés ZAP de cette
  catégorie n'ont plus la pénalité (#13 : 0,30 → 0,40 ; #15 : 0,40 → 0,50 ;
  #22 : 0,30 → 0,50) — ils restent sous le seuil 0,55 en raison du
  `base_score` des règles elles-mêmes (0,40/0,50) : reste à recalibrer.
- Tests pré-filtrage inchangés ( aucun test n'utilisait cette catégorie
  comme pénalisée) ; suite complète verte, ruff propre.


**Tests** : suite complète verte ; simulation du scoring sur les 2 constats
reaux de la base (catégorie `other`) → 0,60 `Probable`.

### Corrigé — Réduction du bruit de détection (14/10/2026)

Audit du bruit du scan actif : sur une cible saine, 15 constats étaient tous des
faux positifs d'en-têtes « absent ». Deux causes racines corrigées :

- **Sondes de chemins analysées comme des pages** : la table `pages` mêlait les
  pages réellement servies et les sondes de chemins (BAC `path_status`) qui
  répondent 403/404. Les modules d'analyse passive (en-têtes, CSP,
  Permissions-Policy, parité ZAP, SRI, timestamps, `modern-web-app`) itèrent
  désormais `served_pages` (statut 2xx uniquement, cf.
  `scan/detections/page_scope.py`) : plus de constat « en-tête absent » sur une
  page d'erreur issue d'une sonde interne.
- **Doublons d'en-têtes** : `RULE-MISCONFIG-001` (déclaratif, racine) et les
  familles dédiées (`RULE-*-NOTSET`, par page, rejouables) signalaient le même
  en-tête. `superseded_headers` (`scan/checks.py`) retire le check déclaratif
  quand la famille dédiée est active : un seul constat par en-tête.

**Effet mesuré** : cible saine → 15 faux positifs → **2 constats** (tous deux
légitimes) ; scénario B sur le labo → 46 → **33 constats** (MISCONFIG-001 : 6 → 1).

**Tests** : `tests/test_noise_reduction.py` (9 tests : filtre `served_pages`,
dé-duplication, intégration orchestrateur) ; `test_s11_scenarios.py` recalibré
(46 → 33). Suite complète : **387 tests verts**, `ruff` propre.

---

## [0.1.0] — 2026-10-02

Version complète du MVP : import multi-formats, corrélation, scan actif,
scoring explicable, ré-observation anti-faux-positifs, reporting et application
desktop, avec exécutable Windows et installeur.

**État vérifié au 14/10/2026** : 387 tests pytest verts, `ruff`
propre sur `src/` et `tests/`, 54 règles YAML, 31 modules de détection.

### Ajouté — Socle (semaines 3 à 6)

- Squelette du projet, environnement virtuel, outillage `ruff`/`pytest` (`631553c`).
- Bloc import et modèle pivot : lecture des rapports externes, normalisation en
  constats dénormalisés, agrégation par vulnérabilité (`73e4c7e`).
- Corrélation, validation, scoring et moteur de règles : chargement déclaratif
  des règles YAML, résolution de règles, scoring explicable (`f4e4742`).
- Base de données, migrations et modèle de traçabilité (auteur, horodatage,
  raison de chaque changement de statut).

### Ajouté — Détection (semaines 7 à 11)

- Scan actif : reconnaissance, crawl borné, TLS, 31 familles de détection non
  destructives, historique des requêtes temps réel (`72c6f70`).
- Import multi-formats : Nuclei, ZAP, Nessus, OpenVAS.
- Corroboration avec OWASP ZAP : règles passives aux titres ZAP exacts.
- Reporting HTML et Markdown : résumé chiffré, preuves, explications de score,
  recommandations sourcées OWASP/CWE (`72c6f70`).
- Application desktop PySide6 : liste filtrable, détail, correction manuelle,
  import, scan, corrélation, rapport, panneaux « Progression » et « History ».

### Ajouté — Empaquetage (28/09/2026)

- Deux exécutables Windows one-file : `tscan.exe` (CLI) et `tscan-gui.exe`
  (desktop), règles et connaissances embarquées (`9b746d5`).
- Script d'installation Inno Setup : installation par utilisateur sans
  élévation, raccourcis, PATH, désinstalleur, interface française.
- Icône et métadonnées de version Windows.

### Repackaging (13/10/2026)

Les livrables Windows ont été reconstruits pour embarquer les modifications
récentes (habillage graphique clair/sombre de la GUI du 08/10, pastilles
corrigées sur fond sombre — retour du 09/10, regroupement des instances par
vulnérabilité, retrait d'un import inutilisé dans `widgets.py`) :

- Exécutables reconstruits (PyInstaller 6.22.3, `--clean --noconfirm`) :
  `dist/tscan.exe` (27,0 Mo) et `dist/tscan-gui.exe` (67,4 Mo).
- Recette re-vérifiée sur le bundle : `version`, `--help`, puis, dans un
  répertoire `USERPROFILE` isolé (technique des scripts de démonstration,
  la vraie base `~/.tscan/tscan.db` n'est jamais touchée), `init-db` →
  import Nuclei réel (3 constats) → corrélation (règles du bundle chargées)
  → `list` corrects ; `tscan-gui.exe` démarre (offscreen) et se ferme
  proprement.
- Installeur recompilé (`ISCC.exe installer/tscan.iss`) :
  `installer/Output/tscan-0.1.0-setup.exe` (95,5 Mo).

### Ajouté — Démarche anti-faux-positifs (semaine 12, P1→P7)

- Verdict sur la destination des redirections (RF-20) : un `302 /wp-admin/`
  vers une page de connexion n'est plus lu comme un panneau exposé (`f6ff426`).
- Signatures de faux positifs déclaratives (`knowledge/fp_signatures.yaml`).
- **Analyse différentielle SQLi** : un marqueur d'erreur n'est concluant que
  s'il disparaît avec la charge de rupture corrigée (`f5b197e`).
- **Baseline XSS** : un nonce aussi reflété par la requête normale n'est pas un
  signal (`f5b197e`).
- **Sentinelle anti soft-404 généralisée** aux injections SQL/XSS, fichiers
  sensibles et listing de répertoire : une réponse indiscernable du bruit de
  fond ne produit plus de constat (`f5b197e`).
- **Sondes écartées exposées (14/10/2026)** : chaque sonde écartée par un
  contrôle anti-faux-positifs (sentinelle P2, verdicts différentiels P1) devient
  un constat au statut **Potentiel faux positif** — règle de la famille, preuve
  par raison exécutée et historique de statut — au lieu d'un simple compteur :
  l'analyste voit ce que le moteur a volontairement écarté (RF-12).
- **Section « Méthodologie anti faux positifs »** dans les rapports : compteurs
  de sondes écartées, preuve que les contrôles ont tourné (`f5b197e`).
- **Re-vérification précise RF-23** des règles parité ZAP et **en-têtes de
  sécurité absents émis par page** avec `probe_info` rejouable : fait reproduit →
  score renforcé, fait contredit → potentiel faux positif (`338df8e`, `cdd483f`).
- Déduplication : `security_headers` et `zap_passive` n'émettent plus les
  constats repris par la nouvelle famille `header_notset` (`cdd483f`).
- Scripts de démonstration rejouables devant témoin : scénarios A et B
  (`03fb3d6`), anti-faux-positifs (`5e652e1`).

### Corrigé

- **Encodage CLI sous Windows** : `stdout`/`stderr` forcés en UTF-8, sinon tout
  caractère hors cp1252 (`≤`, `→`) faisait planter la CLI dès que la sortie était
  redirigée — le cas d'un script ou d'un rapport exporté (`ae1024b`).
- **Bilan des actions longues dans la GUI** : l'import affichait le `dict`
  Python brut (`{'scan_id': 1, 'count': 3, …}`) et les autres actions
  n'affichaient que « Opération terminée. » ; les indicateurs (nombre de
  constats, compteurs par statut, chemin du rapport) sont désormais résumés en
  français.
- Correctif Brotli : cause racine d'un échec silencieux (aucune détection sur
  serveur compressé en Brotli).
- Normalisation FR/EN des catégories (table de synonymes, correspondance par
  mot entier).
- Bornes de volume des sondes : durée de scan prévisible (ES-02).
- Avertissement explicite quand la cible bloque le scanner (anti-bot/WAF), au
  lieu d'un résumé trompeusement normal.
- `HWND_BROADCAST` redéclaré à tort dans le script Inno Setup (`6df298c`).
- **Sur-suppression de la sentinelle anti soft-404 (14/10/2026)** : l'indice fondé
  sur la seule réflexion du jeton classait *toute* page 200 comme générique dès
  que le serveur ré-écho le chemin demandé (404 habillé, CMS), supprimant à la
  fois de vrais et de faux positifs. Une réponse n'est désormais écartée que si
  elle est **indiscernable du contrôle** (jeton-sentinelle et chemin demandé
  retirés des deux corps, mots principaux communs et longueur comparable) ; un
  serveur qui ré-écho le chemin dans une page par ailleurs propre à la ressource
  sondée conserve son constat. Suite portée à **377 tests verts**, `ruff` propre.

### Documentation

- Cahier des charges, guide utilisateur (installation, CLI, GUI, UC1→UC5,
  hors-ligne, FAQ) (`79d9fed`).
- **Manuel d'utilisation complet réécrit** (`docs/manuel_utilisation.md` + PDF
  `docs/manuel_utilisation.pdf`, 37 pages) : partie 0 (cadre d'utilisation,
  autorisation ES-01, installation), partie I (application desktop, pas à pas par
  dialogue), partie II (ligne de commande, 11 commandes, scripts, codes de sortie) et
  10 annexes (raccourcis, statuts/scores, types de test, emplacements de données,
  référence des messages, dépannage, glossaire, **limites connues**, captures à
  réaliser, checklist de recette). Libellés et comportements vérifiés **sur le code**
  (CLI exécutée, dialogues GUI lus), pas recopiés de l'ancienne version.
- `docs/guide_utilisateur.md` devient le **guide développeur** (environnement,
  structure du dépôt, écriture d'une règle YAML, tests, lint, audit ES-12,
  construction PyInstaller/Inno Setup, publication) : plus de doublon avec le
  manuel d'utilisation.
- `scripts/manuel_to_pdf.py` : les encadrés Markdown (`> …`) sont désormais rendus
  en **encadrés colorés** dans le PDF (Qt n'interprète pas les citations Markdown) ;
  les emplacements de captures d'écran sont distingués des avertissements.
- Architecture réalisée : 5 écarts assumés et justifiés (`77b7951`).
- Checklist projet tenue à jour par jalon.
- **Guide de test manuel de l'interface** (parcours UC1→UC5, résultats attendus,
  tableau de verdict) : `documentation/guide_test_manuel_gui.md`.
- Rapport de stage en Markdown et en **LaTeX** (compilable pdfLaTeX/Overleaf) :
  `docs/rapport_de_stage.md`, `docs/rapport_de_stage.tex` (`2bce492`).
- Chiffres et états réels harmonisés entre README, checklist, architecture et
  rapport (387 tests, 54 règles, 31 modules de détection, empaquetage produit le
  28/09/2026).

### Reste à faire

- Automatisation des tests GUI UC1→UC5 (la procédure manuelle existe et a été exécutée,
  mais reste manuelle faute de test GUI de bout en bout).

---

## Versions antérieures

Aucun numéro de version publié : le projet a été développé étape par étape par des
commits datés plutôt que par des versions. L'historique complet est consultable
par `git log --reverse --oneline`.