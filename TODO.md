# TODO — Implémentation AJAX Spider (Playwright) & Mode de scan potentiellement destructif (`safe_mode=False`)

> **Règle d'exécution :** à la fin de chaque étape cochée (`[x]`), exécuter les tests + `ruff` + `scripts/check_docs_consistency.py`, mettre à jour la documentation associée (`CHANGELOG.md`, `README.md`, `docs/architecture.md` / `docs/guide_utilisateur.md`), puis **commit & push** sur `origin/main`.

---

## Partie A — AJAX Spider (Playwright, optionnel)

### [x] Étape A1 — Configuration & moteur `ajax_spider`
- **Objectif :** Permettre l'exploration des applications SPA / rendues en JavaScript (React, Vue, Angular, Next.js) via Playwright tout en préservant le fonctionnement léger hors-ligne par défaut.
- **Fichiers à modifier / créer :**
  - `src/tscan_core/scan/config.py` :
    - Ajouter `ajax_spider: bool = False`, `ajax_max_pages: int = 20`, `ajax_timeout_ms: int = 10000`.
    - Valider les bornes dans `__post_init__` (invariant ES-02) et sérialiser/désérialiser dans `to_json()` / `from_json()`.
  - `src/tscan_core/scan/ajax_spider.py` :
    - Détecter proprement la disponibilité de `playwright.sync_api` et du binaire Chromium (repli gracieux avec événement d'avertissement si absent, sans crash).
    - Implémenter le parcours headless respectant strictement `ScopePolicy` (même origine / périmètre), `ScanInterrupt`, `ajax_max_pages`, `crawl_max_depth` et `crawl_max_duration`.
    - Intercepter les requêtes réseau (`GET` par défaut, XHR/fetch) et extraire les routes/liens/formulaires du DOM après rendu JS.
    - Émettre des `ScanProgressEvent(stage="ajax_spider", ...)` et remonter chaque requête vers `on_request` (journal *Historique*).
  - `tests/test_ajax_spider.py` : tests unitaires (périmètre, interruption, repli si Playwright absent, extraction DOM/XHR avec mock).
- **Documentation :** mettre à jour `CHANGELOG.md` et `docs/architecture.md`.

### [x] Étape A2 — Intégration dans l'orchestrateur & reprise sur checkpoint
- **Objectif :** Fusionner les pages et formulaires découverts par l'AJAX Spider dans le pipeline de scan actif.
- **Fichiers à modifier / créer :**
  - `src/tscan_core/scan/orchestrator.py` :
    - Exécuter `run_ajax_spider(...)` après le crawl HTML statique lorsque `config.ajax_spider` est activé.
    - Fusionner les URLs découvertes dans `pages` sans doublons et enregistrer les métriques dans `recon_observations["ajax_spider"]`.
    - Intégrer l'étape dans `src/tscan_core/scan/checkpoint.py` pour la reprise après interruption.
  - `tests/test_ajax_spider.py` & `tests/test_scan_checkpoint_resume.py` : tests d'intégration orchestrateur + checkpoint.
- **Documentation :** mettre à jour `CHANGELOG.md` et `docs/architecture.md`.

### [x] Étape A3 — Interfaces CLI & GUI (ZAP Workbench)
- **Objectif :** Exposer l'option AJAX Spider dans la CLI et dans l'interface graphique inspirée d'OWASP ZAP.
- **Fichiers à modifier / créer :**
  - `src/tscan_cli/main.py` : ajouter `--ajax-spider` et `--ajax-max-pages` sur `tscan scan`.
  - `src/tscan_gui/workbench.py` (`QuickStartPanel`) & `src/tscan_gui/dialogs.py` (`ScanDialog`) & `src/tscan_gui/main.py` (`_on_quick_scan`) :
    - Ajouter la case à cocher **« Utiliser l'AJAX Spider (Playwright) »**.
    - Afficher l'avancement `ajax_spider` dans `ScanProgressPanel` et les nouvelles URLs dans `SitesTreePanel`.
  - `tests/test_gui_zap_workbench.py` : vérifier la propagation de `ajax_spider=True` vers `ScanConfig`.
- **Documentation :** mettre à jour `CHANGELOG.md`, `README.md`, `docs/guide_utilisateur.md`.

---

## Partie B — Mode de scan potentiellement destructif (`safe_mode=False`)

### [x] Étape B1 — Garde-fous ES-01 / ES-03 & configuration
- **Objectif :** Encadrer strictement le mode non-GET (`safe_mode=False`) pour empêcher tout déclenchement accidentel ou hors périmètre.
- **Fichiers à modifier / créer :**
  - `src/tscan_core/scan/config.py` :
    - Ajouter `unsafe_confirmed: bool = False` (ou validation explicite) : si `safe_mode=False`, exiger `authorized=True` **et** `unsafe_confirmed=True`, sinon lever `ScanConfigError` (ES-01 / ES-03).
    - Sérialiser dans `to_json()` / `from_json()`.
  - `src/tscan_core/scan/orchestrator.py` :
    - Vérifier le `ScopePolicy` avant toute requête non-GET et tracer `safe_mode=False` dans `Scan` et `recon_observations["unsafe_mode"]`.
  - `tests/test_unsafe_scan_guardrails.py` : tests de blocage si `unsafe_confirmed=False` ou `authorized=False` ou hors périmètre.
- **Documentation :** mettre à jour `CHANGELOG.md` et `docs/architecture.md`.

### [x] Étape B2 — Sondes actives non-GET (`POST` / `PUT` / `DELETE`) & règles YAML
- **Objectif :** Ajouter des vérifications actives sur formulaires `POST` et méthodes HTTP modifiant l'état lorsque `not config.safe_mode`.
- **Fichiers à modifier / créer :**
  - `src/tscan_core/scan/detections/unsafe_forms.py` :
    - Exécutée **uniquement** si `not config.safe_mode`.
    - Soumission contrôlée de formulaires `POST` découverts (vérification de réflexion XSS POST/stockée, erreurs SQL sur champs POST, absence effective de validation CSRF lors de soumission POST, test de méthodes `PUT`/`DELETE` non bloquées).
    - Respect strict de `ScopePolicy`, `ScanInterrupt`, `max_duration_seconds`, et journalisation de chaque requête dans `RequestHistory`.
  - `src/tscan_core/scan/detections/__init__.py` : enregistrer le module conditionnellement à `not config.safe_mode`.
  - `rules/` (si nouvelle règle nécessaire) + `rules/manifest.yaml` : vérifier la conformité avec l'invariant I1 (aucune règle codée en dur).
  - `tests/test_unsafe_scan_probes.py` : tests sur serveur HTTP local simulé vérifiant que les sondes non-GET ne partent **jamais** en `safe_mode=True` et fonctionnent en `safe_mode=False`.
- **Documentation :** mettre à jour `CHANGELOG.md`, `README.md` (compteurs via `check_docs_consistency.py`), `docs/architecture.md`.

### [x] Étape B3 — Interfaces CLI, GUI & Rapports
- **Objectif :** Permettre le déclenchement contrôlé depuis la CLI/GUI et tracer clairement le mode dans les rapports.
- **Fichiers à modifier / créer :**
  - `src/tscan_cli/main.py` : ajouter `--unsafe` + `--confirm-unsafe` (avec avertissement ES-03) sur `tscan scan`.
  - `src/tscan_gui/workbench.py` (`QuickStartPanel`), `src/tscan_gui/dialogs.py` (`ScanDialog`), `src/tscan_gui/main.py` :
    - Case à cocher **« Mode potentiellement destructif (POST/PUT/DELETE) »** avec boîte de confirmation explicite ES-03 avant lancement.
  - `src/tscan_core/reporting/` : afficher un bandeau d'avertissement lorsque le scan rapporté a été exécuté avec `safe_mode=False`.
  - `tests/test_gui_zap_workbench.py` & tests reporting.
- **Documentation :** mettre à jour `CHANGELOG.md`, `README.md`, `docs/guide_utilisateur.md`.

---

## Partie C — Validation globale & Packaging

### [x] Étape C1 — Recette complète & recompilation des exécutables
- Exécuter `ruff check src tests scripts`, `scripts/check_docs_consistency.py`, `scripts/mutation_check.py`, et la suite complète `pytest -q`.
- Recompiler `dist/tscan.exe` et `dist/tscan-gui.exe` via `.venv\Scripts\python.exe -m PyInstaller tscan.spec --clean --noconfirm`.
- Mettre à jour `CHANGELOG.md` et `README.md` avec le bilan final des tests, puis **commit & push** sur `origin/main`.
