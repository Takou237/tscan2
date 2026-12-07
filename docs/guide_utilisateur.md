# Guide développeur — Tscan

*Installez, configurez, testez et publiez Tscan 0.1.0*

| | |
|---|---|
| Public | Développeurs, mainteneurs, réévaluateurs techniques |
| Prérequis | Python ≥ 3.11, Git, Inno Setup 6 (uniquement pour l'installeur Windows) |
| Socle | SQLAlchemy, Typer, httpx, PyYAML, PySide6, BeautifulSoup/lxml, Brotli |

> **Ce document n'est pas le manuel d'utilisation.** Pour installer et utiliser le
> logiciel (interface graphique, ligne de commande, cas d'usage, dépannage), voir
> **`docs/manuel_utilisation.md`** — également disponible en PDF
> (`docs/manuel_utilisation.pdf`).
>
> Ce guide couvre ce qui concerne le **code** : environnement de développement,
> structure du dépôt, écriture d'une règle de détection, exécution des tests, qualité,
> construction des exécutables et publication.

---

## Sommaire

1. [Environnement de développement](#1-environnement-de-développement)
2. [Structure du dépôt](#2-structure-du-dépôt)
3. [Les règles de détection (YAML)](#3-les-règles-de-détection-yaml)
4. [La base de connaissances](#4-la-base-de-connaissances)
5. [Les tests](#5-les-tests)
6. [Qualité du code](#6-qualité-du-code)
7. [Construire les exécutables et l'installeur](#7-construire-les-exécutables-et-l-installeur)
8. [Produire la documentation](#8-produire-la-documentation)
9. [Scripts de démonstration](#9-scripts-de-démonstration)
10. [Conventions de contribution](#10-conventions-de-contribution)
11. [Publier une version](#11-publier-une-version)

---

## 1. Environnement de développement

### 1.1 Récupérer le projet

```bash
git clone https://github.com/Takou237/tscan2.git
cd tscan2
```

### 1.2 Environnement virtuel

```bash
python -m venv .venv
.venv\Scripts\activate          # Windows (Invite de commandes)
# source .venv/Scripts/activate   # Windows (Git Bash)
# source .venv/bin/activate       # Linux / macOS
```

### 1.3 Dépendances

```bash
pip install -e ".[dev]"
```

| Paquet | Version | Rôle |
|---|---|---|
| SQLAlchemy | ≥ 2.0 | Persistance locale (SQLite, mode WAL) |
| Typer | ≥ 0.12 | Interface en ligne de commande |
| httpx | ≥ 0.27 | Requêtes HTTP bornées (timeout, redirections limitées) |
| brotli | ≥ 1.1 | Décompression des réponses Brotli (indispensable aux détections passives) |
| beautifulsoup4 | ≥ 4.12 | Analyse HTML |
| lxml | ≥ 5.0 | Analyse HTML (backend rapide) |
| PyYAML | ≥ 6.0 | Chargement des règles de détection |
| PySide6 | ≥ 6.7 | Application desktop |

Dépendances de développement : `pytest` (≥ 8.0), `ruff` (≥ 0.5), `pip-audit` (≥ 2.7),
`urllib3` (≥ 2.8.0 — plancher de sécurité, cf. §6.2).

### 1.4 Vérification

```bash
tscan version                 # CLI installée
python -m tscan_gui           # application desktop
pytest -q                     # suite de tests
```

### 1.5 La base locale

Tscan stocke tout dans **une base SQLite unique** : `%USERPROFILE%\.tscan\tscan.db`
(ou `~/.tscan/tscan.db`). Elle est créée automatiquement au premier lancement, et
s'initialise explicitement avec :

```bash
tscan init-db
```

Elle contient les constats (`Finding`), leurs preuves (`Evidence`), les scans (`Scan`),
l'historique des requêtes émises, l'historique des corrections de statut et les caches
CVE/KEV. Elle ne quitte jamais le poste : aucune donnée de scan n'est transmise à un
tiers sans action explicite (ES-08/ES-09).

> **Migration automatique.** À l'ouverture d'une base créée par une version antérieure,
> Tscan applique une migration : les anciens constats « Confirmé » posés par le moteur
> de scan sont replacés en « Probable » (score plafonné à 0,85), avec une trace
> conservée dans l'historique. Une confirmation posée par un analyste n'est jamais
> modifiée. Le comportement est couvert par `tests/test_migration.py`.

---

## 2. Structure du dépôt

```
tscan/
├── src/
│   ├── tscan_core/          cœur métier (aucune dépendance à l'interface)
│   │   ├── models.py        modèle pivot Finding, Scan, Evidence, StatutHistory
│   │   ├── db.py            moteur SQLAlchemy, sessions, chemin de la base
│   │   ├── status.py        transitions de statut et score
│   │   ├── app_paths.py     résolution rules/ et knowledge/ (source vs PyInstaller)
│   │   ├── importers/       parseurs Nuclei, ZAP, Nessus, OpenVAS + ré-observation
│   │   ├── correlation/     pré-filtrage, correspondance, scoring
│   │   ├── rule_engine/     chargement et schéma des règles YAML
│   │   ├── scan/            configuration, orchestrateur, détection, re-vérification
│   │   │   └── detections/  31 modules de détection (une famille = un module)
│   │   ├── recon/           client HTTP, crawler, fingerprint, TLS
│   │   ├── knowledge_base/  NVD, CISA KEV, CPE, CWE, cache, listes blanches
│   │   └── reporting/       génération et rendu HTML / Markdown
│   ├── tscan_cli/           interface Typer (11 commandes)
│   └── tscan_gui/           application PySide6 (fenêtre, dialogues, thème, workers)
├── rules/                   55 règles de détection au format YAML
├── knowledge/               base de connaissances embarquée
│   ├── technologies.yaml    empreintes de technologies
│   ├── cpe_aliases.yaml     alias CPE
│   ├── cwe_reference.yaml   références CWE
│   ├── finding_whitelist.yaml  liste blanche de constats (filtrage d'affichage)
│   └── fp_signatures.yaml   signatures de faux positifs (soft-404, etc.)
├── tests/                   387 tests pytest + fixtures (rapports d'exemple)
├── scripts/                 utilitaires (audit, démos, conversion PDF)
├── installer/tscan.iss      script Inno Setup de l'installeur Windows
├── docs/                    documentation (manuel, architecture, rapport de stage)
├── tscan.spec               configuration PyInstaller (CLI + GUI)
└── pyproject.toml           métadonnées, dépendances, configuration pytest/ruff
```

**Règle de dépendance** : `tscan_core` ne connaît ni `tscan_cli` ni `tscan_gui` ; les
interfaces dépendent du cœur, jamais l'inverse. Toute fonctionnalité métier doit
donc vivre dans `tscan_core` et être exposée par les deux interfaces.

---

## 3. Les règles de détection (YAML)

Le moteur et les règles sont **séparés** : ajouter une règle ne demande **aucune
modification de code**. C'est l'un des choix structurants de l'architecture.

### 3.1 Anatomie d'une règle

Chaque fichier de `rules/` respecte le schéma de
`src/tscan_core/rule_engine/schema.py` (`RuleDefinition`). Exemple
(`rules/cookies.yaml`) :

```yaml
id: RULE-COOKIE-001
name: "Cookie de session sans drapeaux de sécurité complets"
category: security_misconfiguration
severity: medium
version: "1.0.0"
created_at: "2026-09-02"
updated_at: "2026-09-02"

description: >
  Un ou plusieurs cookies envoyés par la cible ne portent pas tous les
  drapeaux de sécurité : HttpOnly, Secure ou SameSite.

detection:
  keywords:
    - cookie
    - session
    - httponly
    - samesite
    - secure

validation:
  method: passive
  description: >
    Analyse passive des en-têtes Set-Cookie déjà collectés : aucun envoi
    supplémentaire de requête.

evidence_expected:
  - "En-tête Set-Cookie observé sans HttpOnly, Secure ou SameSite"

recommendation: >
  Positionner HttpOnly, Secure et SameSite (au moins Lax) sur chaque cookie
  de session.

references:
  - "https://owasp.org/www-community/controls/SecureCookieAttribute"

checks: []

confidence:
  base_score: 0.7
  multi_source_bonus: 0.15
```

| Section | Rôle |
|---|---|
| `id` | Identifiant unique, préfixe `RULE-` (ex. `RULE-CSRF-001`) |
| `name` | Libellé affiché dans l'interface et le rapport |
| `category` | Famille technique (ex. `csrf`, `xss`, `security_misconfiguration`) |
| `severity` | `critical`, `high`, `medium`, `low`, `info` |
| `description` | Explication affichée dans l'onglet « Description » |
| `detection.keywords` | Mots-clés de rapprochement avec les constats importés |
| `validation.method` | `passive` (analyse de réponses) ou `active` (sonde) |
| `evidence_expected` | Ce que l'analyste doit pouvoir vérifier |
| `recommendation` | Remède proposé dans le rapport |
| `references` | Liens sourcés (OWASP, MDN, CWE) |
| `checks` | Checks déclaratifs évalués par le moteur sur les réponses HTTP |
| `confidence.base_score` | Score de base (0 → 1) et bonus de corroboration multi-source |

### 3.2 Ajouter une règle

1. Créez `rules/<nom>.yaml` en copiant une règle proche.
2. Respectez le schéma : un champ mal typé est refusé au chargement (lancement
   échoué avec un message nommant le fichier et le champ).
3. Ajoutez un test dans `tests/` : chargement de la règle, résolution, scoring.
4. Lancez la suite complète (§5).

### 3.3 Les checks déclaratifs

La section `checks:` permet d'exprimer une condition simple évaluée par le moteur sur
les réponses HTTP, **sans écrire de module de détection**. Types courants :
`header_absent`, `clickjacking`, `path_status`. Une règle sans check (XSS, CSRF…) est
évaluée en code par le module de détection correspondant.

### 3.4 Modules de détection

Quand une famille ne s'exprime pas en checks déclaratifs, elle possède son module dans
`src/tscan_core/scan/detections/`. Convention : un module = une famille, exposant
`run(config, client, root, ...) -> list[DetectionResult]`. Les 31 modules actuels
couvrent les en-têtes, le clickjacking, le BAC, XSS, CSRF, SQLi, les fichiers
sensibles, le listing de répertoire, CORS, TLS, les cookies, le WAF, CSP, SRI, etc.

---

## 4. La base de connaissances

| Fichier | Contenu |
|---|---|
| `knowledge/technologies.yaml` | Empreintes de technologies (en-têtes, cookies, HTML) |
| `knowledge/cpe_aliases.yaml` | Alias de noms de composants vers les identifiants CPE |
| `knowledge/cwe_reference.yaml` | Libellés et références CWE |
| `knowledge/finding_whitelist.yaml` | Constats écartés de l'affichage (le bruit reste en base) |
| `knowledge/fp_signatures.yaml` | Signatures de faux positifs (soft-404, réponses génériques) |

Les données de connaissances **externes** (CVE NVD, catalogue CISA KEV) ne sont pas
embarquées : elles sont téléchargées à la demande et **mises en cache dans la base
locale**, ce qui permet ensuite de travailler hors-ligne :

```bash
tscan lookup-cve "jquery 1.11.0"          # interroge la NVD, puis met en cache
tscan lookup-cve "jquery 1.11.0" --offline  # relit uniquement le cache
tscan update-kev                           # synchronise le catalogue CISA KEV
```

Tscan ne contacte **jamais** CISA ou la NVD automatiquement (ES-09) : ces appels sont
des actions explicites de l'utilisateur.

---

## 5. Les tests

### 5.1 Lancer la suite

```bash
pytest -q                       # suite complète
pytest tests/test_scoring.py -v # un fichier
pytest -k "false_positive"      # par mot-clé
```

La suite couvre : parseurs d'import, corrélation, scoring, moteur de règles,
détections (actives et passives), machine anti-faux-positifs (sentinelle, analyse
différentielle, tests qui forcent le faux positif), confirmation et re-vérification,
reporting, migrations, logique de la GUI (viewmodel, thème), interruption du scan et
intégrations de bout en bout (scénarios A et B).

### 5.2 Fixtures

`tests/fixtures/` contient les rapports d'exemple réutilisés par les tests
(`zap_sample.json`, `nessus_sample.nessus`, `nuclei_sample.jsonl`, et les variantes
« vfp » qui produisent des faux positifs). Ils portent sur la cible fictive
`http://example.test` : **aucun test ne touche le réseau** hors tests explicitement
marqués.

### 5.3 Serveur de laboratoire

`tests/lab_server.py` fournit un site local de test (HTML de formulaire, en-têtes
contrôlés) pour les scénarios de bout en bout, sans accès à Internet.

### 5.4 Bonnes pratiques

- Un test qui échoue doit échouer **pour une raison lisible** : aucun `assert True`.
- Les tests de scan actif utilisent le **serveur de laboratoire**, jamais un site réel.
- Un nouveau cas de faux positif doit être accompagné d'un test qui **force** le faux
  positif (cf. `tests/test_anti_false_positives.py`).

---

## 6. Qualité du code

### 6.1 Lint

```bash
ruff check src tests
ruff format --check src tests
```

Configuration dans `pyproject.toml` : longueur de ligne 100, sélection resserrée
(`E4`, `E7`, `E9`, `F`, `BLE`, `S110`, `RUF100`). `RUF100` détecte les directives
`# noqa` devenues inutiles : **retirez-les** quand `ruff` le signale.

### 6.2 Audit des dépendances (ES-12)

```bash
python scripts/audit_deps.py
```

L'audit doit rester **vert** : aucune CVE connue dans l'environnement. Le plancher
`urllib3>=2.8.0` est volontaire — `pip-audit` inspecte tout l'environnement, y compris
des paquets non importés par Tscan.

### 6.3 Règles de conception non négociables

| Règle | Pourquoi |
|---|---|
| Le moteur **ne confirme jamais** un constat | Un faux positif confirmé coûte plus cher qu'un faux positif ignoré |
| Le scan actif est **non destructif** (ES-03) | Sondes GET bénignes, marqueurs inoffensifs, TLS vérifié |
| L'**autorisation explicite** est obligatoire (ES-01) | Aucune requête sans `--authorized` / case cochée |
| **Aucun** egress de données de scan (ES-08/ES-09) | Seules `lookup-cve` et `update-kev` sortent, sur action explicite |
| Le **résultat brut** d'origine est conservé intact (ES-07) | Traçabilité : le constat importé reste vérifiable |
| Toute correction manuelle est **tracée** (ES-06) | Auteur, horodatage, motif : l'historique est une preuve d'audit |

---

## 7. Construire les exécutables et l'installeur

### 7.1 Exécutables PyInstaller

```bash
.venv\Scripts\python.exe -m PyInstaller tscan.spec --noconfirm
```

Produit dans `dist/tscan/` :

| Exécutable | Rôle |
|---|---|
| `tscan.exe` | Interface en ligne de commande (console) |
| `tscan-gui.exe` | Application desktop (fenêtre, sans console) |

Les dossiers `rules/` et `knowledge/` sont **embarqués** et retrouvés à l'exécution via
`tscan_core.app_paths.data_root()` (`sys._MEIPASS` en mode one-file) : ajouter une
règle ne demande aucune modification du code de build.

### 7.2 Installeur Windows (Inno Setup 6)

```bash
ISCC.exe installer\tscan.iss
```

Sortie : `installer\Output\tscan-0.1.0-setup.exe`.

Points de conception de l'installeur :

-   installation **par utilisateur** (`{localappdata}\Programs\Tscan`), `PrivilegesRequired=lowest` :
  pas d'élévation, pas d'UAC — le test sur machine propre en est simplifié ;
- interface **française** (`MessagesFile: "compiler:Languages\French.isl"`) ;
- options : **créer une icône sur le Bureau** (décochée) et **ajouter la CLI au PATH
  utilisateur** (cochée) ;
- l'entrée `PATH` est ajoutée **et retirée** à la désinstallation, avec diffusion du
  changement d'environnement (`WM_SETTINGCHANGE`) pour que les nouvelles consoles le
  voient sans redémarrage ;
- l'application est lancée automatiquement en fin d'installation.

### 7.3 Recette de l'exécutable

```bash
dist\tscan\tscan.exe version
dist\tscan\tscan-gui.exe     # contrôle visuel de l'application
```

Puis suivez la procédure de recette de l'interface :
`documentation/guide_test_manuel_gui.md`.

---

## 8. Produire la documentation

### 8.1 Manuel d'utilisation → PDF

Le PDF du manuel est produit **sans pandoc, sans LaTeX** : le Markdown est interprété
par `QTextDocument` puis imprimé via `QPrinter` (PySide6, déjà dépendance du projet).

```bash
.venv\Scripts\python.exe scripts\manuel_to_pdf.py
.venv\Scripts\python.exe scripts\manuel_to_pdf.py docs\manuel_utilisation.md -o docs\manuel_utilisation.pdf
```

### 8.2 Rapport de stage

`docs/rapport_de_stage.tex` est un document **LaTeX** (compilable pdfLaTeX/Overleaf).
Les figures attendues sont listées dans `docs/figures/README.md` ; les emplacements
réservés utilisent la macro `\cadrefigure`, qui affiche un cadre visible à la place de
l'image (à remplacer par un `\includegraphics` une fois les figures produites).

### 8.3 Inventaire des documents

| Document | Rôle |
|---|---|
| `docs/manuel_utilisation.md` / `.pdf` | Manuel d'utilisation complet (utilisateurs) |
| `docs/guide_utilisateur.md` | Ce guide (développeurs) |
| `docs/architecture.md` | Architecture réalisée, 5 écarts assumés, exigences ES/RF |
| `docs/checklist_projet.md` | Suivi par jalon (S1 → S11) |
| `docs/rapport_de_stage.tex` / `.md` | Rapport de stage |
| `docs/cahier_des_charges.pdf` | Spécification de référence (exigences RF/ES/RNF) |
| `documentation/guide_test_manuel_gui.md` | Procédure de recette manuelle de l'interface |

---

## 9. Scripts de démonstration

| Script | Usage |
|---|---|
| `scripts/demo_scenario_a.sh` | Démonstration du scénario A (import + corrélation + rapport) |
| `scripts/demo_scenario_b.sh` | Démonstration du scénario B (scan actif autorisé) |
| `scripts/demo_false_positives.sh` | Démonstration de la démarche anti-faux-positifs |
| `scripts/demo_a.py` | Variante Python du scénario A |
| `scripts/audit_deps.py` | Audit des dépendances (ES-12) |
| `scripts/manuel_to_pdf.py` | Manuel Markdown → PDF |

Les scripts de démonstration sont **hors-ligne** : ils utilisent les fixtures de
`tests/fixtures/` et isolent la base dans un dossier temporaire — votre base
`~/.tscan/tscan.db` n'est **jamais** touchée.

---

## 10. Conventions de contribution

### 10.1 Langue

- **Interface, messages d'erreur, journaux, documentation** : **français**.
- **Code** (noms de modules, fonctions, variables) : **anglais**, PEP 8.
- Les identifiants de règles et de types de test sont en **anglais** et stable : ils
  sont utilisés en CLI (`--tests`) et dans les rapports.

### 10.2 Style Python

- PEP 8, longueur de ligne ≤ 100 (`ruff` fait foi) ;
- annotations de type sur les fonctions publiques ;
- docstrings en français, expliquant **pourquoi** plutôt que **quoi** ;
- pas de commentaire décoratif ; un commentaire explique une contrainte non évidente.

### 10.3 Commits

Messages en français, au format :

```
<type> : <résumé court>

<corps : pourquoi, pas quoi>
```

Types utilisés : `feat`, `fix`, `docs`, `refactor`, `test`, `build`, `chore`.

### 10.4 Avant de proposer une modification

```bash
ruff check src tests          # doit être propre
pytest -q                    # doit être vert
python scripts/audit_deps.py # doit être vert
```

Si la modification touche l'interface ou les messages visibles, mettez à jour le
**manuel d'utilisation** (`docs/manuel_utilisation.md`) dans le même lot : le manuel
documente les libellés exacts affichés à l'utilisateur.

---

## 11. Publier une version

Checklist de publication (exemple : 0.1.1) :

1. `version` dans `pyproject.toml`, `installer/tscan.iss` (`MyAppVersion`) et
   `version_info.txt` ;
2. `CHANGELOG.md` : entrées de la version, chiffres à jour (tests, règles, modules) ;
3. `RELEASE-NOTES-<version>.md` : notes de destination ;
4. suite complète verte + `ruff` propre + audit ES-12 vert ;
5. reconstruction des exécutables puis de l'installeur ;
6. recette de l'installeur sur une **machine propre** (installation, lancement, CLI
   dans le PATH, désinstallation) ;
7. mise à jour du manuel d'utilisation et régénération du PDF ;
8. tag Git et publication.

---

*Guide développeur Tscan 0.1.0 — ANTIC. Références RF-xx / ES-xx / RNF-xx : cahier des
charges, chapitres 6, 7 et 9. Pour l'usage du logiciel, voir `docs/manuel_utilisation.md`.*
