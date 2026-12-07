# Manuel d'utilisation — Tscan

**Plateforme d'analyse, de corrélation et de validation de vulnérabilités de sécurité**

| | |
|---|---|
| Logiciel | Tscan 0.1.0 (version MVP) |
| Éditeur | ANTIC — Agence Nationale des Technologies de l'Information et de la Communication |
| Public | Analystes en cybersécurité, responsables sécurité, équipes d'exploitation |
| Interfaces | Application desktop (Windows) et ligne de commande (`tscan`) |
| Systèmes | Windows 10/11 (installation officiellement supportée) ; Linux et macOS pour le développement |
| Date d'édition | Octobre 2026 |
| Document | Manuel d'utilisation complet — remplace les éditions précédentes |

---

> ### Avertissement — cadre d'utilisation
>
> Tscan est un outil de sécurité **offensive**. Il ne doit être utilisé que sur des
> cibles pour lesquelles vous disposez d'une **autorisation écrite explicite**.
> Scanner un système sans autorisation est **illégal** en droit pénal et expose votre
> organisation à des sanctions.
>
> Aucun scan actif ne démarre sans confirmation explicite de l'autorisation : c'est un
> garde-fou volontaire du logiciel, pas une simple formalité.
>
> Le scan actif de Tscan est **non destructif** (sondes GET bénignes, marqueurs de test
> inoffensifs, ES-03). Ne le détournez jamais de cet usage, et ne désactivez pas le
> mode sécurisé sur une cible de production.

---

## Comment lire ce manuel

Le manuel est organized en trois ensembles. Lisez ce qui vous concerne :

| Partie | Contenu | Pour qui |
|---|---|---|
| **Partie 0** | Cadre d'utilisation, principes, installation | Tout le monde — à lire une fois |
| **Partie I** | L'application desktop (fenêtre, dialogues, pas-à-pas) | Utilisateurs finaux, demonstration |
| **Partie II** | La ligne de commande (`tscan`), scripts, automatisation | Profils techniques |
| **Annexes** | Raccourcis, statuts, types de test, messages, dépannage, glossaire, limites | Référence |

Les encadrés sont utilisés ainsi :

| Encadré | Sens |
|---|---|
| **À LIRE** | Information de sécurité ou règle d'or : ne pas l'ignorer. |
| **Note** | Précision de fonctionnement, utile mais non bloquante. |
| **Astuce** | Gain de temps ou bonne pratique. |

> **[CAPTURE 01 — Couverture du manuel : logo ANTIC et fenêtre principale de Tscan]**
> Fichier attendu : `docs/figures/gui_01_fenetre_principale.png` · Taille : 1440 × 900 px ·
> Sujet : fenêtre principale de Tscan (thème sombre), bandeau d'outils visible, liste de
> constats et panneau de détail à droite.

---

## Sommaire

**Partie 0 — Avant de commencer**
- 0.1 Ce qu'est Tscan
- 0.2 Ce que Tscan ne fait pas
- 0.3 L'autorisation : la règle qui prime sur tout le reste
- 0.4 Le principe fondateur : le logiciel ne confirme jamais
- 0.5 Les deux scénarios d'usage
- 0.6 Installer Tscan
- 0.7 Premier lancement : application et console

**Partie I — L'application desktop**
- 1. La fenêtre en un coup d'œil
- 2. Importer les résultats d'un scanner externe
- 3. Consulter, filtrer et rechercher
- 4. Comprendre un constat : gravité, statut, score
- 5. Corriger le statut d'un constat
- 6. Lancer un scan actif (cible autorisée)
- 7. Corréler les résultats
- 8. Générer un rapport
- 9. Thème, fenêtre et préférences
- 10. Fonctionner hors-ligne et protéger ses données

**Partie II — La ligne de commande**
- 11. Préparer la console
- 12. Vue d'ensemble des commandes
- 13. `import` — importer un résultat externe
- 14. `correlate` — corréler et scorer
- 15. `list` — lister les constats
- 16. `show` — détailler un constat
- 17. `correct` — corriger un statut
- 18. `scan` — scanner une cible autorisée
- 19. `report` — générer un rapport
- 20. `lookup-cve` et `update-kev` — base de connaissances
- 21. Deux scénarios complets, de bout en bout
- 22. Automatisation, scripts et codes de sortie

**Annexes**
- A. Raccourcis clavier
- B. Statuts, scores et qui les pose
- C. Types de test disponibles
- D. Où sont mes données
- E. Référence des messages de l'application
- F. Dépannage
- G. Glossaire
- H. Limites connues de la version 0.1.0
- I. Captures d'écran à réaliser
- J. Checklist de recette rapide

---

# Partie 0 — Avant de commencer

## 0.1 Ce qu'est Tscan

Tscan est une plateforme **d'analyse, de corrélation et de validation** de vulnérabilités
de sécurité. Il ne remplace pas vos scanners : il **récupère leurs résultats**, les
normalise dans un modèle unique, les recoupe entre eux, puis **re-vérifie** ce qui peut
l'être par lui-même, pour livrer à l'analyste une liste **hiérarchisée et argumentée**
plutôt qu'une avalanche d'alertes.

Concrètement, Tscan :

- **importe** les rapports de Nuclei, OWASP ZAP, Nessus et OpenVAS/Greenbone ;
- **scanne** lui-même une cible autorisée, en mode non destructif ;
- **corèle** les constats d'une même cible, même lorsque plusieurs outils les ont vus ;
- **score** chaque constat et produit une **explication** de ce score ;
- **distingue** les constats reproduits des constats probablement faux ;
- **trace** chaque changement de statut, avec auteur, date et motif ;
- **édite** un rapport HTML ou Markdown lisible par un analyste comme par un responsable
  informatique.

## 0.2 Ce que Tscan ne fait pas

| Tscan ne… | Pourquoi, et quoi faire à la place |
|---|---|
| Ne confirme **jamais** une vulnérabilité tout seul | Un faux positif confirmé coûte plus cher qu'un faux positif ignoré. La confirmation est un **verdict d'analyste** (§0.4). |
| N'exploite **jamais** une vulnérabilité | Toutes les sondes sont non destructives (ES-03). Tscan ne brute-force pas, n'exploite pas, n'escalade pas. |
| N'attaque **jamais** de cible non autorisée | L'autorisation explicite est obligatoire dans l'interface comme en CLI (ES-01). |
| Ne remplace pas un scanner spécialisé | Tscan ne couvre ni le code applicatif, ni le réseau, ni le cloud, ni les identités. |
| N'envoie **jamais** vos données de scan à un tiers | Aucun constat ne quitte votre poste. Seuls `lookup-cve` et `update-kev` contactent Internet, **sur action explicite** (§10). |
| Ne fait pas de reconnaissance OSINT | Pas de sous-domaines, pas de DNS, pas de scan de ports. La reconnaissance porte sur la cible HTTP que vous indiquez. |
| Ne gère pas l'authentification | Aucun login, aucun cookie de session dans les rapports importés. |

## 0.3 L'autorisation : la règle qui prime sur tout le reste

L'exigence **ES-01** est appliquée par le logiciel, pas seulement par le manuel :

- dans l'application, la case **« Je confirme explicitement que cette cible est autorisée »**
  est obligatoire ; sans elle, un message *« Autorisation requise (ES-01) »* bloque le scan ;
- en ligne de commande, l'option `--authorized` est obligatoire ; sans elle, aucune
  requête n'est émise ;
- la **ré-observation active** (import avec `--rex`, ou case cochée dans l'import) vaut
  confirmation implicite : elle envoie de vraies requêtes à la cible.

> **À LIRE** — Trois situations où l'autorisation doit être vérifiée **avant** de lancer
> quoi que ce soit :
> 1. **Une cible qui n'est pas la vôtre.** Le libellé de cible que vous saisissez est
>    celui que l'autre partie voit dans les journaux du serveur.
> 2. **Une demande de ré-observation.** Ré-observateur, c'est envoyer du trafic : le
>    contrôle de volume, le journal et le périmètre doivent être acceptés par la cible.
> 3. **Une cible de production.** Augmentez `--delay`, réduisez le périmètre, et
>    prévenez l'équipe d'exploitation : un pic de trafic peut déclencher un
>    auto-blocage ou un incident.

## 0.4 Le principe fondateur : le logiciel ne confirme jamais

C'est la différence entre Tscan et un scanner classique.

| | Scanner classique | Tscan |
|---|---|---|
| Sortie typique | « 214 vulnérabilités » | « 12 constats, dont 3 à traiter en priorité, avec le motif de chacun » |
| Statut final | Vulnérabilité (assertion) | « Probable » — à **revue** |
| Confirmation | Automatique | **Jamais** — décision humaine tracée |
| Explication du score | Absente ou opaque | Systématique, ligne par ligne |
| Faux positifs | Invisibles | **Cherchés activement** (sentinelle, re-vérification) |

Après un scan, **aucun** constat n'est « Confirmé ». Le moteur peut renforcer un score
(jusqu'à 0,85) ou lever un doute (constat passé en « Potentiel faux positif »), jamais
conclure. Les statuts **Confirmé** et **Faux positif** sont posés par un humain, et cette
décision est **journalisée** (auteur, date, motif) : c'est un document d'audit, pas un
simple changement de couleur.

## 0.5 Les deux scénarios d'usage

| | Scénario A — Analyse d'un rapport externe | Scénario B — Scan d'une cible |
|---|---|---|
| Point de départ | Vous avez déjà un rapport Nuclei, ZAP, Nessus ou OpenVAS | Vous n'avez rien, ou vous voulez un état indépendant |
| Chaîne | Import → Corréler → Revue → Rapport | Scanner → (re-vérification) → Revue → Rapport |
| Requêtes vers la cible | Aucune, sauf si ré-observation cochée | Oui, en continu |
| Autorisation | Uniquement si ré-observation | Toujours |
| Durée | Secondes | De quelques secondes à plusieurs minutes |

Le scénario A est le plus courant en entreprise : on a déjà audité, on veut
**fiabiliser** et **hiérarchiser** l'existant. Le scénario B sert de **contrôle
indépendant** : Tscan re-détecte par lui-même et le recoupement gagne en crédibilité.

## 0.6 Installer Tscan

### 0.6.1 Installation standard (Windows, sans droits administrateur)

1. Récupérez le fichier **`tscan-0.1.0-setup.exe`** (fourni par l'ANTIC ou par votre
   équipe de distribution interne).
2. Double-cliquez dessus. L'assistant s'ouvre **en français**.
3. L'installation est **par utilisateur** : elle **ne demande aucun droit
   administrateur** et ne déclenche pas de contrôle de compte (UAC). C'est un choix
   volontaire — comme VS Code — pour simplifier le test sur une machine « propre ».
4. À l'écran des options, deux cases sont proposées :
   - **Créer une icône sur le Bureau** (décochée par défaut) ;
   - **Ajouter la CLI (tscan.exe) au PATH utilisateur** (cochée par défaut) — laissez-la
     cochée si vous comptez utiliser la ligne de commande (partie II).
5. Terminez : l'application **se lance automatiquement**.

Tscan est installé dans :

```
%localappdata%\Programs\Tscan
```

soit `C:\Users\<vous>\AppData\Local\Programs\Tscan`. Aucun fichier système n'est
modifié, en dehors de l'entrée `PATH` utilisateur.

### 0.6.2 Ce que l'installation crée

Dans le **menu Démarrer**, un dossier **Tscan** :

| Entrée | Rôle |
|---|---|
| **Tscan** | L'application à fenêtre — à utiliser au quotidien |
| **Tscan (invite de commandes)** | Ouvre une console déjà positionnée dans le dossier d'installation, où `tscan` est disponible |
| **Désinstaller Tscan** | Retire le programme et l'entrée `PATH` |

### 0.6.3 Désinstaller

Passez par **Paramètres Windows → Applications → Tscan → Désinstaller**, ou par
l'entrée **Désinstaller Tscan** du menu Démarrer. La désinstallation :

- retire les exécutables et le dossier d'installation ;
- retire l'entrée `tscan` du `PATH` utilisateur ;
- **ne supprime pas** vos données de travail (`%USERPROFILE%\.tscan`) : elles peuvent
  contenir des constats et un historique d'audit que vous souhaitez conserver. Pour les
  effacer définitivement, supprimez ce dossier à la main (annexe D).

### 0.6.4 Installation depuis les sources (développeurs)

```bash
# 1. Récupérer le projet
git clone https://github.com/Takou237/tscan2.git
cd tscan2

# 2. Créer et activer un environnement virtuel
python -m venv .venv
.venv\Scripts\activate          # Windows (Invite de commandes)
# source .venv/Scripts/activate   # Windows (Git Bash)
# source .venv/bin/activate       # Linux / macOS

# 3. Installer Tscan et ses dépendances
pip install -e ".[dev]"

# 4. Vérifier
tscan version
```

Prérequis : **Python 3.11 ou supérieur**. L'application desktop se lance ensuite par :

```bash
python -m tscan_gui
```

Dépendances installées automatiquement :

| Paquet | Rôle |
|---|---|
| SQLAlchemy ≥ 2.0 | Persistance locale (SQLite) |
| Typer ≥ 0.12 | Interface en ligne de commande |
| httpx ≥ 0.27 | Requêtes HTTP bornées (délais, redirections limitées) |
| brotli ≥ 1.1 | Décompression des réponses Brotli (indispensable aux détections passives) |
| beautifulsoup4 + lxml | Analyse HTML |
| PyYAML ≥ 6.0 | Chargement des règles de détection |
| PySide6 ≥ 6.7 | Application desktop |

> **Note** — Le détail du développement (tests, lint, audit des dépendances, publication)
> est traité dans le guide développeur, `docs/guide_utilisateur.md`.

## 0.7 Premier lancement : application et console

### 0.7.1 Application desktop

Lancez **Tscan** depuis le menu Démarrer. La fenêtre s'intitule
**« Tscan — Analyse de vulnérabilités »** et s'ouvre en **thème sombre**. La base
locale (`%USERPROFILE%\.tscan\tscan.db`) est créée automatiquement si elle n'existe pas.

La liste est vide et affiche :

```
Aucun constat en base.
« Importer… » charge un résultat de scanner.
```

C'est l'état normal d'une installation fraîche. Vous pouvez aussi lancer un scan actif
directement (§6).

### 0.7.2 Ligne de commande

Depuis le **menu Démarrer**, ouvrez **Tscan (invite de commandes)** : la console est
déjà positionnée dans le dossier d'installation et la commande `tscan` est disponible.

```bash
tscan version
```

affiche :

```
Tscan 0.1.0 (semaines 5-6 -- corrélation, validation, scoring)
```

> **Note** — La mention « semaines 5-6 » est une référence de planning de développement
> restée dans la chaîne de version ; elle n'a aucune incidence fonctionnelle. La
> version utile est **0.1.0**.

Toutes les commandes acceptent `--help` :

```bash
tscan --help
tscan scan --help
```

---

# Partie I — L'application desktop

## 1. La fenêtre en un coup d'œil

La fenêtre est organisée en cinq zones, toutes visibles en permanence.

> **[CAPTURE 02 — Fenêtre principale annotée]**
> Fichier attendu : `docs/figures/gui_02_fenetre_principale.png` · Taille : 1600 × 900 px ·
> Sujet : fenêtre Tscan complète, zones repérées ① à ⑤.

```
┌───────────────────────────────────────────────────────────────────────────┐
│ Importer…  Scanner…  Corréler  Rapport…  │ Arrêter │ Actualiser │ Thème clair │ ①
├───────────────────────────────────────────────────────────────────────────┤
│ [Rechercher (titre, catégorie, URL)…]   12 constats    [Réinitialiser]   │ ②
│ Statut : [Tous ▾]   Gravité : [Toutes ▾]   Cible : [Toutes ▾]             │
├──────────────────────────────────────────┬────────────────────────────────┤
│ ID  Gravité  Statut  Catégorie  Titre …    │  Détail du résultat            │ ④
│ 12  Élevée   Probable csrf      Absence …  │  #12 — Absence de Jetons …     │
│ 11  Moyenne  Probable csp        CSP: Wild…│  Nom et infos | Description |  │
│ …                                    ③   │  Preuves | Explication | …     │
├──────────────────────────────────────────┴────────────────────────────────┤
│ [ Progression ]  [ Historique des requêtes ]                              │ ⑤
└───────────────────────────────────────────────────────────────────────────┘
```

| Zone | Contenu | Rôle |
|---|---|---|
| ① **Bandeau d'outils** | 7 actions | Importer, scanner, corréler, produire un rapport, arrêter, actualiser, changer de thème |
| ② **Barre de filtres** | Recherche, compteur, 3 listes, bouton « Réinitialiser » | Réduire la liste à ce qui vous intéresse |
| ③ **Liste des constats** (gauche) | Tableau trié, une ligne par vulnérabilité | Vue d'ensemble, tri par gravité |
| ④ **Panneau de détail** (droite) | 6 onglets | Tout le détail du constat sélectionné, et sa correction |
| ⑤ **Onglets du bas** | « Progression » et « Historique des requêtes » | Suivi temps réel d'un scan |

> **Note** — L'application n'a **ni barre de menus ni barre d'état** : toutes les actions
> sont dans le bandeau du haut. Le compteur de la barre de filtres tient lieu de
> compteur d'état.

### 1.1 Les sept actions du bandeau d'outils

| Action | Raccourci | Ce qu'elle fait |
|---|---|---|
| **Importer…** | `Ctrl+O` | Charge un fichier de résultats d'un scanner externe (§2) |
| **Scanner…** | `Ctrl+N` | Lance un scan actif sur une cible autorisée (§6) |
| **Corréler** | `Ctrl+K` | Croise et score les constats importés (§7) |
| **Rapport…** | `Ctrl+R` | Génère un rapport HTML ou Markdown (§8) |
| **Arrêter** | `Ctrl+.` | Interrompt le scan en cours — **désactivé** hors scan |
| **Actualiser** | `F5` | Recharge la liste depuis la base et réapplique les filtres |
| **Thème clair / Thème sombre** | `Ctrl+T` | Bascule l'apparence ; le libellé annonce le thème **visé** |

Le bouton **Arrêter** est gris tant qu'aucun scan n'est en cours : c'est le témoin le plus
fiable que l'application est inactive.

### 1.2 Premier réflexe : le compteur

Le compteur de la barre de filtres (`12 constats`) indique le nombre de **lignes
affichées**, après regroupement : si la même vulnérabilité a été trouvée sur 15 URL de
la même cible, elle compte pour **une** ligne (colonne « Instances » = 15). Le nombre de
constats réellement stockés en base est donc supérieur au nombre affiché. Ce n'est pas un
bug : c'est la conséquence du regroupement, qui évite d'inonder l'analyste.

---

## 2. Importer les résultats d'un scanner externe

Tscan ne remplace pas vos outils de scan : il **récupère leurs rapports** pour les
normaliser, les recouper et les fiabiliser. C'est l'entrée en matière du scénario A.

### 2.1 Les formats acceptés

| Scanner | Format de fichier | Source à choisir |
|---|---|---|
| Nuclei | JSONL (`.jsonl`, une ligne par résultat) | `nuclei` |
| OWASP ZAP | JSON (`.json`) | `zap` |
| Nessus | XML (`.nessus`) | `nessus` |
| OpenVAS / Greenbone | XML (`.nessus`) | `openvas` |

> **Note** — Un rapport ZAP doit être exporté au format **JSON** (« Export as JSON » dans
> l'interface ZAP), pas au format XML ou HTML : seuls les exports JSON/XML sont lus.

### 2.2 Procédure pas à pas

1. Cliquez sur **Importer…** (`Ctrl+O`). Le dialogue **« Importer un résultat de
   scanner »** s'ouvre.
2. **Fichier** : cliquez sur **Parcourir…** et sélectionnez le rapport. Le sélecteur ne
   filtre pas par extension : tous les fichiers vous sont proposés.
3. **Source** : choisissez le scanner qui a produit le fichier (voir §2.1). Choisir la
   mauvaise source produit une erreur d'analyse.
4. **Cible concernée** : saisissez le libellé de la cible, par exemple
   `https://www.exemple.cm/`. C'est le nom sous lequel ces résultats seront regroupés
   et correlés. **Réutilisez exactement la même écriture** d'un import à l'autre pour
   une même cible : `https://www.exemple.cm/` et `https://www.exemple.cm` sont deux
   cibles différentes pour Tscan.
5. **Ré-observation active** (facultatif) : cochez **« Lancer une ré-observation active
   (détecter d'éventuels faux positifs) »**.
6. Cliquez sur **OK**.

> **[CAPTURE 03 — Dialogue « Importer un résultat de scanner »]**
> Fichier attendu : `docs/figures/gui_03_import.png` · Taille : 900 × 480 px ·
> Sujet : dialogue d'import renseigné (fichier, source, cible, case de ré-observation).

Un message confirme l'import :

```
Import terminé : 3 résultat(s) importé(s) depuis nuclei (scan #1).
```

La liste se rafraîchit immédiatement (barre `F5` ou automatique).

### 2.3 La ré-observation active : ce qu'elle engage

Cocher cette case demande à Tscan de **relancer un scan actif sur la cible**, puis de
correspondre les constats importés avec ses propres observations :

- un constat **reproduit** est **corroboré** (son score est renforcé) ;
- un constat dont le **fait décisif n'est plus reproduit** passe en **« Potentiel faux
  positif »** : c'est le résultat le plus utile de la fonction, car il attaque le bruit
  en priorité ;
- un constat **non concluant** (réseau instable, page dynamique) est laissé en l'état et
  demande une **revue analytique** : l'absence de conclusion n'est pas une preuve
  d'innocence.

Le message de bilan indique les trois compteurs :

```
Ré-observation (scan actif #2) : 3 constat(s) importé(s) — 2 corroboré(s),
1 potentiel(s) faux positif(s), 0 non concluant(s) (revue analytique, RF-12).
```

> **À LIRE** — La ré-observation **envoie de vraies requêtes** à la cible. En la
> cochant, vous confirmez implicitement être autorisé sur cette cible.
>
> Sans ré-observation, l'import est une **simple lecture de fichier** : **aucune requête
> réseau n'est émise**. C'est le mode à privilégier pour un premier import ou pour
> une cible de production.

### 2.4 Si quelque chose ne va pas

| Message | Cause | Solution |
|---|---|---|
| *« Champ requis — Sélectionnez un fichier à importer. »* | Aucun fichier choisi | Cliquez sur **Parcourir…** |
| *« Champ requis — Indiquez la cible concernée. »* | Cible vide | Renseignez le libellé de la cible |
| *« Erreur : le fichier … n'existe pas. »* | Chemin introuvable | Vérifiez le chemin |
| *« Erreur d'analyse du fichier : … »* | Format ≠ source annoncé, ou rapport corrompu | Re-exportez le rapport, ou changez la source |
| *« Erreur : format de fichier non pris en charge : … »* | Extension non gérée | Exportez dans un format de la table §2.1 |

### 2.5 Et ensuite ?

Un import brut ne calcule **ni score ni statut définitif** : les constats importés sont
« Non validé ». Pour les scorer et les statuer, lancez une **corrélation** :

**Corréler** (`Ctrl+K`) → laissez la cible vide pour traiter toutes les cibles → **OK**.

C'est cette étape qui produit les statuts « Probable » et « Potentiel faux positif » et
qui calcule les scores (§4 et §7).

---

## 3. Consulter, filtrer et rechercher

### 3.1 Lire la liste

La liste affiche **une ligne par vulnérabilité**, triée de la plus grave à la moins
grave.

| Colonne | Contenu | Ce qu'il faut savoir |
|---|---|---|
| **ID** | Identifiant interne du constat | Sert à retrouver le constat en CLI (`tscan show 12`) |
| **Gravité** | Pastille colorée + libellé | Critique, Élevée, Moyenne, Faible, Information |
| **Statut** | Pastille colorée + libellé | Non validé, Probable, Potentiel faux positif, Confirmé, Faux positif |
| **Catégorie** | Famille technique | `xss`, `csp`, `csrf`, `security_misconfiguration`… |
| **Titre** | Intitulé lisible | Ex. « Absence de Jetons Anti-CSRF » |
| **Instances** | Nombre d'occurrences regroupées | Combien de fois la même vulnérabilité a été trouvée sur la cible |
| **Cible** | Libellé de la cible | Regroupement par cible |
| **URL** | Emplacement de la constatation | **N'affiche que le dernier segment du chemin** (ex. `/admin/login`) : l'URL complète est dans l'onglet « Nom et infos » du panneau de détail, ligne « Détecté : » |
| **Score** | Score de confiance | De `0.00` à `0.95`, ou `--` si non calculé |

**Trier** : cliquez sur un en-tête. Le tri se fait sur la **valeur réelle**, pas sur le
texte : les identifiants se rangent numériquement (10 après 9), les gravités selon leur
ordre de criticité (Critique avant Élevée), les scores numériquement. Un second clic
inverse l'ordre.

### 3.2 Filtrer et rechercher

- **Rechercher** : un mot dans le **titre**, la **catégorie** ou l'**emplacement**. La
  recherche est insensible à la casse.
- **Statut**, **Gravité**, **Cible** : trois listes déroulantes. L'entrée « Tous » /
  « Toutes » désactive le filtre correspondant.

Les filtres se **combinent** (ET logique) : *Statut = Probable* **et** *Gravité = Élevée*
ne montre que les lignes qui remplissent les deux conditions.

Si aucune ligne ne correspond, la table affiche :

```
Aucun constat ne correspond aux filtres actifs.
« Réinitialiser » affiche à nouveau toute la base.
```

Le bouton **Réinitialiser** remet la recherche et les trois filtres à zéro.

> **Astuce** — Pour trouver les constats à traiter en priorité : filtrez sur
> **Gravité = Élevée** ou **Critique**, puis sur **Statut = Probable** ou
> **Potentiel faux positif**. C'est exactement la file de travail d'un analyste.

### 3.3 Ouvrir un constat

Cliquez sur une ligne : le **panneau de détail** (à droite) s'affiche sur six onglets.

| Onglet | Contenu |
|---|---|
| **Nom et infos** | Titre, gravité, statut, score, catégorie, cible, source, identifiant externe, emplacement de détection |
| **Description** | Ce que la vulnérabilité signifie et son impact |
| **Preuves** | Éléments collectés (en-têtes, extraits de réponse, marqueurs) séparés par `---` |
| **Explication du score** | Les critères qui ont mené au score, ligne par ligne |
| **Historique de statut** | Tous les changements de statut, avec auteur, date et motif |
| **Corriger le statut** | Le formulaire de validation (§5) |

Vous pouvez changer d'onglet avec les **flèches gauche/droite** du clavier lorsque la
barre d'onglets a le focus (les flèches de défilement de la barre sont désactivées).

> **[CAPTURE 04 — Panneau de détail du constat, onglet « Explication du score »]**
> Fichier attendu : `docs/figures/gui_04_detail_constat.png` · Taille : 1200 × 700 px ·
> Sujet : liste de constats à gauche, panneau de détail à droite sur l'onglet
> « Explication du score », avec les lignes de justification du score visibles.

---

## 4. Comprendre un constat : gravité, statut, score

Trois informations résument un constat. Ne les confondez pas : elles ne répondent pas à
la même question.

| Information | Question à laquelle elle répond | Qui la pose |
|---|---|---|
| **Gravité** | *Quel est l'impact théorique si la vulnérabilité est réelle ?* | L'outil, d'après la règle |
| **Statut** | *Ce constat est-il réel, et jusqu'à quel point ?* | L'outil (jamais « Confirmé »), ou vous |
| **Score** | *Avec quel degré de confiance, et pour quelles raisons ?* | L'outil, toujours avec son explication |

### 4.1 La gravité

Elle décrit l'**impact potentiel**, pas la certitude. Un constat critique non confirmé
reste moins urgent qu'un constat élevé confirmé.

| Gravité | Lecture typique |
|---|---|
| **Critique** | Exploitation directe, impact majeur (exécution de code, injection). |
| **Élevée** | Atteinte plausible de données sensibles ou de privilèges. |
| **Moyenne** | Durcissement manquant exploitable sous conditions. |
| **Faible** | Information utile, faible impact direct. |
| **Information** | Constat factuel, sans impact (en-têtes, technologies). |

### 4.2 Le statut de validation

| Statut affiché | Signification | Que faites-vous ? |
|---|---|---|
| **Non validé** | Rien n'a encore été décidé (constat tout juste importé) | Corréler, ou corriger directement |
| **Probable** | Vulnérabilité vraisemblable, corroborée ou re-vérifiée | **À traiter en priorité** : c'est votre file de travail |
| **Potentiel faux positif** | Le fait décisif n'a pas été reproduit | **À vérifier en priorité** : souvent du bruit, parfois un vrai problème mal détecté |
| **Confirmé** | Vulnérabilité confirmée (**décision humaine**) | À corriger et documenter |
| **Faux positif** | Constat écarté (**décision humaine**) | Tracé, mais hors file de travail |

> **À LIRE** — Règle d'or de Tscan : **le logiciel ne confirme jamais une
> vulnérabilité**. Après un scan, aucun constat n'est automatiquement « Confirmé ». Le
> moteur peut seulement *renforcer* un score ou *lever un doute*. Les verdicts
> « Confirmé » et « Faux positif » sont toujours posés par un humain, et toujours
> tracés.

### 4.3 Le score de confiance

Le score va de **0,00** (aucune confiance) à **0,95** (certitude maximale) et
**accompagne toujours son explication** : la liste des critères qui l'ont produit.
Un score élevé n'est pas une confirmation, c'est un indice. L'onglet
« Explication du score » est votre instrument de contrôle : il doit vous permettre de
refaire le raisonnement de l'outil.

Exemple d'explication affichée en CLI :

```
Explication du score :
  - Score de base de la règle RULE-CSRF-001 (Absence de protection CSRF sur un
    formulaire sensible) : 0.60
  - Score final 0.60 -> statut Probable (seuil : 0.55)
```

---

## 5. Corriger le statut d'un constat

C'est l'action la plus importante de l'analyste : c'est elle qui transforme une liste
d'alertes en **résultat d'analyse**.

1. Sélectionnez le constat dans la liste.
2. Ouvrez l'onglet **Corriger le statut** du panneau de détail.
3. Choisissez le **Nouveau statut** : Confirmé, Faux positif, Potentiel faux positif,
   Probable ou Non validé.
4. Saisissez une **Raison** (fortement recommandée : « Reproduit manuellement sur la
   page d'accueil », « Page de connexion, le jeton est bien présent »).
5. Cliquez sur **Appliquer**.

Effets immédiats :

- la colonne **Statut** de la ligne est mise à jour ;
- la colonne **Score** est ajustée : **Confirmé = 0,95**, **Potentiel faux positif =
  0,20**, **Faux positif = 0,00** ;
- une **nouvelle entrée** est ajoutée à l'onglet « Historique de statut » avec
  l'acteur, la date et le motif.

Les changements précédents **ne sont jamais effacés** : l'historique est un journal
d'audit complet. En mode graphique, l'acteur enregistré est `analyste_gui` ; en ligne de
commande, c'est votre nom d'utilisateur Windows (`tscan correct`, §17).

> **[CAPTURE 05 — Correction manuelle du statut]**
> Fichier attendu : `docs/figures/gui_05_correction_statut.png` · Taille : 900 × 560 px ·
> Sujet : onglet « Corriger le statut » avec la liste de statuts, le champ de raison et
> le bouton « Appliquer ».

> **Astuce** — Ne changez un statut qu'avec une **raison vérifiable**. La raison est ce
> qui vous permettra, trois mois plus tard, de défendre la décision devant un auditeur.

---

## 6. Lancer un scan actif (cible autorisée)

Tscan peut analyser une cible **par lui-même**, sans rapport externe : c'est le
scénario B, utile comme **contrôle indépendant** des constats déjà importés.

> **Autorisation obligatoire (ES-01).** Sans confirmation explicite, **aucune requête
> n'est émise** : le dialogue refuse de se fermer et affiche *« Autorisation requise
> (ES-01) »*.

### 6.1 Configurer le scan

1. Cliquez sur **Scanner…** (`Ctrl+N`). Le dialogue **« Lancer un scan actif (cible
   autorisée) »** s'ouvre.
2. **Cible (autorisée, http/https)** : l'adresse à analyser, par exemple
   `https://www.exemple.cm/`.
3. Cochez **« Je confirme explicitement que cette cible est autorisée »**.
4. **Durée maximale (0 = aucune)** : `0` = aucune limite (valeur par défaut). Sinon,
   indiquez une durée en secondes (0 à 3600) ; à l'expiration, le scan se termine
   proprement en gardant ce qu'il a trouvé.
5. **Profondeur de crawl (0 = aucune)** : `0` = pas de borne de profondeur. Attention :
   le crawl reste plafonné à **40 pages** par défaut (§6.5).
6. **Types de test (optionnel)** : laissez vide pour exécuter **toutes** les détections
   non destructives, ou restreignez la liste (annexe C). Le champ attend des
   identifiants techniques séparés par des virgules : `headers,clickjacking,cors,tls`.
7. Cliquez sur **OK**.

> **[CAPTURE 06 — Dialogue « Lancer un scan actif (cible autorisée) »]**
> Fichier attendu : `docs/figures/gui_06_scan.png` · Taille : 900 × 520 px ·
> Sujet : dialogue de scan avec la cible, la case d'autorisation cochée, la durée et la
> profondeur à 0, et le champ des types de test vide.

### 6.2 Suivre le déroulement

Pendant le scan, la fenêtre reste **entièrement utilisable** : vous pouvez filtrer,
ouvrir un constat, redimensionner la fenêtre. Les constats **apparaissent au fil de
l'eau** (rafraîchissement automatique toutes les 2 secondes).

Les deux onglets du bas se remplissent :

- **Progression** — une barre d'avancement, l'étape en cours (« Scan en cours. ») et un
  journal d'opérations (GET, TLS, crawl, détection…). En cas d'échec, l'étape devient
  « Échec du scan — voir le journal. » ;
- **Historique des requêtes** — chaque requête HTTP émise : numéro, horodatage
  d'envoi, horodatage de réception, méthode, URL, code et raison. C'est le journal
  « History » de l'interface d'OWASP ZAP, repris à l'identique.

> **[CAPTURE 07 — Scan en cours : onglet « Historique des requêtes »]**
> Fichier attendu : `docs/figures/gui_07_historique.png` · Taille : 1400 × 800 px ·
> Sujet : onglet « Historique des requêtes » rempli pendant un scan, avec la colonne
> « Code » et la colonne « Raison ».

### 6.3 Interrompre un scan

Le bouton **Arrêter** (`Ctrl+.`) n'est actif que **pendant** un scan. Il arrête le scan
**proprement** : les constats **déjà trouvés sont conservés** et le journal affiche
« Arrêt demandé — fin propre du scan… ». C'est la comportement recommandé face à une
cible lente ou à un déclenchement d'alerte de volume.

### 6.4 À la fin du scan

Une boîte de bilan s'affiche :

```
Scan terminé.
12 constat(s) relevé(s) sur https://www.exemple.cm/.
```

Trois cas notables :

- **La cible a bloqué le scanner** (pare-feu applicatif, protection anti-robot) :
  un avertissement explicite est ajouté :
  `⚠ AVERTISSEMENT : la cible semble bloquer le scanner (…). Le bilan est incomplet —
  réessayez plus tard ou depuis une autre adresse IP.`
  **Ne concluez alors pas que le site est sain** : réessayez plus tard, depuis une autre
  adresse IP, ou avec un débit plus faible.
- **Arrêt manuel** : la mention « Arrêt manuel : les constats déjà trouvés sont
  conservés. » est ajoutée au bilan.
- **Aucun constat** : le message l'indique. Vérifiez d'abord l'absence d'avertissement
  de blocage avant de conclure quoi que ce soit.

Rappel : les constats issus du scan sont au mieux « Probable ». À vous de les valider
(§5).

### 6.5 Ce que le scan explore réellement

| Paramètre | Valeur par défaut | Effet |
|---|---|---|
| Pages crawlées | **40** | Échantillon borné, pour une durée prévisible. Pas d'exhaustivité : sur un gros site, une partie des pages n'est pas visitée. |
| Profondeur de crawl | aucune borne | Le crawl descend aussi loin que le permettent les liens, tant que la limite de 40 pages n'est pas atteinte. |
| Durée maximale | aucune | Le scan s'arrête quand le crawl a épuisé ses pages, ou quand vous l'arrêtez. |
| Mode | non destructif | Sondes GET bénignes, charges inoffensives, TLS vérifié. |
| Requêtes | 0,05 s d'intervalle | À augmenter sur une cible sensible (`--delay` en CLI). |

Ces bornes sont modifiables **en ligne de commande** (`--max-pages`, `--max-duration`,
`--delay`) mais **pas** depuis l'application : c'est une limite connue de la version
0.1.0 (annexe H).

---

## 7. Corréler les résultats

La corrélation croise les constats d'une même cible, applique le scoring de confiance
et pose les statuts intermédiaires.

1. Cliquez sur **Corréler** (`Ctrl+K`). Le dialogue **« Corréler les résultats »** s'ouvre.
2. **Cible (optionnel)** : laissez vide pour traiter **toutes** les cibles, ou saisissez
   un libellé précis.
3. **Ré-observer les URLs des constats importés (détecter les faux positifs)** : case
   **cochée par défaut**. Elle lance une vérification de disponibilité des ressources
   citées par les constats : une ressource introuvable (**404/410**) place le constat en
   « Potentiel faux positif ». C'est une opération *best-effort* : en l'absence de
   réseau, les constats restent tels quels.
4. Cliquez sur **OK**.

Message de fin :

```
Corrélation terminée.
12 constat(s) corrélé(s) — 9 probable(s), 3 potentiel(s) faux positif(s).
```

> **[CAPTURE 08 — Dialogue « Corréler les résultats »]**
> Fichier attendu : `docs/figures/gui_08_correlation.png` · Taille : 760 × 320 px ·
> Sujet : dialogue de corrélation, champ cible vide, case de ré-observation cochée.

> **À LIRE** — La corrélation **ne touche jamais** un constat déjà **Confirmé** par un
> analyste, ni les constats produits par le scan actif de Tscan : corréler ne
> rétrograde pas une décision acquise. C'est une garantie importante dans un travail
> d'équipe : un collègue a confirmé un constat, votre corrélation ne l'annulera pas.

---

## 8. Générer un rapport

1. Cliquez sur **Rapport…** (`Ctrl+R`). Le dialogue **« Générer un rapport »** s'ouvre.
2. **Fichier de sortie** : cliquez sur **Parcourir…**. Le sélecteur propose par défaut
   `tscan_report.html` et accepte `*.html` et `*.md`.
3. **Format** : **HTML** (recommandé — mise en page complète, s'ouvre dans un
   navigateur) ou **Markdown** (texte structuré, versionnable, réutilisable).
4. **Cible (optionnel)** : vide = toutes les cibles.
5. Cliquez sur **OK**.

```
Rapport généré.
12 constat(s) dans le rapport, écrit dans C:\Users\moi\Documents\rapport.html.
```

> **Note** — Si vous choisissez **Markdown**, le nom de fichier proposé reste
> `tscan_report.html` : renommez-le en `.md` (le contenu produit est bien du Markdown).
> C'est une limite connue de la 0.1.0 (annexe H).

Le rapport comprend :

- un **résumé chiffré** (nombre de constats par gravité et par statut) ;
- le **détail de chaque constat** : gravité, statut, score, emplacement, description,
  preuves, explication du score et **recommandations sourcées** (OWASP / CWE) ;
- une section **« Méthodologie anti-faux-positifs »** qui décrit les contrôles
  exécutés (sentinelle, analyse différentielle, re-vérification).

Le rapport HTML s'ouvre directement dans un navigateur ; il est **autonome** (styles
embarqués) et partageable en l'état.

> **[CAPTURE 09 — Rapport HTML ouvert dans un navigateur]**
> Fichier attendu : `docs/figures/gui_09_rapport_html.png` · Taille : 1400 × 1000 px ·
> Sujet : rapport HTML Tscan ouvert dans un navigateur, résumé chiffré en haut et
> tableau des constats en dessous.

---

## 9. Thème, fenêtre et préférences

Cliquez sur **Thème clair / Thème sombre** (`Ctrl+T`). L'interface bascule
**immédiatement**, sans redémarrage. Le libellé du bouton annonce toujours le thème
**vers lequel** vous allez basculer (« Thème clair » signifie « vous êtes en sombre »).

Ce qui est mémorisé automatiquement :

| Élément | Comportement |
|---|---|
| Thème (clair / sombre) | Conservé et réappliqué au prochain lancement |
| Taille et position de la fenêtre | Restaurées au lancement |
| Position du séparateur liste / détail | Restaurée au lancement |

> **Note** — Les **filtres** (recherche, statut, gravité, cible) ne sont **pas**
> mémorisés : ils repartent à zéro à chaque lancement. C'est un choix : un filtre
> oublié pourrait vous faire croire qu'une cible est vide.

---

## 10. Fonctionner hors-ligne et protéger ses données

### 10.1 Ce qui fonctionne sans Internet

Tout, sauf deux commandes :

| Fonctionnalité | Réseau ? |
|---|---|
| Import de rapports | Non (lecture de fichier) |
| Corrélation, scoring | Non |
| Scan actif | Non (le réseau utilisé est celui de la **cible**, pas Internet) |
| Consultation, correction de statut | Non |
| Génération de rapport | Non |
| `lookup-cve` (recherche de CVE) | **Oui** — API NVD, sauf avec `--offline` |
| `update-kev` (catalogue CISA) | **Oui** — téléchargement explicite |

Les recherches de CVE sont **mises en cache localement** : une fois le cache constitué,
`lookup-cve --offline` relit le cache sans réseau, et les commandes de scan peuvent
s'appuyer sur la base de connaissances locale.

### 10.2 Vie privée

- **Aucune** donnée de scan n'est transmise à un tiers.
- Les seuls échanges Internet sont ceux de `lookup-cve` (NVD) et `update-kev` (CISA),
  déclenchés **explicitement** par vous, et limités à la requête que vous saisissez.
- Toutes les données restent sur votre poste, dans `%USERPROFILE%\.tscan` (annexe D).
- L'application ne collecte aucune télémétrie, n'envoie de rapport à personne et ne
  crée de compte utilisateur nulle part.

### 10.3 Sauvegarder et restaurer

| Besoin | Méthode |
|---|---|
| Sauvegarder | Copiez `%USERPROFILE%\.tscan\tscan.db` (constats, preuves, historique d'audit) |
| Restaurer | Replacez le fichier `tscan.db` dans `%USERPROFILE%\.tscan\` |
| Transférer vers un autre poste | Copiez le fichier `.db` puis installez Tscan sur l'autre poste |

> **Astuce** — Une sauvegarde de `tscan.db` vaut **traçabilité de l'audit** : elle
> conserve l'historique de vos verdicts. En cas de contrôle, c'est cette preuve qui
> atteste la démarche d'analyse.

---

# Partie II — La ligne de commande

## 11. Préparer la console

Ouvrez **Tscan (invite de commandes)** depuis le menu Démarrer, ou une console
quelconque si vous avez coché l'option « PATH » à l'installation.

```bash
tscan version
tscan --help
tscan scan --help
```

Pour travailler depuis les sources :

```bash
.venv\Scripts\activate
tscan version
```

La console est forcée en **UTF-8** au démarrage : les accents et les symboles des
messages s'affichent correctement, y compris lorsque la sortie est redirigée vers un
fichier.

## 12. Vue d'ensemble des commandes

| Commande | Rôle | Réseau |
|---|---|---|
| `tscan version` | Afficher la version | Non |
| `tscan init-db` | Initialiser la base locale (idempotent) | Non |
| `tscan import FICHIER` | Importer un rapport externe | Non (`--rex` : oui) |
| `tscan correlate` | Corréler et scorer | Non (`--rex` : oui) |
| `tscan list` | Lister les constats | Non |
| `tscan show ID` | Détail d'un constat (preuves, score, historique) | Non |
| `tscan correct ID` | Corriger manuellement un statut | Non |
| `tscan scan CIBLE` | Lancer un scan actif autorisé | Cible uniquement |
| `tscan report` | Générer un rapport | Non |
| `tscan lookup-cve` | Rechercher les CVE d'un composant | **Oui** (`--offline` : non) |
| `tscan update-kev` | Synchroniser le catalogue CISA KEV | **Oui** |

## 13. `import` — importer un résultat externe

```bash
tscan import FICHIER --format FORMAT --target "CIBLE" [--rex]
```

| Option | Valeurs | Description |
|---|---|---|
| `--format`, `-f` | `nuclei`, `zap`, `nessus`, `openvas` | Format du fichier source (**obligatoire**) |
| `--target`, `-t` | texte libre | Libellé de la cible concernée (**obligatoire**) |
| `--rex` | fanion | Après l'import, lance une ré-observation active et corrèle les deux sources |

```bash
# Import simple d'un rapport ZAP
tscan import rapport-zap.json --format zap --target "https://www.exemple.cm/"

# Import Nuclei avec ré-observation active
tscan import nuclei.jsonl --format nuclei --target "https://www.exemple.cm/" --rex
```

Sortie :

```
Import terminé : 3 résultat(s) importé(s) depuis zap (scan #1).
```

Avec `--rex`, le bilan de corroboration suit :

```
Ré-observation terminée (scan actif #2) : 3 constat(s) importé(s) — 2 corroboré(s),
1 potentiel(s) faux positif(s), 0 non concluant(s) (revue analytique requise, RF-12).
```

Si la cible refuse la ré-observation, un avertissement est écrit **sur la sortie
d'erreur** :

```
⚠ AVERTISSEMENT : la cible a refusé la ré-observation active (…). Le bilan est
sous-estimé : peu de constats ont pu être produits pour comparer — réessayez plus
tard ou depuis une autre adresse IP (ES-05).
```

> **À LIRE** — `--rex` envoie de vraies requêtes à la cible : fournir un import pour une
> cible et demander `--rex` **vaut confirmation** que vous êtes autorisé.

## 14. `correlate` — corréler et scorer

```bash
tscan correlate [--target "CIBLE"] [--rex]
```

| Option | Description |
|---|---|
| `--target`, `-t` | Limiter la corrélation à une cible (par défaut : toutes) |
| `--rex` | Ré-observer par URL les constats importés non corroborés : une ressource introuvable (404/410) place le constat en « potentiel faux positif » (best-effort) |

```bash
tscan correlate --target "https://www.exemple.cm/"
```

Sortie :

```
Corrélation terminée : 12 résultat(s) traité(s) (9 probable(s), 3 en attente de revue).
```

## 15. `list` — lister les constats

```bash
tscan list [--target "CIBLE"] [--status STATUT]
```

```bash
tscan list
tscan list --target "https://www.exemple.cm/" --status probable
```

Sortie (colonnes : identifiant, statut, score, gravité, catégorie, titre) :

```
#1    [probable                 ] score=0.60  medium   csrf                      Absence de Jetons Anti-CSRF
#6    [potential_false_positive ] score=--    medium   security_misconfiguration Content Security Policy (CSP) Header Not Set
#10   [probable                 ] score=0.70  low      security_misconfiguration Cookie No HttpOnly Flag
```

> **Note** — Le score `--` signale un constat **sans score calculé** (par exemple un
> constat classé « potentiel faux positif » par simple indisponibilité de ressource) :
> ce n'est pas une erreur.

## 16. `show` — détailler un constat

```bash
tscan show 1
```

Sortie réelle :

```
#1 -- Absence de Jetons Anti-CSRF
  Catégorie   : csrf
  Gravité     : medium
  Statut      : probable
  Score       : 0.6
  Cible       : https://www.otakutique.com (source : zap)
  Emplacement : https://www.otakutique.com/
  Explication du score :
    - Score de base de la règle RULE-CSRF-001 (Absence de protection CSRF sur un
      formulaire sensible) : 0.60
    - Score final 0.60 -> statut Probable (seuil : 0.55)
  Historique des statuts :
    - unvalidated -> probable par tscan_engine
```

C'est la commande de **contrôle** : elle montre le raisonnement complet du moteur, la
source du constat et l'historique de ses statuts.

## 17. `correct` — corriger un statut

```bash
tscan correct ID --status STATUT [--reason "MOTIF"]
```

Statuts acceptés : `unvalidated`, `probable`, `potential_false_positive`, `confirmed`,
`false_positive`.

```bash
tscan correct 42 --status confirmed --reason "Reproduit manuellement en laboratoire"
tscan correct 43 --status false_positive --reason "Page de connexion, jeton bien présent"
```

Sortie :

```
Résultat #42 : statut corrigé de probable vers confirmed.
```

Le **nom d'utilisateur Windows**, l'**horodatage** et le **motif** sont enregistrés dans
l'historique du constat. Un statut inconnu est refusé, avec la liste des statuts
valides.

## 18. `scan` — scanner une cible autorisée

```bash
tscan scan CIBLE --authorized [options]
```

| Option | Défaut | Description |
|---|---|---|
| `--authorized` | *(obligatoire)* | Confirme explicitement que la cible est autorisée. Sans elle, **aucune requête** n'est émise |
| `--max-duration`, `-d` | aucune limite | Durée maximale en secondes ; le scan se clôture proprement en conservant les constats trouvés |
| `--max-depth` | 0 (sans borne) | Profondeur maximale du crawl |
| `--max-pages` | 40 | Nombre maximal de pages crawlées (`0` = sans borne) |
| `--tests` | toutes | Restreint les familles de détection (annexe C) |
| `--delay` | 0,05 s | Délai entre deux requêtes |

```bash
# Scan complet d'une cible autorisée
tscan scan https://www.exemple.cm/ --authorized

# Scan borné : 10 minutes, 20 pages, débit modéré
tscan scan https://www.exemple.cm/ --authorized --max-duration 600 --max-pages 20 --delay 0.2

# Scan restreint à la configuration de sécurité
tscan scan https://www.exemple.cm/ --authorized --tests headers,clickjacking,cors,tls

# Crawl exhaustif (attention à la charge)
tscan scan https://www.exemple.cm/ --authorized --max-pages 0
```

Déroulement d'un scan, dans l'ordre :

1. **reconnaissance** — état HTTP de la racine, TLS, technologies détectées ;
2. **crawl borné** — exploration des pages selon les bornes choisies ;
3. **détections par famille** — en-têtes, clickjacking, BAC, composants, XSS, CSRF,
   SQLi, fichiers sensibles, listing, CORS, TLS, cookies, WAF, CSP, SRI… ;
4. **re-vérification active** — chaque constat « Probable » est retesté ;
5. **clôture** — bilan, technologies, résultats triés par gravité, avertissement si la
   cible a bloqué.

Sortie typique :

```
Scan actif #4 terminé en 87.3s sur https://www.exemple.cm/.
Re-vérification (RF-23) : 9 constat(s) reproductible(s), 3 potentiel(s) faux positif(s).
Aucun constat n'est automatiquement Confirmé : la confirmation finale relève de la
revue de l'analyste (RF-12).
Technologies détectées :
  - nginx 1.24.0
  - PHP 8.2
Résultats de sécurité (12) :
  [high] Missing Anti-clickjacking Header  (https://www.exemple.cm/)
  [medium] Absence de Jetons Anti-CSRF  (https://www.exemple.cm/login)
```

**Interruption** : `Ctrl+C` arrête le scan proprement ; les constats déjà enregistrés sont
conservés et le bilan indique le nombre sauvé :

```
Scan actif #4 interrompu par l'utilisateur après 42.1s — 7 constat(s) déjà enregistré(s).
```

## 19. `report` — générer un rapport

```bash
tscan report [--target "CIBLE"] [--format html|markdown] [--output CHEMIN]
```

| Option | Défaut | Description |
|---|---|---|
| `--target`, `-t` | toutes | Limiter le rapport à une cible |
| `--format`, `-f` | `html` | `html` ou `markdown` |
| `--output`, `-o` | affiché à l'écran | Fichier de sortie |

```bash
# Rapport HTML pour toutes les cibles
tscan report --output rapport.html

# Rapport Markdown restreint à une cible
tscan report --target "https://www.exemple.cm/" --format markdown --output rapport.md
```

Sans `--output`, le rapport est **affiché dans le terminal** (utile pour une chaîne de
traitement). Un format inconnu est refusé avec un message explicite.

## 20. `lookup-cve` et `update-kev` — base de connaissances

```bash
# Rechercher les CVE connues d'un composant (interroge NVD puis met en cache)
tscan lookup-cve "jquery 1.11.0"

# Sans réseau : relire uniquement le cache local
tscan lookup-cve "jquery 1.11.0" --offline

# Synchroniser le catalogue CISA KEV (vulnérabilités activement exploitées)
tscan update-kev
```

Sortie :

```
3 CVE trouvée(s) pour 'jquery 1.11.0' :
  - CVE-2020-11022 [MEDIUM] (CVSS 5.7) : Cross-site Scripting (XSS) in jQuery...
```

Ces données alimentent la détection **« Composants vulnérables »** du scan actif : un
composant reconnu et associé à une CVE connue remonte avec un score renforcé.

> **À LIRE** — Tscan **ne contacte jamais** CISA ou la NVD automatiquement. Ces deux
> commandes sont les seules qui sortent sur Internet, et elles ne transmettent que la
> chaîne que vous saisissez (un nom de composant), jamais vos constats.

## 21. Deux scénarios complets, de bout en bout

### 21.1 Scénario A — fiabiliser un rapport existant

```bash
# 1. Importer le rapport ZAP
tscan import rapport-zap.json --format zap --target "https://www.exemple.cm/"

# 2. Importer un second rapport pour la même cible
tscan import nuclei.jsonl --format nuclei --target "https://www.exemple.cm/"

# 3. Corréler et scorer les constats de cette cible
tscan correlate --target "https://www.exemple.cm/" --rex

# 4. Lister ce qui reste à traiter
tscan list --target "https://www.exemple.cm/" --status probable

# 5. Détail d'un constat (preuves, explication du score)
tscan show 12

# 6. Verdict d'analyste, avec motif
tscan correct 12 --status confirmed --reason "Reproduit manuellement en laboratoire"

# 7. Rapport final
tscan report --target "https://www.exemple.cm/" --output rapport-final.html
```

### 21.2 Scénario B — état indépendant d'une cible

```bash
# 1. Scan autorisé, borné dans le temps
tscan scan https://www.exemple.cm/ --authorized --max-duration 600 --delay 0.2

# 2. Contrôle des constats les plus graves
tscan list --status probable

# 3. Re-vérification d'un constat précis
tscan show 8

# 4. Mise à jour du verdict
tscan correct 8 --status false_positive --reason "WAF en place, page non atteignable"

# 5. Rapport
tscan report --output etat-cible.html
```

## 22. Automatisation, scripts et codes de sortie

### 22.1 Codes de sortie

| Code | Signification |
|---|---|
| `0` | Opération réussie |
| `1` | Erreur : fichier introuvable, format inconnu, cible invalide, type de test inconnu, statut invalide, échec réseau |

Toute erreur est écrite **sur la sortie d'erreur** (`stderr`), ce qui permet de
distinguer un vrai échec d'un message d'information dans un script.

### 22.2 Exemple de script de recette

```bash
#!/usr/bin/env bash
set -euo pipefail

CIBLE="https://www.exemple.cm/"
RAPPORT="rapport-$(date +%Y%m%d-%H%M).html"

tscan import rapport-zap.json --format zap --target "$CIBLE"
tscan correlate --target "$CIBLE"
tscan report --target "$CIBLE" --output "$RAPPORT"

echo "Rapport disponible : $RAPPORT"
```

### 22.3 Bonnes pratiques d'automatisation

- **Always** passer par `--target` : sans lui, la commande agit sur **toutes** les
  cibles de la base.
- **Toujours** fournir `--authorized` : c'est la trace de l'autorisation dans vos
  scripts.
- **Isoler** les bases de test : la base vit dans le dossier utilisateur
  (`%USERPROFILE%\.tscan\tscan.db`). Pour travailler à côté sans y toucher, redirigez
  le dossier utilisateur de la session (`USERPROFILE` sous Windows, `HOME` sous
  Linux/macOS) vers un répertoire jetable — c'est le mécanisme utilisé par les scripts
  de démonstration fournis. Un environnement de recette ne doit pas mélanger ses
  constats avec ceux de production.
- **Conserver** les sorties : `tscan list > constats-$(date +%F).txt` donne un
  instantané auditable de l'état d'une cible.

---

# Annexes

## A. Raccourcis clavier

### Application desktop

| Action | Raccourci |
|---|---|
| Importer… | `Ctrl+O` |
| Scanner… | `Ctrl+N` |
| Corréler | `Ctrl+K` |
| Rapport… | `Ctrl+R` |
| Arrêter le scan | `Ctrl+.` (actif pendant un scan) |
| Actualiser | `F5` |
| Basculer le thème | `Ctrl+T` |
| Changer d'onglet du panneau de détail | `←` / `→` (barre d'onglets focalisée) |

### Ligne de commande

| Action | Raccourci |
|---|---|
| Interrompre un scan | `Ctrl+C` |
| Aide d'une commande | `tscan <commande> --help` |
| Complétion du shell | `tscan --install-completion` |

## B. Statuts, scores et qui les pose

| Statut | Score associé | Qui le pose |
|---|---|---|
| Non validé (`unvalidated`) | — (souvent `0.50` à l'import) | Le logiciel, à l'import |
| Probable (`probable`) | 0,55 à 0,85 selon la règle et la corroboration | Le logiciel (import corrélé ou scan) |
| Potentiel faux positif (`potential_false_positive`) | 0,20 | Le logiciel (ré-observation) ou vous |
| Confirmé (`confirmed`) | 0,95 | **Vous uniquement** |
| Faux positif (`false_positive`) | 0,00 | **Vous uniquement** |

Règles complémentaires :

- après une re-vérification **réussie**, le score est renforcé mais **plafonné à 0,85** et
  le statut reste « Probable » ;
- un constat **contredit** (fait décisif absent) passe en « Potentiel faux positif » ;
- la corrélation **ne rétrograde jamais** un statut « Confirmé » ni un constat issu du
  scan actif.

## C. Types de test disponibles

Valeurs acceptées par l'option `--tests` (CLI) et par le champ « Types de test »
(interface), séparées par des virgules :

```
recon, fingerprint, headers, clickjacking, bac, components, xss, csrf, sqli,
sensitive-files, directory-listing, cors, tls, cookies, waf, csp, sri, xdomain-js,
timestamp, security-headers, big-redirect, permissions-policy, modern-web-app,
header-notset, zap-passives, path-traversal, open-redirect, cmd-injection, ssti,
ssrf, header-injection, weak-hash
```

| Type | Ce qu'il vérifie |
|---|---|
| `recon` | État HTTP de la racine, technologies, TLS |
| `fingerprint` | Identification précise des composants et versions |
| `headers` | En-têtes de sécurité (CSP, HSTS, X-Frame-Options…) |
| `clickjacking` | Absence de protection anti-clickjacking |
| `bac` | Contrôle d'accès (contrôle d'accès horizontal/vertical) |
| `components` | Composants détectés et CVE connues |
| `xss` | XSS réfléchi (marqueurs inoffensifs) |
| `csrf` | Absence de jetons anti-CSRF sur les formulaires sensibles |
| `sqli` | SQLi error-based (marqueurs inoffensifs) |
| `sensitive-files` | Fichiers sensibles exposés (`.env`, sauvegardes…) |
| `directory-listing` | Listes de répertoires activées |
| `cors` | Configuration CORS trop permissive |
| `tls` | TLS faible (protocole, cipher) |
| `cookies` | Drapeaux `Secure` / `HttpOnly` / `SameSite` |
| `waf` | Présence d'un WAF (informations sur la posture) |
| `csp` | Définitions CSP permissives |
| `sri` | Attributs SRI manquants |
| `xdomain-js` | Scripts cross-domain sans SRI |
| `timestamp` | Informations de version horodatée exposées |
| `security-headers` | En-têtes de sécuritéadditionnels |
| `big-redirect` | Redirections vers des domaines externes |
| `permissions-policy` | En-tête Permissions-Policy manquant |
| `modern-web-app` | Contrôles propres aux applications modernes |
| `header-notset` | En-têtes de sécurité entièrement absents |
| `zap-passives` | Règles passives alignées sur les titres OWASP ZAP |
| `path-traversal` | Traversée de chemin |
| `open-redirect` | Redirection ouverte |
| `cmd-injection` | Injection de commande |
| `ssti` | Injection de template côté serveur |
| `ssrf` | SSRF (sans trafic sortant : URL de boucle locale de la cible) |
| `header-injection` | Injection d'en-tête |
| `weak-hash` | Hachages faibles |

Sans restriction, **toutes** les familles non destructives sont exécutées. Un type
inconnu est refusé, avec la liste des types valides.

## D. Où sont mes données

| Élément | Emplacement |
|---|---|
| Base de données (constats, preuves, historique, caches CVE/KEV) | `%USERPROFILE%\.tscan\tscan.db` |
| Préférences d'interface (thème, géométrie) | Registre Windows : `HKEY_CURRENT_USER\Software\Tscan\Tscan` |
| Règles de détection et base de connaissances | Embarquées dans l'application (lecture seule) |
| Rapports générés | Au chemin que vous choisissez |

Points à retenir :

- toutes les données restent **sur votre poste** ; aucune donnée de scan n'est transmise
  à un tiers sans action explicite ;
- pour **sauvegarder**, copiez `tscan.db` ;
- la **désinstallation ne supprime pas** `%USERPROFILE%\.tscan` : supprimez ce dossier à
  la main si vous voulez effacer définitivement vos données ;
- la variable d'environnement `TSCAN_SETTINGS_DIR` redirige les préférences vers un
  fichier `tscan.ini` isolé (utile pour les tests automatisés) ;
- la base de données suit le dossier utilisateur de la session : rediriger
  `USERPROFILE` (Windows) ou `HOME` (Linux/macOS) suffit à isoler un environnement de
  recette sans toucher à vos données réelles.

## E. Référence des messages de l'application

### E.1 Messages de confirmation

| Contexte | Message |
|---|---|
| Import | `Import terminé : N résultat(s) importé(s) depuis SOURCE (scan #ID).` |
| Import + ré-observation | `Ré-observation (scan actif #ID) : N constat(s) importé(s) — R corroboré(s), P potentiel(s) faux positif(s), NC non concluant(s) (revue analytique, RF-12).` |
| Scan | `Scan terminé.` + `N constat(s) relevé(s) sur CIBLE.` |
| Scan arrêté | `Arrêt manuel : les constats déjà trouvés sont conservés.` |
| Corrélation | `Corrélation terminée.` + `N constat(s) corrélé(s) — P probable(s), F potentiel(s) faux positif(s).` |
| Rapport | `Rapport généré.` + `N constat(s) dans le rapport, écrit dans CHEMIN.` |

### E.2 Avertissements

| Contexte | Message |
|---|---|
| Cible bloquante (scan) | `⚠ AVERTISSEMENT : la cible semble bloquer le scanner (…). Le bilan est incomplet — réessayez plus tard ou depuis une autre adresse IP.` |
| Cible bloquante (ré-observation) | `⚠ AVERTISSEMENT : la cible a refusé la ré-observation active (…). Le bilan est sous-estimé — réessayez plus tard ou depuis une autre adresse IP.` |
| Arrêt manuel | Journal : `Arrêt demandé — fin propre du scan…` |

### E.3 Erreurs

| Titre | Message | Cause |
|---|---|---|
| **Champ requis** | `Sélectionnez un fichier à importer.` | Import sans fichier |
| **Champ requis** | `Indiquez la cible concernée.` | Import sans cible |
| **Champ requis** | `Précisez une cible (URL http/https).` | Scan sans cible |
| **Champ requis** | `Choisissez un fichier de sortie.` | Rapport sans fichier |
| **Autorisation requise (ES-01)** | `Confirmez explicitement que la cible est autorisée avant de scanner.` | Case d'autorisation non cochée |
| **Erreur** | `TypeErreur : message de l'exception` | Toute exception remontée par la tâche |
| *(panneau de progression)* | `Échec du scan — voir le journal.` | Erreur pendant le scan |

### E.4 États vides

| État | Message |
|---|---|
| Base vide | `Aucun constat en base.` / `« Importer… » charge un résultat de scanner.` |
| Filtres sans résultat | `Aucun constat ne correspond aux filtres actifs.` / `« Réinitialiser » affiche à nouveau toute la base.` |
| Panneau de détail | `(aucun résultat sélectionné)`, `(aucune description)`, `(aucune preuve)`, `(aucune explication)`, `(aucun historique)` |
| Journal de progression | `Prêt.` puis `Scan en cours.` ; placeholder : `Le déroulement du scan (GET /app, crawl, détections…) apparaîtra ici.` |

## F. Dépannage

**Le scan affiche « 0 constat » : ma cible est-elle vraiment saine ?**
Pas nécessairement. Si un avertissement de blocage s'affiche, la cible a refusé le
scanner : le bilan est incomplet. Réessayez plus tard, depuis une autre adresse IP, ou
avec un débit plus faible (`--delay`). Vérifiez aussi que le crawl n'a pas été bloqué
par le nombre de pages (`--max-pages`).

**Pourquoi aucun constat n'est-il « Confirmé » après un scan ?**
C'est volontaire. Le logiciel ne confirme jamais : la confirmation est votre décision
(§5). Un constat bien re-vérifié reste « Probable » avec un score renforcé.

**Un constat est en réalité un faux positif. Que faire ?**
Corrigez-le en « Faux positif » avec une raison (§5 ou `tscan correct`). Il ne sera
plus présenté comme à traiter, et la décision restera tracée.

**Le bouton « Corriger le statut » ne change rien.**
Vérifiez qu'un constat est bien sélectionné dans la liste avant d'appliquer.

**La case d'autorisation bloque le scan.**
C'est un garde-fou. Confirmez explicitement être autorisé sur la cible avant de scanner.

**Le compteur annonce moins de constats que mon rapport.**
Le compteur compte des **lignes regroupées** : une vulnérabilité trouvée sur 15 URL
compte pour une ligne (colonne « Instances »). Le rapport, lui, détaille chaque constat.

**Où trouver le rapport que je viens de générer ?**
À l'emplacement exact indiqué dans la boîte de confirmation. Ouvrez le `.html` dans un
navigateur, le `.md` dans un éditeur de texte.

**Puis-je travailler sans Internet ?**
Oui, pour tout sauf `lookup-cve` et `update-kev` (§10). Import, corrélation, scan,
correction et rapports fonctionnent hors-ligne.

**J'ai installé, mais la commande `tscan` n'est pas reconnue.**
Fermez et rouvrez la console (le `PATH` n'est pris en compte que par les nouvelles
fenêtres), ou passez par le raccourci **Tscan (invite de commandes)**.

**Les accents s'affichent mal dans la console.**
La console est forcée en UTF-8 par l'application ; si vous redirigez vers un fichier,
assurez-vous de l'ouvrir en UTF-8.

**Un import échoue avec « Erreur d'analyse du fichier ».**
Le format annoncé ne correspond pas au contenu (par exemple un rapport ZAP en XML
déclaré comme `zap`). Vérifiez le format réel du fichier et la valeur choisie pour
« Source ».

**Le rapport Markdown s'appelle `tscan_report.html`.**
Limite connue de la 0.1.0 : renommez le fichier en `.md` après génération.

## G. Glossaire

- **Actif / scan actif** — Analyse conduite par Tscan lui-même, avec envoi de requêtes
  à la cible.
- **Cible** — Le système analysé, identifié par un libellé que vous choisissez.
- **CISA KEV** — Catalogue de la CISA des vulnérabilités réellement exploitées.
- **CORS** — Mécanisme de partage de ressources entre origines.
- **Constat (Finding)** — Un résultat de sécurité : une vulnérabilité constatée à un
  endroit précis d'une cible.
- **Corroboration** — Un constat vu par au moins deux sources (deux scanners, ou un
  scanner et Tscan).
- **Corrélation** — Recoupement de constats issus de plusieurs sources, avec calcul
  d'un score de confiance.
- **Crawl** — Exploration automatique des pages d'un site par Tscan.
- **CVE** — Référence internationale d'une vulnérabilité connue.
- **CVSS** — Score de criticité normalisé d'une vulnérabilité.
- **ES-01** — Exigence de sécurité de Tscan : autorisation explicite avant tout scan
  actif.
- **Faux positif** — Un constat qui, après vérification, n'est pas une vraie
  vulnérabilité.
- **Preuve (evidence)** — Élément collecté qui étaye un constat (en-tête, extrait de
  réponse, marqueur).
- **RF-xx** — Exigence fonctionnelle du cahier des charges de Tscan.
- **Ré-observation / re-vérification** — Fait de re-tester un constat pour confirmer ou
  infirmer qu'il est toujours présent.
- **Sentinelle** — Sonde de référence envoyée par Tscan pour détecter les réponses
  « factices » (soft-404) des scanners.
- **Statut** — État de validation d'un constat (Non validé, Probable, Potentiel faux
  positif, Confirmé, Faux positif).
- **WAF** — Web Application Firewall (pare-feu applicatif).

## H. Limites connues de la version 0.1.0

| Limite | Conséquence | Contournement |
|---|---|---|
| Le crawl est plafonné à **40 pages** et ce plafond n'est pas réglable depuis l'interface | Un site large n'est pas couvert intégralement | Utilisez `--max-pages 0` en CLI |
| Le champ « Types de test » de l'interface attend des identifiants techniques (`headers`, `xss`…), alors que son aide textuelle suggère une syntaxe libre | Un type mal orthographié est refusé | Copiez les identifiants de l'annexe C |
| Le nom de fichier proposé pour un rapport Markdown reste `tscan_report.html` | Extension incohérente | Renommez le fichier |
| La profondeur de crawl n'est pas bornée mais la **profondeur de détection** l'est | Comportement asymétrique peu intuitif | `--max-depth` en CLI |
| Les filtres ne sont pas mémorisés entre deux lancements | À ressaisir | — |
| Aucun graphique ni export CSV/SARIF/PDF | Reporting à faire en aval | Une évolution est prévue (perspectives post-stage) |
| La barre de progression reste souvent à 0 % (les étapes ne publient pas toutes de pourcentage) | Impression de blocage | Se fier au journal et à l'historique des requêtes |
| Pas de barre de menus ni de barre d'état | Les raccourcis sont le seul repère | Annexe A |
| L'acteur enregistré en correction manuelle est `analyste_gui` (mode graphique) | Moins fin que le nom d'utilisateur en CLI | Préférer la CLI pour une traçabilité nominative |
| Aucun test d'interface automatisé de bout en bout | La recette GUI reste manuelle | Procédure de recette fournie |

## I. Captures d'écran à réaliser

Liste de référence pour produire les illustrations de ce manuel. Toutes les captures
sont à déposer dans `docs/figures/`, au format PNG.

| N° | Fichier | Sujet | Taille conseillée |
|---|---|---|---|
| 01 | `gui_01_fenetre_principale.png` | Fenêtre principale, thème sombre, liste vide | 1440 × 900 |
| 02 | `gui_02_fenetre_principale.png` | Fenêtre principale annotée (zones ① à ⑤) | 1600 × 900 |
| 03 | `gui_03_import.png` | Dialogue d'import renseigné | 900 × 480 |
| 04 | `gui_04_detail_constat.png` | Panneau de détail, onglet « Explication du score » | 1200 × 700 |
| 05 | `gui_05_correction_statut.png` | Onglet « Corriger le statut » | 900 × 560 |
| 06 | `gui_06_scan.png` | Dialogue de scan actif | 900 × 520 |
| 07 | `gui_07_historique.png` | Onglet « Historique des requêtes » rempli | 1400 × 800 |
| 08 | `gui_08_correlation.png` | Dialogue de corrélation | 760 × 320 |
| 09 | `gui_09_rapport_html.png` | Rapport HTML dans un navigateur | 1400 × 1000 |
| 10 | `gui_10_theme_clair.png` | Interface en thème clair | 1440 × 900 |

Bonnes pratiques : capturez sur un écran de 1920 × 1080 avec un facteur d'échelle de
100 % ; masquez les noms d'utilisateur et les URL internes sensibles ; gardez le même
jeu de constats d'une capture à l'autre pour que le lecteur suive le fil.

## J. Checklist de recette rapide

À passer en revue après une installation ou une mise à jour (10 minutes).

| # | Vérification | Attendu |
|---|---|---|
| 1 | `tscan version` | Affiche `Tscan 0.1.0` |
| 2 | `tscan init-db` | `Base de données initialisée : …\tscan.db` |
| 3 | Ouvrir l'application | Fenêtre « Tscan — Analyse de vulnérabilités », thème sombre |
| 4 | Importer un rapport ZAP de test | `Import terminé : N résultat(s) importé(s) depuis zap (scan #1).` |
| 5 | `Ctrl+K` → OK | `Corrélation terminée. N constat(s) corrélé(s)…` |
| 6 | Filtrer par statut et par gravité | Le compteur se met à jour, la liste se réduit |
| 7 | Cliquer sur une ligne | Le panneau de détail s'affiche |
| 8 | Corriger un statut avec une raison | Statut, score et historique mis à jour |
| 9 | `Ctrl+N` sans cocher l'autorisation | Message « Autorisation requise (ES-01) », aucun trafic |
| 10 | Lancer un scan sur une cible de test | Progression, historique des requêtes, constats au fil de l'eau |
| 11 | `Ctrl+.` pendant le scan | Arrêt propre, constats conservés |
| 12 | `Ctrl+R` → rapport HTML | `Rapport généré. N constat(s)…` et fichier ouvrable |
| 13 | `Ctrl+T` | Bascule clair/sombre, mémorisée au relancement |
| 14 | `tscan list` | Les constats de l'interface et de la CLI coïncident |

---

*Manuel d'utilisation Tscan 0.1.0 — ANTIC. Pour le complément technique (architecture,
exigences de sécurité, écarts conception/réalisation), voir `docs/architecture.md` et
`docs/rapport_de_stage.tex`. Pour la procédure de recette détaillée de l'interface, voir
`documentation/guide_test_manuel_gui.md`. Pour le développement et la contribution au
code, voir `docs/guide_utilisateur.md`.*
