"""Évaluation des checks déclaratifs du moteur de scan (semaine 7b, RF-17, RF-20).

Les règles YAML du dossier `rules/` peuvent porter une section `checks:`
facultative : des conditions simples, évaluées par le moteur de scan sur les
réponses HTTP déjà récoltées ou sur des sondes GET bénignes supplémentaires.
C'est la matérialisation du choix d'architecture « checks déclaratifs
hybrides » : les conditions simples vivent dans les règles (modifiables sans
toucher au code), les familles qui exigent une logique de test plus complexe
(XSS, CSRF) restent en code à partir de la semaine 8.

Types de checks supportés :

* `header_absent` : l'en-tête HTTP nommé est absent de la réponse racine
  (Security Misconfiguration, RF-17). Aucune requête supplémentaire.
* `clickjacking`   : ni `X-Frame-Options` ni `Content-Security-Policy` avec
  `frame-ancestors` ne protègent la cible (RF-17). Aucune requête
  supplémentaire.
* `path_status`    : une sonde GET bénigne (non destructive, ES-03) sur un
  chemin donné retourne un statut indicatif d'exposition (par défaut
  200/204/301/302) au lieu d'une réponse protégée (401/403/404) -- Broken
  Access Control basique (RF-20). Une redirection vers une page
  d'authentification (ex : /wp-admin/ -> /wp-login.php) est une protection
  correcte, pas une exposition.

Un check mal formé ou d'un type inconnu interrompt l'évaluation avec une
erreur explicite, au même principe que les autres chargeurs du cœur : un
check de sécurité qui échoue en silence est un risque, pas un détail.
"""

from __future__ import annotations

import random
import re
from dataclasses import dataclass
from difflib import SequenceMatcher
from urllib.parse import urlparse

from bs4 import BeautifulSoup

from tscan_core.knowledge_base.fp_signatures import get_category, load_fp_signatures
from tscan_core.recon.client import RootResponse
from tscan_core.rule_engine.schema import RuleDefinition

# Statuts indicatifs d'une exposition non autorisée pour un `path_status`
# (page livrée au lieu d'un refus) ; les statuts 401/403/404 sont considérés
# comme une protection correcte au niveau du MVP (RF-20). Pour 301/302, la
# destination compte : une redirection vers une page de login est une
# protection (voir `is_path_exposed`), pas une exposition.
EXPOSED_STATUSES = (200, 204, 301, 302)

# En-têtes également couverts par une famille passive dédiée (constat par page
# servie, avec `probe_info` rejouable). Quand la famille correspondante est
# active dans le périmètre, le check déclaratif équivalent de RULE-MISCONFIG-001
# est ignoré : on évite de signaler le même en-tête deux fois (doublon) et on
# conserve la version la plus précise (par page, re-vérifiable). Un en-tête
# absent de cette table (ex. Referrer-Policy) reste couvert par le déclaratif.
_DEDICATED_HEADER_FAMILIES: dict[str, str] = {
    "content-security-policy": "csp",
    "strict-transport-security": "header-notset",
    "x-content-type-options": "header-notset",
    "x-frame-options": "header-notset",
    "permissions-policy": "permissions-policy",
}


def superseded_headers(allowed_tests: frozenset[str] | set[str]) -> set[str]:
    """En-têtes couverts par un module dédié actif (à ignorer en déclaratif).

    Retourne l'ensemble des noms d'en-têtes (minuscules) dont le check
    déclaratif ferait doublon avec une famille passive dédiée active.
    """
    return {
        header
        for header, family in _DEDICATED_HEADER_FAMILIES.items()
        if family in allowed_tests
    }

# Signatures de pages d'authentification : une redirection vers l'une de
# ces pages est la signature d'une ressource PROTÉGÉE (ex : WordPress répond
# 302 /wp-admin/ -> /wp-login.php), pas d'un panneau exposé — classique
# source de faux positif si on se contente de compter le statut de
# redirection. La liste vit dans knowledge/fp_signatures.yaml (catégorie
# `auth_pages`) : elle s'étend sans toucher au code, au même principe que
# les règles du dossier rules/. En l'absence de la catégorie (fichier
# restreint ou ancien), le repli ci-dessous couvre les pages de connexion
# les plus répandues.
_AUTH_CATEGORY_ID = "auth_pages"
_AUTH_FALLBACK_MARKERS = (
    "login",
    "signin",
    "sign-in",
    "log-in",
    "authent",
    "oauth",
    "session",
)
_WAF_CATEGORY_ID = "waf_pages"
_WAF_FALLBACK_MARKERS = (
    "challenge",
    "captcha",
    "just-a-moment",
    "checking-your-browser",
    "attn",
    "denied",
    "accessdenied",
)
_WAF_BODY_MARKERS = (
    "just a moment...",
    "checking your browser before accessing",
    "attention required! | cloudflare",
    "cf-browser-verification",
    "g-recaptcha",
    "h-captcha",
    "ray id:",
)
_fp_sigs = load_fp_signatures()
_auth_category = get_category(_fp_sigs, _AUTH_CATEGORY_ID)
_waf_category = get_category(_fp_sigs, _WAF_CATEGORY_ID)
AUTH_PAGE_MARKERS = _auth_category.path_markers if _auth_category else _AUTH_FALLBACK_MARKERS
WAF_PAGE_MARKERS = _waf_category.path_markers if _waf_category else _WAF_FALLBACK_MARKERS


def _is_auth_page(path: str) -> bool:
    """Détecte qu'un chemin mène vers une page d'authentification."""
    lowered = (path or "").lower()
    return any(marker in lowered for marker in AUTH_PAGE_MARKERS)


def is_waf_block_page(page: RootResponse) -> bool:
    """Détecte une page de blocage WAF / anti-bot via `fp_signatures.yaml` (`waf_pages`)."""
    headers = {str(k).lower(): str(v).lower() for k, v in (page.headers or {}).items()}
    if headers.get("cf-mitigated") == "challenge":
        return True
    final_path = urlparse(page.final_url or "").path.lower()
    if any(marker in final_path for marker in WAF_PAGE_MARKERS):
        return True
    body_lower = (page.body or "")[:8192].lower()
    if any(marker in body_lower for marker in _WAF_BODY_MARKERS):
        return True
    return False


def is_path_exposed(
    page: RootResponse,
    calibration: RootResponse | None = None,
    calibration_token: str | None = None,
) -> bool:
    """Décide si la réponse d'une sonde `path_status` signale une exposition.

    Quatre cas :
    - statut hors 200/204/301/302 (401/403/404…) : protégé, pas d'exposition ;
    - redirection 301/302 vers une page d'authentification (en-tête
      `Location`) : protection correcte, pas d'exposition ;
    - 200/204 atteint après redirection suivie (le client HTTP suit les
      redirections, max 3) alors que la ressource finale est une page de
      login : la ressource initiale est protégée, pas d'exposition ;
    - 200/204 indiscernable de la réponse au chemin-sentinelle (contrôle
      négatif `calibration`, voir `_is_generic_response`) : la cible
      fabrique des soft-404, le statut ne prouve rien — pas de constat.

    Les autres cas (200 direct, redirection vers une ressource quelconque)
    restent indicatifs d'exposition : le constat part en revue analytique.
    """
    if page.status_code not in EXPOSED_STATUSES:
        return False

    if page.status_code in (301, 302):
        location = page.headers.get("location", "")
        redirect_to_auth = bool(location) and _is_auth_page(urlparse(location).path)
        return not redirect_to_auth

    # 200/204 : si la sonde a suivi une redirection et atterrit sur une page
    # d'authentification, la ressource initiale est protégée (le 200 est
    # celui de la page de login, pas celui du panneau).
    final_path = urlparse(page.final_url or "").path
    request_path = urlparse(page.request_url or "").path
    if final_path != request_path and _is_auth_page(final_path):
        return False

    if is_waf_block_page(page):
        return False

    # 200/204 : contrôle négatif. Si la réponse ressemble à celle obtenue
    # sur un chemin inexistant aléatoire (soft-404), l'exposition présumée
    # n'est pas démontrée — on ne conclut pas.
    calibrated = calibration is not None and _is_generic_response(
        page, calibration, calibration_token
    )
    return not calibrated


# --- Sentinelle anti soft-404 (contrôle négatif) -------------------------
# Certains serveurs répondent 200 avec une page générique (accueil,
# recherche, erreur habillée) pour N'IMPORTE quel chemin : un `path_status`
# naïf y verrait des ressources exposées partout. La parade est le contrôle
# négatif : on sonde d'abord un chemin inexistant aléatoire, et toute
# réponse de la cible qui ressemble à celle du contrôle est jugée
# indiscernable du bruit de fond — donc non concluante.

_CALIBRATION_ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789"


def new_calibration_token(length: int = 12) -> str:
    """Jeton aléatoire pour le chemin-sentinelle (ex : tscan-calib-k3v9x2m4qp1z).

    L'aléa empêche de tomber par hasard sur une ressource réelle et rend la
    comparaison de corps fiable : le marqueur ne peut pas figurer dans une
    page générée indépendamment du contrôle.
    """
    return "".join(random.choices(_CALIBRATION_ALPHABET, k=length))


def _tokenize(text: str) -> set[str]:
    """Jeu de mots significatifs d'une page (texte HTML réduit, mots ≥ 4)."""
    stripped = re.sub(r"<[^>]+>", " ", text or "")
    return set(re.findall(r"[a-z0-9]{4,}", stripped.lower()))


def _reflection_fragments(
    response: RootResponse, calibration_token: str | None
) -> tuple[str, ...]:
    """Marqueurs qui trahissent le chemin demandé dans le corps d'une réponse.

    Un serveur à soft-404 ré-écho la requête (« la ressource /x est
    introuvable ») : le jeton-sentinelle et l'URL (ou le chemin) demandés
    apparaissent alors dans le corps. Comparer deux corps sans les retirer
    ferait passer deux pages générées pour des chemins différents pour deux
    ressources réelles — l'inverse du but recherché. Les fragments sont
    listés du plus spécifique au plus court (URL complète, chemin, jeton) :
    retirer le chemin suffit quand il contient déjà le jeton.
    """
    fragments: list[str] = []
    url = (response.request_url or "").rstrip("/")
    if url:
        fragments.append(url)
        path = urlparse(url).path.rstrip("/")
        if path and path != url:
            fragments.append(path)
    if calibration_token:
        fragments.append(calibration_token)
    seen: set[str] = set()
    unique: list[str] = []
    for fragment in fragments:
        if fragment and fragment not in seen:
            seen.add(fragment)
            unique.append(fragment)
    return tuple(unique)


def _strip_reflection(body: str, fragments: tuple[str, ...]) -> str:
    for fragment in fragments:
        body = body.replace(fragment, "")
    return body


_DYNAMIC_TOKEN_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I), "<UUID>"),
    (re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?\b"), "<TS>"),
    (re.compile(r"\b[0-9a-f]{16,}\b", re.I), "<HEX>"),
    (re.compile(r"\b\d{4,}\b"), "<NUM>"),
)


def _normalize_dynamic_tokens(body: str) -> str:
    """Remplace UUID, horodatages, jetons hex et grands nombres pour stabiliser la comparaison."""
    out = body
    for pattern, repl in _DYNAMIC_TOKEN_PATTERNS:
        out = pattern.sub(repl, out)
    return out


def _dom_skeleton(body: str) -> list[str]:
    """Extrait la séquence des balises HTML (squelette DOM) pour la similarité structurelle."""
    if "<" not in body or ">" not in body:
        return []
    soup = BeautifulSoup(body, "html.parser")
    return [tag.name for tag in soup.find_all(True)][:250]


_SPA_MOUNT_RE = re.compile(
    r"""(?:id=["'](?:root|app|__next|__nuxt)["']|data-reactroot|<app-root\b|ng-app\b)""",
    re.I,
)


def is_spa_shell(body: str) -> bool:
    """Détecte une coquille HTML minimale de Single Page Application (SPA).

    Une SPA renvoie le même ``index.html`` (conteneur de montage + scripts JS,
    très peu de texte visible hors ``<script>``/``<style>``) pour toutes les
    routes côté serveur. Sans exécution JS, le HTML brut ne permet pas de
    distinguer une vraie route applicative d'un fallback 404.
    """
    if not body or "<" not in body or ">" not in body:
        return False
    if not _SPA_MOUNT_RE.search(body):
        return False
    soup = BeautifulSoup(body, "html.parser")
    if not soup.find("script"):
        return False
    for tag in soup.find_all(["script", "style"]):
        tag.decompose()
    visible_tokens = _tokenize(soup.get_text(" ", strip=True))
    return len(visible_tokens) <= 25


def _is_generic_response(
    probe: RootResponse, calibration: RootResponse, calibration_token: str | None
) -> bool:
    """Décide que la réponse de la sonde est « générique » (soft-404).

    Combine la comparaison lexicale (mots ≥ 0.90) et la similarité structurelle
    DOM après normalisation des jetons dynamiques (UUID, horodatages, nonces).
    En cas de doute (notamment coquille SPA rendue côté client), on ne conclut
    pas au soft-404 (RF-12).
    """
    probe_body = _normalize_dynamic_tokens(
        _strip_reflection(probe.body, _reflection_fragments(probe, calibration_token))
    )
    calibration_body = _normalize_dynamic_tokens(
        _strip_reflection(calibration.body, _reflection_fragments(calibration, calibration_token))
    )
    if not probe_body or not calibration_body:
        return False
    if is_spa_shell(probe_body) and is_spa_shell(calibration_body):
        return False
    a, b = _tokenize(probe_body), _tokenize(calibration_body)
    words_ratio = len(a & b) / max(1, min(len(a), len(b)))
    length_ratio = min(len(probe_body), len(calibration_body)) / max(
        1, max(len(probe_body), len(calibration_body))
    )
    if length_ratio < 0.5:
        return False
    if words_ratio >= 0.9:
        return True

    skel_a = _dom_skeleton(probe_body)
    skel_b = _dom_skeleton(calibration_body)
    if len(skel_a) >= 5 and len(skel_b) >= 5:
        dom_ratio = SequenceMatcher(None, skel_a, skel_b).ratio()
        if dom_ratio >= 0.92 and words_ratio >= 0.75:
            return True
    return False


class CheckError(Exception):
    """Levée lorsqu'une règle porte des checks mal formés ou inconnus."""


@dataclass(frozen=True)
class CheckResult:
    """Un check qui a échoué : c'est un résultat de sécurité (`Finding`).

    `matched_url` est la réponse HTTP exacte où le constat a été fait (ES-08 :
    chaque résultat pointe vers la preuve). `severity` vaut celle du check,
    sinon celle de la règle.
    """

    rule_id: str
    rule_name: str
    category: str
    check_id: str
    description: str
    severity: str
    matched_url: str
    evidence_text: str


def validate_rule_checks(rule: RuleDefinition) -> None:
    """Valide la structure des checks d'une règle (types connus, champs requis).

    Appelée par l'orchestrateur avant l'enregistrement d'un scan : une règle
    invalide doit refuser le scan (erreur explicite), pas être ignorée en
    silence au milieu d'un test.
    """
    for raw in rule.checks:
        check_type = raw.get("type")
        if check_type == "header_absent":
            header_name = raw.get("header")
            if not isinstance(header_name, str) or not header_name.strip():
                raise CheckError(
                    f"Check header_absent sans en-tête 'header' dans la règle {rule.id}."
                )
        elif check_type == "clickjacking":
            continue  # aucun paramètre : tout est défini par la règle
        elif check_type == "path_status":
            path = raw.get("path")
            if not isinstance(path, str) or not path.startswith("/"):
                raise CheckError(
                    f"Check path_status sans chemin '/...' dans la règle {rule.id}."
                )
        else:
            raise CheckError(
                f"Check inconnu dans la règle {rule.id} : {check_type!r} "
                f"(types supportés : header_absent, clickjacking, path_status)."
            )


def evaluate_rule_checks(
    rule: RuleDefinition,
    root: RootResponse,
    pages: dict[str, RootResponse] | None = None,
    calibration: RootResponse | None = None,
    calibration_token: str | None = None,
    skip_headers: set[str] | None = None,
) -> list[CheckResult]:
    """Évalue les checks d'une règle et retourne les constats (un par check).

    `pages` associe un chemin de la cible à sa réponse HTTP (sondes GET
    bénignes déjà effectuées pour les checks `path_status`). Aucun appel
    réseau ici : les sondes sont préparées par l'orchestrateur.

    `calibration` est la réponse du chemin-sentinelle (contrôle négatif anti
    soft-404, voir `is_path_exposed`) ; `None` si la sentinelle n'a pas pu
    être réalisée — les checks restent alors évalués sur leur statut seul.

    `skip_headers` liste les en-têtes dont le check `header_absent` doit être
    ignoré : ils sont déjà couverts par une famille passive dédiée active
    (déduplication, cf. `superseded_headers`).
    """
    validate_rule_checks(rule)
    results: list[CheckResult] = []
    pages = pages or {}
    skip = {h.lower() for h in (skip_headers or ())}

    for raw in rule.checks:
        check_type = raw.get("type")
        if check_type == "header_absent":
            header = raw.get("header")
            if isinstance(header, str) and header.strip().lower() in skip:
                continue
            result = _evaluate_header_absent(rule, raw, root)
        elif check_type == "clickjacking":
            result = _evaluate_clickjacking(rule, root)
        elif check_type == "path_status":
            result = _evaluate_path_status(rule, raw, pages, calibration, calibration_token)
        else:
            raise CheckError(
                f"Check inconnu dans la règle {rule.id} : {check_type!r} "
                f"(types supportés : header_absent, clickjacking, path_status)."
            )

        if result is not None:
            results.append(result)

    return results


def _evaluate_header_absent(rule: RuleDefinition, raw: dict, root: RootResponse) -> CheckResult | None:
    header_name = raw.get("header")
    if not isinstance(header_name, str) or not header_name.strip():
        raise CheckError(f"Check header_absent sans en-tête 'header' dans la règle {rule.id}.")

    if root.headers.get(header_name.strip().lower()) is not None:
        return None

    description = raw.get("description") or f"En-tête HTTP {header_name} absent de la réponse."
    return CheckResult(
        rule_id=rule.id,
        rule_name=rule.name,
        category=rule.category,
        check_id=raw.get("id", f"header:{header_name}"),
        description=description,
        severity=raw.get("severity", rule.severity),
        matched_url=root.final_url,
        evidence_text=f"En-tête HTTP {header_name} absent de la réponse de {root.final_url}",
    )


def _evaluate_clickjacking(rule: RuleDefinition, root: RootResponse) -> CheckResult | None:
    xfo = root.headers.get("x-frame-options")
    csp = root.headers.get("content-security-policy")
    csp_blocks_frames = csp is not None and "frame-ancestors" in csp

    if xfo is not None or csp_blocks_frames:
        return None

    csp_note = "aucune politique Content-Security-Policy" if csp is None else "CSP sans frame-ancestors"
    description = (
        "La cible n'est pas protégée contre le clickjacking : aucun en-tête "
        "X-Frame-Options ni politique Content-Security-Policy avec frame-ancestors."
    )
    return CheckResult(
        rule_id=rule.id,
        rule_name=rule.name,
        category=rule.category,
        check_id="clickjacking",
        description=description,
        severity=rule.severity,
        matched_url=root.final_url,
        evidence_text=(
            f"X-Frame-Options absent, {csp_note} sur {root.final_url}"
        ),
    )


def _evaluate_path_status(
    rule: RuleDefinition,
    raw: dict,
    pages: dict,
    calibration: RootResponse | None = None,
    calibration_token: str | None = None,
) -> CheckResult | None:
    path = raw.get("path")
    if not isinstance(path, str) or not path.startswith("/"):
        raise CheckError(f"Check path_status sans chemin '/...' dans la règle {rule.id}.")

    # Les clés de `pages` peuvent être des chemins relatifs (/admin) ou des
    # URLs absolues (https://target.com/admin). On cherche les deux.
    page = pages.get(path)
    if page is None:
        for key, val in pages.items():
            if key.endswith(path) or key.rstrip("/").endswith(path.rstrip("/")):
                page = val
                break
    if page is None:
        return None

    if not is_path_exposed(page, calibration, calibration_token):
        return None

    description = raw.get("description") or (
        f"Ressource {path} accessible sans authentification."
    )
    return CheckResult(
        rule_id=rule.id,
        rule_name=rule.name,
        category=rule.category,
        check_id=raw.get("id", f"path:{path}"),
        description=description,
        severity=raw.get("severity", rule.severity),
        matched_url=page.final_url,
        evidence_text=(
            f"GET {page.final_url} -> {page.status_code} "
            "(réponse indicatrice d'exposition ; une protection renverrait 401/403/404)"
        ),
    )
