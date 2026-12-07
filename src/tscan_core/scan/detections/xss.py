"""Détection de réflexion de paramètre non échappée (RF-19, XSS réfléchi).

Le constat repose sur une charge bénigne non destructrice (ES-03) : le
paramètre envoyé contient une balise vide portant un « nonce » aléatoire ;
si la réponse la reflète telle quelle (sans échappement HTML), le même
mécanisme permettrait d'injecter un script réel. Le paramètre `q` est un
choix volontaire : c'est le paramètre de recherche le plus commun, il est
couvert par le laboratoire de test et le périmètre fermé des sondes (ES-02).

Une réflexion constatée est forte, mais elle est d'abord soumise à deux
contrôles anti-faux-positifs avant de produire un constat :

* **requête normale (baseline, P1)** : la même page avec une valeur bénigne
  du paramètre ne doit pas refléter le nonce — un écho global de la requête
  (cache mal configuré, miroir qui renvoie l'URL entière) produirait une
  « réflexion » sur n'importe quelle valeur ;
* **sentinelle anti soft-404 (P2)** : une réponse indiscernable du contrôle
  négatif du serveur (page générique qui réfléchit la querystring) ne prouve
  rien.

En cas de doute, le moteur s'abstient et compte l'abstention dans
``observations["anti_fp"]`` (RF-12). La preuve d'exécution réelle relève de
la confirmation active (RF-23) : le constat reste ``Probable``.
"""

from __future__ import annotations

import re
import uuid

from bs4 import BeautifulSoup

from tscan_core.recon.client import RootResponse
from tscan_core.scan.config import ScanConfig
from tscan_core.scan.detections import DetectionResult
from tscan_core.scan.detections.fuzzing import MAX_PARAMS_PER_SCAN
from tscan_core.scan.detections.probe import (
    is_blocked,
    probe_fetch,
    select_probe_urls,
    skip_blocked_url,
)
from tscan_core.scan.detections.sentinel import (
    count_abstained,
    get_calibration,
    is_noise,
)

# Périmètre fermé des sondes XSS (ES-02) : racine + chemins de recherche courants.
PROBE_PATHS = ("/", "/search", "/search.php", "/index.php", "/echo", "/contact")

# Valeur bénigne de la requête normale (baseline, P1) : aucun nonce ne peut y
# figurer — si la réponse la reflète, la page renvoie la requête entière
# (cache, miroir) et la réflexion de la charge n'est pas un signal XSS.
BASELINE_VALUE = "tscan-baseline"

RULE_ID = "RULE-XSS-001"
SEVERITY = "high"
CATEGORY = "xss"

# Parité ZAP 10031 « User Controllable HTML Element Attribute (Potential XSS) » :
# un paramètre de requête est reflété dans un attribut HTML de la réponse.
# Détection passive (aucune charge envoyée), sévérité info (fait potentiel).
RULE_XSS_ATTR = "RULE-XSS-ATTR-001"
ATTR_SEVERITY = "info"

_EXECUTABLE_CONTENT_TYPES = frozenset(
    {
        "text/html",
        "application/xhtml+xml",
        "image/svg+xml",
        "text/xml",
        "application/xml",
    }
)


def is_executable_html_response(page: RootResponse) -> tuple[bool, str]:
    """Vérifie que la réponse peut être interprétée comme du HTML/SVG exécutable par un navigateur."""
    headers = {str(k).lower(): str(v) for k, v in (page.headers or {}).items()}
    disp = headers.get("content-disposition", "").lower()
    if "attachment" in disp:
        return False, "Content-Disposition: attachment (réponse téléchargée, non exécutée)"

    raw_ctype = headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if raw_ctype and raw_ctype not in _EXECUTABLE_CONTENT_TYPES:
        return False, f"Content-Type non exécutable ({raw_ctype}) : réflexion sans exécution XSS"
    return True, "ok"


_NON_EXECUTABLE_HTML_CONTAINERS = frozenset(
    {"textarea", "title", "style", "xmp", "noembed", "noscript"}
)


def has_executable_xss_reflection(body: str, nonce: str) -> tuple[bool, str]:
    """Vérifie via DOM qu'une balise injectée est bien interprétée hors conteneur passif."""
    soup = BeautifulSoup(body or "", "html.parser")
    nodes = soup.find_all(attrs={"data-tscan-xss": nonce})
    if not nodes:
        return (
            False,
            "marqueur XSS absent du DOM parsé (réflexion confinée à du texte brut ou un conteneur passif)",
        )
    for node in nodes:
        parents = {p.name.lower() for p in node.parents if getattr(p, "name", None)}
        if not (parents & _NON_EXECUTABLE_HTML_CONTAINERS):
            return True, "ok"
    return (
        False,
        "balise XSS confinée dans un conteneur HTML non exécutable (<textarea>/<title>/<style>)",
    )


def run(
    config: ScanConfig,
    client,
    root: RootResponse,
    observations: dict,
    started_at: object = None,
    pages: dict | None = None,
    on_event=None,
) -> list[DetectionResult]:
    """Sonde la cible avec une charge bénigne et constate toute réflexion brute.

    Utilise les pages crawlées lorsqu'elles sont disponibles, sinon les
    chemins prédéfinis. Les pages crawlées sont prioritaires car elles
    représentent le vrai contenu du site. Complète l'analyse active par une
    passe passive de réflexion dans les attributs HTML (parité ZAP 10031).
    """
    del started_at  # non utilisé : la sonde cible des chemins découverts

    nonce = uuid.uuid4().hex[:10]
    payload = f'"><i data-tscan-xss="{nonce}">'
    base = config.target.rstrip("/")
    results: list[DetectionResult] = []

    # Paramètres découverts par le crawl (feuille de route « fuzzing ciblé ») :
    # en plus du `q` classique, on sonde les champs de formulaires et les noms
    # de paramètres de requête réellement présents dans les pages crawlées.
    context_params = list(observations.get("params_found", []))
    # Plafonnement (ES-02, durée prévisible) : le crawl d'un gros CMS découvre
    # des dizaines de paramètres (ex. product_cat_N de WooCommerce) ; pages ×
    # paramètres × charge représente alors des milliers de requêtes. On borne
    # à MAX_PARAMS_PER_SCAN, avec le paramètre de recherche `q` toujours couvert.
    if "q" in context_params:
        context_params.remove("q")
    context_params.insert(0, "q")
    context_params = context_params[:MAX_PARAMS_PER_SCAN]

    # Échantillon BORNÉ de pages à sonder (ES-02) : priorité aux chemins de
    # recherche/requête, plafonné ; une page filtrée par un WAF (412/403)
    # sur un paramètre sera laissée de côté pour les suivants.
    probe_urls = select_probe_urls(base, pages, PROBE_PATHS)

    # Sentinelle anti soft-404 (P2) : une seule requête de calibration par
    # scan (mise en cache dans `observations["sentinelle"]`), partagée avec
    # les autres familles actives.
    calibration, calibration_token = get_calibration(config, client, observations, on_event)

    blocked_urls: set[str] = set()
    for url in probe_urls:
        if skip_blocked_url(url, blocked_urls):
            continue
        for param in context_params:
            probe_url = _with_query(url, {param: payload})
            page = probe_fetch(client, probe_url, observations, on_event)
            if page is None:
                continue
            if is_blocked(page.status_code):
                blocked_urls.add(url.rstrip("/"))
                break
            if f'data-tscan-xss="{nonce}"' in page.body:
                # P1 — requête normale (baseline) : la même page avec une
                # valeur bénigne ne doit pas refléter le nonce. Si elle le
                # reflète, la page renvoie la requête entière (cache, miroir
                # d'URL) : la « réflexion » n'est pas un signal XSS.
                baseline_url = _with_query(url, {param: BASELINE_VALUE})
                baseline = probe_fetch(client, baseline_url, observations, on_event)
                if baseline is not None and f'data-tscan-xss="{nonce}"' in baseline.body:
                    count_abstained(
                        observations,
                        "xss",
                        probe_url,
                        (
                            "nonce également reflété par la requête normale (cache ou "
                            "écho global de la requête) : réflexion non concluante (P1)"
                        ),
                    )
                    continue

                # P2 — sentinelle anti soft-404 (calibrée par préfixe de chemin) :
                # une page générique ou un blocage WAF qui réfléchit la querystring
                # ne prouve pas une réflexion côté application.
                local_calib, local_token = get_calibration(
                    config, client, observations, on_event, target_url=url
                )
                if is_noise(page, local_calib, local_token):
                    count_abstained(
                        observations,
                        "xss",
                        probe_url,
                        (
                            "réponse indiscernable de la sentinelle anti soft-404 "
                            "ou page de blocage WAF (P2)"
                        ),
                    )
                    continue

                # P3 — contexte Content-Type / Content-Disposition exécutable :
                exec_ok, exec_reason = is_executable_html_response(page)
                if not exec_ok:
                    count_abstained(observations, "xss", probe_url, exec_reason)
                    continue

                # P4 — contexte DOM exécutable (hors <textarea>/<title>/texte brut) :
                dom_ok, dom_reason = has_executable_xss_reflection(page.body, nonce)
                if not dom_ok:
                    count_abstained(observations, "xss", probe_url, dom_reason)
                    continue

                results.append(
                    DetectionResult(
                        rule_id=RULE_ID,
                        category=CATEGORY,
                        severity=SEVERITY,
                        title="Réflexion de paramètre sans échappement (XSS réfléchi potentiel)",
                        description=(
                            "La charge de test reflétée telle quelle dans la réponse emploie "
                            "la syntaxe exacte d'une balise HTML : un paramètre malveillant "
                            "pourrait être exécuté dans le navigateur d'un visiteur."
                        ),
                        matched_at=page.final_url,
                        evidence_text=(
                            f"Payload {payload!r} reflété sans échappement dans la réponse de "
                            f"{page.final_url} (statut {page.status_code})"
                        ),
                        probe_info={
                            "request_url": probe_url,
                            "method": "GET",
                            "signal_type": "body_contains",
                            "signal_value": f'data-tscan-xss="{nonce}"',
                            "charge": payload,
                        },
                    )
                )
                # Un constat différentiel validé est compté (bilan P5 du rapport).
                stats = observations.setdefault("anti_fp", {})
                differentials = stats.setdefault("differentielles_validees", {})
                differentials["xss"] = differentials.get("xss", 0) + 1
                break  # une réflexion suffit à lever le doute ; pas de sondes redondantes
        if results:
            break

    # Passe passive (parité ZAP 10031) : un paramètre de requête réellement
    # présent dans les pages crawlées est reflété dans un attribut HTML
    # (ex. ?lang=fr -> <html lang="fr">). Aucune charge envoyée.
    if pages and not any(r.rule_id == RULE_XSS_ATTR for r in results):
        attr = _first_attribute_reflection(pages)
        if attr is not None:
            url, param, value = attr
            results.append(
                DetectionResult(
                    rule_id=RULE_XSS_ATTR,
                    category=CATEGORY,
                    severity=ATTR_SEVERITY,
                    title="User Controllable HTML Element Attribute (Potential XSS)",
                    description=(
                        "Un paramètre de requête contrôlable par l'utilisateur est "
                        "reflété dans un attribut HTML de la réponse sans "
                        "échappement spécifique : une valeur malveillante pourrait "
                        "échapper l'attribut et injecter un balisage."
                    ),
                    matched_at=url,
                    evidence_text=(
                        f"Le paramètre « {param} » vaut {value!r} et est reflété dans "
                        f"un attribut HTML de {url}"
                    ),
                    probe_info={
                        "request_url": url,
                        "method": "GET",
                        "signal_type": "attribute_reflection",
                        "signal_value": value,
                        "param": param,
                    },
                )
            )

    return results


def _first_attribute_reflection(pages: dict) -> tuple[str, str, str] | None:
    """Retourne (url, param, valeur) du premier paramètre de requête reflété
    dans un attribut HTML d'une page crawlée (None si aucun)."""
    from html import escape as html_escape
    from urllib.parse import parse_qsl, urlsplit

    for page in pages.values():
        query = urlsplit(page.request_url).query
        if not query:
            continue
        for param, raw_values in _group_params(parse_qsl(query)):
            value = raw_values[0]
            if not value or len(value) > 64:
                continue
            attribute_value = html_escape(value, quote=True)
            for rendered in {value, attribute_value}:
                if not rendered:
                    continue
                if re.search(r'[\w:-]+\s*=\s*["\']' + re.escape(rendered) + r'["\']', page.body):
                    return page.final_url, param, value
    return None


def _group_params(pairs):
    """Regroupe les valeurs par clé (première valeur non vide conservée)."""
    groups: dict[str, list[str]] = {}
    for key, value in pairs:
        groups.setdefault(key, []).append(value)
    return groups.items()


def _with_query(url: str, params: dict[str, str]) -> str:
    """Ajoute des paramètres de requête à une URL en préservant la structure."""
    from urllib.parse import urlencode, urlparse, urlunparse

    parsed = urlparse(url)
    query = parsed.query
    separator = "&" if query else ""
    return urlunparse(
        (
            parsed.scheme,
            parsed.netloc,
            parsed.path,
            parsed.params,
            query + separator + urlencode(params),
            parsed.fragment,
        )
    )
