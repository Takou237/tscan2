"""Sentinelle anti soft-404 partagée entre les familles de détection (P2).

Le contrôle négatif historique (semaine 12, check ``path_status`` du BAC)
reposait sur la calibration de ``checks.py`` : une requête GET vers un chemin
inexistant aléatoire établit le « bruit de fond » du serveur, et une réponse
de sonde indiscernable du contrôle ne produit pas de constat. Ce contrôle
n'était cependant exécuté que pour la famille BAC : les sondes des familles
actives (SQLi, XSS, SSTI, fichiers sensibles, listing, ...) restaient
exposées au piège des serveurs qui répondent 200 avec une page générique
(accueil habillé, recherche, erreur personnalisée) pour N'IMPORTE quel
chemin ou N'IMPORTE quel paramètre — un marqueur présent dans cette page
générique (« Index of », signature de fichier, texte d'erreur) aurait
produit un faux positif.

Ce module généralise le contrôle négatif à toutes les familles actives :
une seule requête de calibration par scan (cache mémoire module,
réinitialisé par l'orchestrateur au début de chaque scan), puis chaque
sonde concernée est comparée au contrôle avec la même logique que
``checks.py`` (_is_generic_response), réutilisée telle quelle pour ne pas
dupliquer la sémantique (RF-12 : en cas de doute, le moteur s'abstient et
documente).

Une sonde écartée par la sentinelle n'est PAS un faux négatif assumé en
silence : elle est comptée dans ``observations["anti_fp"]`` (compteurs
d'abstention) et tracée pour la revue analytique — le bilan du scan
affiche que le contrôle négatif a bien fonctionné (ES-05).
"""

from __future__ import annotations

import threading
from urllib.parse import urlparse

from tscan_core.recon.client import ReconError, RootResponse, fetch_url
from tscan_core.scan.checks import _is_generic_response, is_waf_block_page, new_calibration_token
from tscan_core.scan.progress import notify

# Clé d'observation : le dictionnaire de calibration est mis en cache dans
# `observations["sentinelle"]` pour ne jamais dépasser une requête par scan.
# L'objet `RootResponse` n'étant pas sérialisable, il vit dans un cache mémoire
# module (un scan = un processus) ; l'observation persistée (`recon_json`)
# ne contient que `sentinelle_meta` (URL, statut, jeton).
_OBS_KEY = "sentinelle"
# Cache mémoire indexé par identifiant de dictionnaire `observations` (un par
# scan, isolé même en exécution concurrente), puis par préfixe de chemin.
_CACHE_LOCK = threading.Lock()
_MEMORY_CACHE: dict[int, dict[str, dict]] = {}


def reset_calibration(observations: dict | None = None) -> None:
    """Réinitialise le cache mémoire de la sentinelle.

    Sans argument, vide tout le cache (compatibilité). Avec ``observations``,
    ne supprime que l'entrée du scan concerné afin d'isoler les scans
    concurrents dans un même processus.
    """
    with _CACHE_LOCK:
        if observations is None:
            _MEMORY_CACHE.clear()
        else:
            _MEMORY_CACHE.pop(id(observations), None)


def _prefix_for_url(config, target_url: str | None) -> str:
    """Extrait le préfixe de premier niveau pour la calibration sectorielle."""
    if not target_url:
        return ""
    base_path = urlparse(config.target).path.rstrip("/")
    path = urlparse(target_url).path
    if base_path and path.startswith(base_path):
        path = path[len(base_path) :]
    segments = [seg for seg in path.split("/") if seg]
    if len(segments) <= 1:
        return ""
    return f"/{segments[0]}"


def get_calibration(
    config,
    client,
    observations: dict,
    on_event=None,
    *,
    target_url: str | None = None,
) -> tuple[RootResponse | None, str | None]:
    """Retourne la réponse du chemin-sentinelle et son jeton (par préfixe).

    Premier appel pour un préfixe : GET vers ``<prefix>/tscan-calib-<jeton>`` ;
    appels suivants : lecture du cache mémoire, aucune requête supplémentaire.
    """
    prefix = _prefix_for_url(config, target_url)
    obs_key = id(observations)
    with _CACHE_LOCK:
        scan_cache = _MEMORY_CACHE.get(obs_key)
        if scan_cache is not None and prefix in scan_cache:
            cached = scan_cache[prefix]
            return cached.get("response"), cached.get("token")

    base = config.target.rstrip("/")
    token = new_calibration_token()
    url = f"{base}{prefix}/tscan-calib-{token}"
    try:
        page = fetch_url(client, url)
        notify(on_event, "detect", f"GET {url} -> {page.status_code} (sentinelle)", None)
    except ReconError as exc:
        observations.setdefault("sondes", {})["sentinelle"] = str(exc)
        meta = {"url": url, "status_code": None, "token": token, "prefix": prefix}
        if not prefix:
            observations["sentinelle_meta"] = meta
        observations.setdefault("sentinelle_prefixes", {})[prefix or "/"] = meta
        with _CACHE_LOCK:
            _MEMORY_CACHE.setdefault(obs_key, {})[prefix] = {
                "response": None,
                "token": token,
                "url": url,
            }
        notify(on_event, "detect", f"GET {url} -> échec ({exc})", None)
        return None, token

    meta = {
        "url": url,
        "status_code": page.status_code,
        "token": token,
        "prefix": prefix,
    }
    if not prefix:
        observations["sentinelle_meta"] = meta
    observations.setdefault("sentinelle_prefixes", {})[prefix or "/"] = meta
    with _CACHE_LOCK:
        _MEMORY_CACHE.setdefault(obs_key, {})[prefix] = {
            "response": page,
            "token": token,
            "url": url,
        }
    return page, token


def is_noise(probe: RootResponse, calibration: RootResponse | None, token: str | None) -> bool:
    """Vrai si la réponse de la sonde est un blocage WAF ou indiscernable du bruit de fond."""
    if is_waf_block_page(probe):
        return True
    if calibration is None:
        return False
    return _is_generic_response(probe, calibration, token)


def count_abstained(observations: dict, family: str, url: str, reason: str) -> None:
    """Trace une sonde écartée par la sentinelle (compteur d'abstention P5).

    Les compteurs alimentent le bilan « méthodologie anti-faux positifs »
    du rapport : ils prouvent que le contrôle négatif a été exécuté et qu'il
    a écarté des réponses non concluantes au lieu de produire des constats.

    Depuis la sémantique « tout écart devient un constat » (demande
    utilisateur), chaque sonde écartée est en outre affichée à l'analyste :
    l'orchestrateur appelle `persist_abstained_probes` (module
    `tscan_core.scan.detections`) en fin de scan, qui transforme chaque écart
    regroupé (famille, URL) en `Finding` au statut « Potentiel faux positif ».
    Les compteurs ci-dessous restent inchangés et la source de vérité du
    rapport.
    """
    stats = observations.setdefault("anti_fp", {})
    probes = stats.setdefault("sondes_ecartees", [])
    probes.append({"famille": family, "url": url, "raison": reason})
    stats["total_ecartees"] = len(probes)
    families = stats.setdefault("par_famille", {})
    families[family] = families.get(family, 0) + 1
