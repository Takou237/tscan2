"""Tests de la sentinelle anti soft-404 étendue à SSTI, cmd_injection et path_traversal (LOT-07)."""

from __future__ import annotations

import httpx

from tscan_core.recon.client import RootResponse
from tscan_core.scan.config import ScanConfig
from tscan_core.scan.detections import cmd_injection, path_traversal, ssti
from tscan_core.scan.detections.sentinel import reset_calibration


def _root(url: str = "http://lab.local/") -> RootResponse:
    return RootResponse(
        status_code=200,
        headers={},
        body="<html><title>Accueil</title><body>Bienvenue</body></html>",
        final_url=url,
        body_truncated=False,
    )


def _soft404_client(body_template: str) -> httpx.Client:
    def _handler(request: httpx.Request) -> httpx.Response:
        # Page générique 200 identique pour toutes les routes, avec réflexion du chemin.
        html = body_template.format(path=request.url.path)
        return httpx.Response(200, text=html, headers={"content-type": "text/html"})

    return httpx.Client(transport=httpx.MockTransport(_handler), follow_redirects=True)


def test_sentinel_blocks_soft404_for_ssti_cmd_and_traversal() -> None:
    generic = (
        "<html><title>Portail</title><body>"
        "Page introuvable pour {path}. Code erreur 49, ref TSCAN-OK, compte root:x:0:0. "
        "Merci de revenir à l'accueil du portail applicatif."
        "</body></html>"
    )
    cfg = ScanConfig(target="http://lab.local/", authorized=True)
    client = _soft404_client(generic)
    try:
        reset_calibration()
        obs: dict = {}
        root = _root()
        assert ssti.run(cfg, client, root, obs) == []
        assert cmd_injection.run(cfg, client, root, obs) == []
        assert path_traversal.run(cfg, client, root, obs) == []

        anti_fp = obs.get("anti_fp", {})
        par_famille = anti_fp.get("par_famille", {})
        assert par_famille.get("ssti", 0) >= 1
        assert par_famille.get("cmd-injection", 0) >= 1
        assert par_famille.get("path-traversal", 0) >= 1
        assert anti_fp.get("total_ecartees", 0) >= 3
    finally:
        reset_calibration()
        client.close()


def test_sentinel_keeps_real_vulnerabilities_distinct_from_control() -> None:
    from urllib.parse import unquote

    def _handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        query = unquote(request.url.query.decode("utf-8", errors="ignore"))
        if "tscan-calib-" in path:
            return httpx.Response(200, text="<html><body>Page générique 404 personnalisée</body></html>")
        if path == "/render" and "7*7" in query:
            return httpx.Response(200, text="<html><body>Résultat du template : 49</body></html>")
        if path == "/exec" and "TSCAN-OK" in query:
            return httpx.Response(200, text="<html><body>Sortie shell : TSCAN-OK</body></html>")
        if path == "/download" and "etc/passwd" in query:
            return httpx.Response(200, text="root:x:0:0:root:/root:/bin/bash\n")
        return httpx.Response(404, text="Not found")

    cfg = ScanConfig(target="http://lab.local/", authorized=True)
    client = httpx.Client(transport=httpx.MockTransport(_handler), follow_redirects=True)
    try:
        reset_calibration()
        obs: dict = {}
        root = _root()
        pages = {
            "http://lab.local/render": _root("http://lab.local/render"),
            "http://lab.local/exec": _root("http://lab.local/exec"),
        }
        assert len(ssti.run(cfg, client, root, obs, pages=pages)) == 1
        assert len(cmd_injection.run(cfg, client, root, obs, pages=pages)) == 1
        assert len(path_traversal.run(cfg, client, root, obs, pages=pages)) == 1
        assert obs.get("anti_fp", {}).get("total_ecartees", 0) == 0
    finally:
        reset_calibration()
        client.close()


def test_sentinel_does_not_discard_on_reflection_alone() -> None:
    def _handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if "tscan-calib-" in path:
            return httpx.Response(
                200,
                text=f"<html><body>Erreur générique sur {path} : ressource absente du portail.</body></html>",
            )
        if path == "/download":
            return httpx.Response(
                200,
                text=f"<html><body>Téléchargement {path} : root:x:0:0:root:/root:/bin/bash</body></html>",
            )
        return httpx.Response(404, text="Not found")

    cfg = ScanConfig(target="http://lab.local/", authorized=True)
    client = httpx.Client(transport=httpx.MockTransport(_handler), follow_redirects=True)
    try:
        reset_calibration()
        obs: dict = {}
        res = path_traversal.run(cfg, client, _root(), obs)
        assert len(res) == 1
    finally:
        reset_calibration()
        client.close()
