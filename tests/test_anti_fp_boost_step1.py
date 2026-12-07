"""Tests de l'étape 1 du renforcement anti-faux-positifs :
- consommation de `waf_pages` (`fp_signatures.yaml`) ;
- vérification `Content-Type` / `Content-Disposition` sur XSS ;
- sentinelle anti soft-404 multi-préfixes.
"""

from __future__ import annotations

import httpx

from tscan_core.recon.client import RootResponse
from tscan_core.scan.checks import is_path_exposed, is_waf_block_page
from tscan_core.scan.config import ScanConfig
from tscan_core.scan.detections import sentinel, xss


def test_waf_pages_block_is_not_exposed() -> None:
    waf_by_header = RootResponse(
        status_code=200,
        headers={"cf-mitigated": "challenge", "content-type": "text/html"},
        body="<html><body>Please wait</body></html>",
        final_url="http://example.test/admin/",
        body_truncated=False,
        request_url="http://example.test/admin/",
    )
    assert is_waf_block_page(waf_by_header) is True
    assert is_path_exposed(waf_by_header) is False

    waf_by_path = RootResponse(
        status_code=200,
        headers={"content-type": "text/html"},
        body="<html><body>Verify</body></html>",
        final_url="http://example.test/challenge",
        body_truncated=False,
        request_url="http://example.test/admin/",
    )
    assert is_waf_block_page(waf_by_path) is True
    assert is_path_exposed(waf_by_path) is False


def test_xss_abstains_on_non_executable_json_and_attachment() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        q = request.url.params.get("q", "")
        if request.url.path.startswith("/tscan-calib-"):
            return httpx.Response(404, text="not found")
        if request.url.path == "/api/echo":
            return httpx.Response(
                200,
                headers={"content-type": "application/json; charset=utf-8"},
                text=f'{{"echo": "{q}"}}',
            )
        if request.url.path == "/download":
            return httpx.Response(
                200,
                headers={
                    "content-type": "text/html",
                    "content-disposition": "attachment; filename=out.txt",
                },
                text=f"<html>{q}</html>",
            )
        return httpx.Response(404, text="not found")

    sentinel.reset_calibration()
    client = httpx.Client(transport=httpx.MockTransport(handler))
    try:
        cfg = ScanConfig(target="http://example.test", authorized=True)
        root = RootResponse(
            status_code=200,
            headers={"content-type": "text/html"},
            body="<html>ok</html>",
            final_url="http://example.test/",
            body_truncated=False,
        )
        pages = {
            "http://example.test/api/echo": RootResponse(
                status_code=200,
                headers={"content-type": "application/json"},
                body="{}",
                final_url="http://example.test/api/echo",
                body_truncated=False,
            ),
            "http://example.test/download": RootResponse(
                status_code=200,
                headers={"content-type": "text/html"},
                body="<html>dl</html>",
                final_url="http://example.test/download",
                body_truncated=False,
            ),
        }
        obs: dict = {}
        results = xss.run(cfg, client, root, obs, pages=pages)
        assert results == []
        abstained = obs.get("anti_fp", {}).get("sondes_ecartees", [])
        assert any("Content-Type non exécutable" in item["raison"] for item in abstained)
        assert any("Content-Disposition: attachment" in item["raison"] for item in abstained)
    finally:
        sentinel.reset_calibration()
        client.close()


def test_sentinel_multi_prefix_calibration() -> None:
    seen_paths: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_paths.append(request.url.path)
        if request.url.path.startswith("/api/tscan-calib-"):
            return httpx.Response(200, text='{"error": "route not found"}')
        return httpx.Response(404, text="root 404")

    sentinel.reset_calibration()
    client = httpx.Client(transport=httpx.MockTransport(handler))
    try:
        cfg = ScanConfig(target="http://example.test", authorized=True)
        obs: dict = {}

        root_calib, _ = sentinel.get_calibration(cfg, client, obs)
        api_calib, _ = sentinel.get_calibration(
            cfg, client, obs, target_url="http://example.test/api/users"
        )
        api_calib_2, _ = sentinel.get_calibration(
            cfg, client, obs, target_url="http://example.test/api/orders"
        )

        assert root_calib is not None and root_calib.status_code == 404
        assert api_calib is not None and api_calib.status_code == 200
        assert api_calib_2 is api_calib
        assert len(seen_paths) == 2
        assert "/api" in obs.get("sentinelle_prefixes", {})
    finally:
        sentinel.reset_calibration()
        client.close()
