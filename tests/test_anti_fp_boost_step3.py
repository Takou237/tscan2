"""Tests de l'étape 3 du renforcement anti-faux-positifs :
- mémoire inter-scans des faux positifs par empreinte (`fp_memory.py`) ;
- benchmark étiqueté Précision / Rappel / Taux de FP sur pièges réalistes.
"""

from __future__ import annotations

import httpx

from tscan_core.correlation import run_correlation
from tscan_core.db import get_engine, get_session, init_db
from tscan_core.history.diff import FINGERPRINT_VERSION, compute_finding_fingerprint
from tscan_core.models import Finding, FindingStatus, Scan, ScanType
from tscan_core.recon.client import RootResponse
from tscan_core.scan.checks import is_path_exposed
from tscan_core.scan.config import ScanConfig
from tscan_core.scan.detections import sensitive_files, sentinel, xss
from tscan_core.status import correct_status_manually


def test_fp_memory_flags_recurring_finding_without_auto_false_positive() -> None:
    engine = get_engine(":memory:")
    init_db(engine)
    with get_session(engine) as session:
        scan1 = Scan(
            scan_type=ScanType.IMPORT,
            source="zap",
            target="http://example.test",
        )
        session.add(scan1)
        session.flush()

        f1 = Finding(
            scan_id=scan1.id,
            rule_id="RULE-XSS-001",
            title="Reflected XSS",
            category="xss",
            severity="high",
            matched_at="http://example.test/search",
            raw_result='{"alert": "xss"}',
            status=FindingStatus.PROBABLE,
            confidence_score=0.70,
        )
        f1.fingerprint = compute_finding_fingerprint(f1, target="http://example.test")
        f1.fingerprint_version = FINGERPRINT_VERSION
        session.add(f1)
        session.commit()

        # L'analyste classe f1 en faux positif
        correct_status_manually(
            session,
            f1,
            FindingStatus.FALSE_POSITIVE,
            changed_by="alice",
            reason="Faux positif validé",
        )

        # Un second scan remonte exactement la même empreinte
        scan2 = Scan(
            scan_type=ScanType.IMPORT,
            source="nuclei",
            target="http://example.test",
        )
        session.add(scan2)
        session.flush()
        f2 = Finding(
            scan_id=scan2.id,
            rule_id="RULE-XSS-001",
            title="Reflected XSS",
            category="xss",
            severity="high",
            matched_at="http://example.test/search",
            raw_result='{"template-id": "xss"}',
            status=FindingStatus.UNVALIDATED,
        )
        f2.fingerprint = compute_finding_fingerprint(f2, target="http://example.test")
        f2.fingerprint_version = FINGERPRINT_VERSION
        session.add(f2)
        session.commit()

        run_correlation(session, target="http://example.test")
        session.refresh(f2)
        # Invariant I4 : jamais FALSE_POSITIVE automatique, mais POTENTIAL_FALSE_POSITIVE
        assert f2.status == FindingStatus.POTENTIAL_FALSE_POSITIVE
        assert f2.review_priority == "low"
        assert "alice" in (f2.score_explanation or "")


def test_anti_fp_benchmark_precision_and_recall() -> None:
    """Benchmark étiqueté : 5 pièges à faux positifs vs 2 vraies vulnérabilités."""
    soft404_template = (
        "<html><head><title>Not Found</title></head><body>"
        "<header><nav><span>Site</span></nav></header>"
        "<main><h1>Introuvable</h1><p>La page demandée n'existe pas.</p>"
        "<footer>ID: {uuid} - 2026-12-07T09:00:00Z</footer></body></html>"
    )
    uuids = iter(
        [
            "550e8400-e29b-41d4-a716-446655440000",
            "123e4567-e89b-12d3-a456-426614174000",
            "987e6543-e21b-34d5-b678-426614174111",
            "111e2222-e33b-44d5-a555-426614174222",
        ]
    )

    def _next_uuid() -> str:
        return next(uuids, "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        q = request.url.params.get("q", "")
        if path.startswith("/tscan-calib-"):
            return httpx.Response(
                200,
                headers={"content-type": "text/html"},
                text=soft404_template.format(uuid=_next_uuid()),
            )
        if path == "/admin":
            return httpx.Response(302, headers={"location": "/wp-login.php"})
        if path == "/waf":
            return httpx.Response(
                200,
                headers={"cf-mitigated": "challenge", "content-type": "text/html"},
                text="<html><body>Just a moment...</body></html>",
            )
        if path == "/api/echo":
            return httpx.Response(
                200,
                headers={"content-type": "application/json"},
                text=f'{{"echo": "{q}"}}',
            )
        if path == "/textarea":
            return httpx.Response(
                200,
                headers={"content-type": "text/html"},
                text=f"<html><body><textarea>{q}</textarea></body></html>",
            )
        if path == "/soft404":
            return httpx.Response(
                200,
                headers={"content-type": "text/html"},
                text=soft404_template.format(uuid=_next_uuid()),
            )
        if path == "/vuln-xss":
            return httpx.Response(
                200,
                headers={"content-type": "text/html"},
                text=f"<html><body><div>Résultat : {q}</div></body></html>",
            )
        if path == "/.env":
            return httpx.Response(
                200,
                headers={"content-type": "text/plain"},
                text="APP_ENV=production\nDB_PASSWORD=supersecret\n",
            )
        return httpx.Response(404, text="not found")

    sentinel.reset_calibration()
    client = httpx.Client(transport=httpx.MockTransport(handler))
    try:
        cfg = ScanConfig(target="http://example.test", authorized=True)
        obs: dict = {}
        calib, token = sentinel.get_calibration(cfg, client, obs)

        # 1) Pièges d'exposition (attendu : False)
        resp_admin = client.get("http://example.test/admin", follow_redirects=False)
        p_admin = RootResponse(
            status_code=resp_admin.status_code,
            headers=dict(resp_admin.headers),
            body=resp_admin.text,
            final_url=str(resp_admin.url),
            body_truncated=False,
            request_url="http://example.test/admin",
        )
        resp_waf = client.get("http://example.test/waf")
        p_waf = RootResponse(
            status_code=resp_waf.status_code,
            headers=dict(resp_waf.headers),
            body=resp_waf.text,
            final_url=str(resp_waf.url),
            body_truncated=False,
            request_url="http://example.test/waf",
        )
        resp_soft = client.get("http://example.test/soft404")
        p_soft = RootResponse(
            status_code=resp_soft.status_code,
            headers=dict(resp_soft.headers),
            body=resp_soft.text,
            final_url=str(resp_soft.url),
            body_truncated=False,
            request_url="http://example.test/soft404",
        )

        # 2) Sondes XSS (2 pièges + 1 vraie vulnérabilité)
        root = RootResponse(
            status_code=200,
            headers={"content-type": "text/html"},
            body="<html>home</html>",
            final_url="http://example.test/",
            body_truncated=False,
        )
        pages = {
            "http://example.test/api/echo": RootResponse(
                200, {"content-type": "application/json"}, "{}", "http://example.test/api/echo", False
            ),
            "http://example.test/textarea": RootResponse(
                200, {"content-type": "text/html"}, "<textarea></textarea>", "http://example.test/textarea", False
            ),
            "http://example.test/vuln-xss": RootResponse(
                200, {"content-type": "text/html"}, "<div></div>", "http://example.test/vuln-xss", False
            ),
        }
        xss_results = xss.run(cfg, client, root, obs, pages=pages)
        env_results = sensitive_files.run(cfg, client, root, obs)

        # Calcul Précision / Rappel sur le corpus étiqueté
        false_positives = sum(
            [
                int(is_path_exposed(p_admin, calib, token)),
                int(is_path_exposed(p_waf, calib, token)),
                int(is_path_exposed(p_soft, calib, token)),
                sum(1 for r in xss_results if "/vuln-xss" not in r.matched_at),
            ]
        )
        true_positives = sum(
            [
                int(any("/vuln-xss" in r.matched_at for r in xss_results)),
                int(any("/.env" in r.matched_at for r in env_results)),
            ]
        )
        expected_positives = 2
        precision = true_positives / max(1, true_positives + false_positives)
        recall = true_positives / expected_positives

        assert false_positives == 0
        assert true_positives == 2
        assert precision == 1.0
        assert recall == 1.0
    finally:
        sentinel.reset_calibration()
        client.close()
