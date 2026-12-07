"""Tests de l'étape 2 du renforcement anti-faux-positifs :
- normalisation des jetons dynamiques + similarité structurelle DOM (soft-404) ;
- vérification contextuelle XSS via DOM (<textarea>/<title> vs HTML exécutable) ;
- filtrage contextuel par pile technologique (`tech_gating.py`).
"""

from __future__ import annotations

from dataclasses import dataclass

from tscan_core.db import get_engine, get_session, init_db
from tscan_core.models import Finding, FindingStatus, Scan, ScanType
from tscan_core.recon.client import RootResponse
from tscan_core.scan.checks import _is_generic_response
from tscan_core.scan.detections.xss import has_executable_xss_reflection
from tscan_core.scan.tech_gating import apply_technology_gating


def test_dynamic_token_and_dom_skeleton_catches_soft404() -> None:
    calib = RootResponse(
        status_code=200,
        headers={"content-type": "text/html"},
        body=(
            "<html><head><title>Not Found</title></head><body>"
            "<header><nav><span>Menu</span></nav></header>"
            "<main><h1>Page introuvable</h1><p>Ressource absente sur ce serveur.</p>"
            "<footer>Req ID: 550e8400-e29b-41d4-a716-446655440000 - "
            "2026-12-07T09:10:00Z - 9812345</body></html>"
        ),
        final_url="http://example.test/tscan-calib-abc123",
        body_truncated=False,
        request_url="http://example.test/tscan-calib-abc123",
    )
    probe = RootResponse(
        status_code=200,
        headers={"content-type": "text/html"},
        body=(
            "<html><head><title>Not Found</title></head><body>"
            "<header><nav><span>Menu</span></nav></header>"
            "<main><h1>Page introuvable</h1><p>Ressource absente sur ce serveur.</p>"
            "<footer>Req ID: 123e4567-e89b-12d3-a456-426614174000 - "
            "2026-12-07T09:15:22Z - 1049821 - cache_v2</body></html>"
        ),
        final_url="http://example.test/admin/secret",
        body_truncated=False,
        request_url="http://example.test/admin/secret",
    )
    assert _is_generic_response(probe, calib, "abc123") is True


def test_xss_dom_context_rejects_textarea_and_accepts_html() -> None:
    nonce = "deadbeef12"
    in_textarea = f'<html><body><textarea><i data-tscan-xss="{nonce}"></i></textarea></body></html>'
    ok, _ = has_executable_xss_reflection(in_textarea, nonce)
    assert ok is False

    in_body = f'<html><body><div><i data-tscan-xss="{nonce}"></i></div></body></html>'
    ok2, _ = has_executable_xss_reflection(in_body, nonce)
    assert ok2 is True


@dataclass
class _Tech:
    technology_name: str


def test_technology_gating_flags_contradictory_stack() -> None:
    engine = get_engine(":memory:")
    init_db(engine)
    with get_session(engine) as session:
        scan = Scan(
            scan_type=ScanType.ACTIVE_SCAN,
            source="tscan_engine",
            target="http://example.test",
            authorized=True,
        )
        session.add(scan)
        session.flush()

        f_contradicted = Finding(
            scan_id=scan.id,
            title="Fichier web.config exposé",
            category="information_disclosure",
            severity="medium",
            matched_at="http://example.test/web.config",
            status=FindingStatus.PROBABLE,
            confidence_score=0.70,
        )
        f_coherent = Finding(
            scan_id=scan.id,
            title="Fichier .htpasswd exposé",
            category="information_disclosure",
            severity="medium",
            matched_at="http://example.test/index.php",
            status=FindingStatus.PROBABLE,
            confidence_score=0.70,
        )
        session.add_all([f_contradicted, f_coherent])
        session.commit()

        count = apply_technology_gating(
            session,
            scan,
            [_Tech("apache"), _Tech("php")],
        )
        assert count == 1
        session.refresh(f_contradicted)
        session.refresh(f_coherent)
        assert f_contradicted.status == FindingStatus.POTENTIAL_FALSE_POSITIVE
        assert f_contradicted.review_priority == "low"
        assert f_coherent.status == FindingStatus.PROBABLE
