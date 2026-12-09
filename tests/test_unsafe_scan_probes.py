"""Tests des sondes actives non-GET en mode potentiellement destructif (Étape B2)."""

from __future__ import annotations

from urllib.parse import parse_qs

import httpx
import pytest

from tscan_core.db import get_engine, get_session, init_db
from tscan_core.models import Finding
from tscan_core.scan import orchestrator
from tscan_core.scan.config import ScanConfig
from tscan_core.scan.detections import unsafe_forms
from tscan_core.scan.request_log import RequestRecord
from tscan_core.scan.scope import ScopePolicy, ScopeViolationError


def test_safe_mode_never_sends_non_get_requests(monkeypatch, tmp_path) -> None:
    methods_seen: list[str] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        methods_seen.append(request.method)
        return httpx.Response(
            200,
            html='<html><body><form method="post" action="/submit"><input name="comment"></form></body></html>',
        )

    transport = httpx.MockTransport(_handler)
    orig_client = httpx.Client

    def _patched_client(*args, **kwargs):
        kwargs["transport"] = transport
        return orig_client(*args, **kwargs)

    monkeypatch.setattr(httpx, "Client", _patched_client)

    db_file = tmp_path / "safe_only.db"
    eng = get_engine(db_file)
    init_db(eng)
    with get_session(eng) as session:
        cfg = ScanConfig(
            target="http://127.0.0.1:8097/",
            authorized=True,
            safe_mode=True,
            allowed_tests=frozenset({"csrf", "xss", "sqli", "bac"}),
        )
        orchestrator.run_recon_scan(session, cfg)
    eng.dispose()
    assert methods_seen
    assert all(m == "GET" for m in methods_seen)


def test_unsafe_mode_runs_post_xss_sqli_csrf_and_put_delete(monkeypatch, tmp_path) -> None:
    recorded: list[RequestRecord] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            return httpx.Response(
                200,
                html=(
                    "<html><body>"
                    '<form method="post" action="/comment">'
                    '<input type="text" name="body" value="hello">'
                    "</form>"
                    "</body></html>"
                ),
            )
        if request.method == "POST" and request.url.path == "/comment":
            form = parse_qs(request.content.decode("utf-8", errors="ignore"))
            val = (form.get("body") or [""])[0]
            if "OR '1'='1" in val:
                return httpx.Response(200, html="<html>You have an error in your SQL syntax</html>")
            return httpx.Response(200, html=f"<html><p>{val}</p></html>")
        if request.method in {"PUT", "DELETE"} and request.url.path == "/tscan-unsafe-method-probe":
            return httpx.Response(200, text="accepted")
        return httpx.Response(404, text="not found")

    transport = httpx.MockTransport(_handler)
    orig_client = httpx.Client

    def _patched_client(*args, **kwargs):
        kwargs["transport"] = transport
        return orig_client(*args, **kwargs)

    monkeypatch.setattr(httpx, "Client", _patched_client)

    db_file = tmp_path / "unsafe_b2.db"
    eng = get_engine(db_file)
    init_db(eng)
    with get_session(eng) as session:
        cfg = ScanConfig(
            target="http://127.0.0.1:8096/",
            authorized=True,
            safe_mode=False,
            unsafe_confirmed=True,
            allowed_tests=frozenset({"csrf", "xss", "sqli", "bac"}),
        )
        outcome = orchestrator.run_recon_scan(
            session,
            cfg,
            on_request=recorded.append,
        )
        findings = session.query(Finding).filter(Finding.scan_id == outcome.scan_id).all()
        titles = [f.title for f in findings]
        assert any("Formulaire POST accepté sans jeton anti-CSRF" in t for t in titles)
        assert any("XSS sur soumission POST" in t for t in titles)
        assert any("Injection SQL (POST error-based)" in t for t in titles)
        assert any("Méthode HTTP PUT autorisée" in t for t in titles)
        assert any("Méthode HTTP DELETE autorisée" in t for t in titles)
        assert outcome.recon_observations["unsafe_mode"]["forms_tested"] >= 1
        assert outcome.recon_observations["unsafe_mode"]["methods_tested"] >= 2
    eng.dispose()

    methods = {r.method for r in recorded}
    assert {"GET", "POST", "PUT", "DELETE"} <= methods


def test_send_unsafe_request_blocks_out_of_scope_url() -> None:
    client = httpx.Client(transport=httpx.MockTransport(lambda req: httpx.Response(200)))
    client._tscan_scope_policy = ScopePolicy(allow_rules=[("host", "127.0.0.1", 8096)])  # type: ignore[attr-defined]
    try:
        with pytest.raises(ScopeViolationError):
            unsafe_forms._send_unsafe_request(client, "POST", "https://externe.evil.test/submit", data={"a": "1"})
    finally:
        client.close()
