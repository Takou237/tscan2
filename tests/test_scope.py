"""Tests pour LOT-11 : cibles, périmètres, engagements et contrôle strict (ES-01/ES-02)."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest
from typer.testing import CliRunner

from tscan_cli.main import app
from tscan_core.db import get_engine, get_session, init_db
from tscan_core.models import Scan, ScanType
from tscan_core.recon.client import fetch_url
from tscan_core.scan.config import ScanConfig, ScanConfigError
from tscan_core.scan.orchestrator import run_recon_scan
from tscan_core.scan.scope import (
    ScopePolicy,
    ScopeViolationError,
    create_engagement,
    create_target,
    normalize_host,
)


def test_scope_policy_subdomain_ports_punycode_and_excludes() -> None:
    assert normalize_host("Café.Example.COM.") == "xn--caf-dma.example.com"

    policy = ScopePolicy(
        allow_rules=[
            ("subdomain", "example.com", None),
            ("host", "api.other.test", 8443),
            ("host", "café.example.org", None),
        ],
        exclude_rules=[
            ("path_prefix", "/logout", None),
            ("host", "admin.example.com", None),
        ],
    )

    assert policy.check_url("https://app.example.com/home")[0] is True
    assert policy.check_url("https://example.com/")[0] is True
    assert policy.check_url("https://api.other.test:8443/v1")[0] is True
    assert policy.check_url("https://api.other.test:9000/v1")[0] is False
    assert policy.check_url("https://xn--caf-dma.example.org/")[0] is True
    assert policy.check_url("https://app.example.com/logout")[0] is False
    assert policy.check_url("https://admin.example.com/")[0] is False
    assert policy.check_url("https://evil.invalid/")[0] is False
    assert len(policy.audit_log) == 4


def test_redirect_out_of_scope_blocked_and_audited(tmp_path: Path) -> None:
    def _handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "allowed.local":
            return httpx.Response(302, headers={"Location": "http://outside.invalid/leak"})
        return httpx.Response(200, text="outside")

    policy = ScopePolicy(allow_rules=[("host", "allowed.local", None)])
    with httpx.Client(transport=httpx.MockTransport(_handler), follow_redirects=True) as client:
        client._tscan_scope_policy = policy  # type: ignore[attr-defined]
        with pytest.raises(ScopeViolationError, match="Redirection bloquée hors périmètre"):
            fetch_url(client, "http://allowed.local/start", max_retries=1)

    assert any("outside.invalid" in entry["url"] for entry in policy.audit_log)


def test_engagement_validity_and_orchestrator_enforcement(tmp_path: Path) -> None:
    eng = get_engine(tmp_path / "t.db")
    init_db(eng)
    now = datetime.now(UTC)

    with get_session(eng) as session:
        # Scan historique sans engagement reste consultable.
        hist = Scan(
            scan_type=ScanType.IMPORT,
            source="nuclei",
            target="https://legacy.local/",
            authorized=False,
        )
        session.add(hist)
        session.commit()
        assert session.get(Scan, hist.id) is not None

        tgt = create_target(session, "https://app.local/", criticality="high", owner="cirt")
        expired = create_engagement(
            session,
            mandate_ref="M-EXP",
            client_name="Demo",
            authorized_by="RSSI",
            valid_from=now - timedelta(days=10),
            valid_until=now - timedelta(days=1),
            target_id=tgt.id,
        )
        future = create_engagement(
            session,
            mandate_ref="M-FUT",
            client_name="Demo",
            authorized_by="RSSI",
            valid_from=now + timedelta(days=2),
            valid_until=now + timedelta(days=5),
            target_id=tgt.id,
        )
        active = create_engagement(
            session,
            mandate_ref="M-ACT",
            client_name="Demo",
            authorized_by="RSSI",
            valid_from=now - timedelta(hours=1),
            valid_until=now + timedelta(days=1),
            target_id=tgt.id,
        )

        # Sans autorisation ni engagement : refusé.
        with pytest.raises(ScanConfigError, match="ES-01"):
            run_recon_scan(session, ScanConfig(target="https://app.local/", authorized=False))

        # Engagement expiré ou futur : refusé.
        with pytest.raises(ScanConfigError, match="expiré"):
            run_recon_scan(
                session,
                ScanConfig(target="https://app.local/", authorized=False, engagement_id=expired.id),
            )
        with pytest.raises(ScanConfigError, match="pas encore actif"):
            run_recon_scan(
                session,
                ScanConfig(target="https://app.local/", authorized=False, engagement_id=future.id),
            )

        # Cible hors périmètre de l'engagement actif : refusée.
        with pytest.raises(ScanConfigError, match="hors périmètre"):
            run_recon_scan(
                session,
                ScanConfig(target="https://other.local/", authorized=False, engagement_id=active.id),
            )

        # Redirection hors périmètre pendant le scan : bloquée et auditée dans recon_json.
        def _redir_handler(request: httpx.Request) -> httpx.Response:
            if request.url.host == "app.local":
                return httpx.Response(302, headers={"Location": "https://evil.invalid/trap"})
            return httpx.Response(200, text="outside")

        with httpx.Client(transport=httpx.MockTransport(_redir_handler), follow_redirects=True) as mock_client:
            with pytest.raises(ScopeViolationError):
                run_recon_scan(
                    session,
                    ScanConfig(
                        target="https://app.local/",
                        authorized=False,
                        engagement_id=active.id,
                        allowed_tests=frozenset({"recon"}),
                    ),
                    http_client=mock_client,
                )

        saved_scan = session.query(Scan).filter_by(engagement_id=active.id).one()
        recon_data = json.loads(saved_scan.recon_json or "{}")
        assert recon_data.get("scope_audit")
        assert "evil.invalid" in recon_data["scope_audit"][0]["url"]


def test_cli_target_and_engagement_lifecycle(tmp_path: Path, monkeypatch) -> None:
    db_path = tmp_path / "cli_scope.db"
    monkeypatch.setattr("tscan_cli.main.get_engine", lambda *a, **kw: get_engine(db_path))

    runner = CliRunner()
    res = runner.invoke(
        app,
        ["target", "add", "https://Demo.Local/app", "--criticality", "high", "--owner", "soc"],
    )
    assert res.exit_code == 0, res.output
    assert "Cible #1 enregistrée" in res.output

    res_list = runner.invoke(app, ["target", "list"])
    assert res_list.exit_code == 0
    assert "https://demo.local/app" in res_list.output

    now = datetime.now(UTC)
    vf = (now - timedelta(days=1)).isoformat(timespec="seconds")
    vu = (now + timedelta(days=7)).isoformat(timespec="seconds")
    res_eng = runner.invoke(
        app,
        [
            "engagement",
            "add",
            "--mandate",
            "MANDAT-2026-01",
            "--client",
            "ANTIC",
            "--authorized-by",
            "DSI",
            "--valid-from",
            vf,
            "--valid-until",
            vu,
            "--target-id",
            "1",
            "--allow",
            "subdomain:demo.local",
            "--exclude",
            "path_prefix:/logout",
        ],
    )
    assert res_eng.exit_code == 0, res_eng.output
    assert "Engagement #1 créé" in res_eng.output

    res_show = runner.invoke(app, ["engagement", "show", "1"])
    assert res_show.exit_code == 0
    assert "MANDAT-2026-01" in res_show.output
    assert "exclude path_prefix=/logout" in res_show.output
