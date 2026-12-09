"""Tests des garde-fous ES-01 / ES-03 pour le mode potentiellement destructif (Étape B1)."""

from __future__ import annotations

import json

import httpx
import pytest

from tscan_core.db import get_engine, get_session, init_db
from tscan_core.models import Scan
from tscan_core.scan import orchestrator
from tscan_core.scan.config import ScanConfig, ScanConfigError


def test_unsafe_mode_requires_explicit_confirmation_and_authorization() -> None:
    with pytest.raises(ScanConfigError, match="ES-01 / ES-03"):
        ScanConfig(target="https://exemple.test/", authorized=True, safe_mode=False)

    with pytest.raises(ScanConfigError, match="ES-01 / ES-03"):
        ScanConfig(
            target="https://exemple.test/",
            authorized=False,
            safe_mode=False,
            unsafe_confirmed=True,
        )

    cfg = ScanConfig(
        target="https://exemple.test/",
        authorized=True,
        safe_mode=False,
        unsafe_confirmed=True,
    )
    payload = json.loads(cfg.to_json())
    assert payload["safe_mode"] is False
    assert payload["unsafe_confirmed"] is True


def test_orchestrator_enforces_scope_and_logs_unsafe_mode(monkeypatch, tmp_path) -> None:
    def _handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, html="<html><body>ok</body></html>")

    transport = httpx.MockTransport(_handler)
    orig_client = httpx.Client

    def _patched_client(*args, **kwargs):
        kwargs["transport"] = transport
        return orig_client(*args, **kwargs)

    monkeypatch.setattr(httpx, "Client", _patched_client)

    db_file = tmp_path / "unsafe_b1.db"
    eng = get_engine(db_file)
    init_db(eng)
    with get_session(eng) as session:
        cfg = ScanConfig(
            target="http://127.0.0.1:8098/",
            authorized=True,
            safe_mode=False,
            unsafe_confirmed=True,
            allowed_tests=frozenset({"recon"}),
        )
        outcome = orchestrator.run_recon_scan(session, cfg)
        assert outcome.recon_observations["unsafe_mode"]["enabled"] is True
        assert outcome.recon_observations["unsafe_mode"]["confirmed"] is True
        assert outcome.recon_observations["unsafe_mode"]["scope_enforced"] is True

        scan_row = session.get(Scan, outcome.scan_id)
        assert scan_row is not None
        assert scan_row.safe_mode is False
    eng.dispose()


def test_cli_unsafe_requires_confirm_and_reports_banner(tmp_path) -> None:
    from typer.testing import CliRunner

    from tscan_cli.main import app
    from tscan_core.models import ScanType
    from tscan_core.reporting import generate_report
    from tscan_core.reporting.render_html import render_html
    from tscan_core.reporting.render_markdown import render_markdown

    runner = CliRunner()
    res = runner.invoke(
        app,
        ["scan", "http://127.0.0.1:8098/", "--authorized", "--unsafe"],
    )
    assert res.exit_code != 0
    assert "ES-01 / ES-03" in res.output

    db_file = tmp_path / "report_unsafe.db"
    eng = get_engine(db_file)
    init_db(eng)
    with get_session(eng) as session:
        session.add(
            Scan(
                scan_type=ScanType.ACTIVE_SCAN,
                source="tscan_engine",
                target="http://127.0.0.1:8098/",
                authorized=True,
                safe_mode=False,
            )
        )
        session.commit()
        report = generate_report(session)
        assert report.has_unsafe_scans is True
        md = render_markdown(report)
        html = render_html(report)
        assert "Avertissement (ES-03)" in md
        assert "Avertissement (ES-03)" in html
    eng.dispose()
