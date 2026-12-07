"""Tests pour LOT-16 : modèle de risque v2 (0-100), facteurs et SLA par gravité."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

from typer.testing import CliRunner

from tscan_cli.main import app
from tscan_core.db import get_engine, get_session, init_db
from tscan_core.models import Finding, FindingStatus, Scan, ScanType
from tscan_core.reporting import generate_report
from tscan_core.reporting.render_markdown import render_markdown
from tscan_core.risk import RISK_MODEL_VERSION, compute_risk_v2, compute_sla_status
from tscan_core.scan.scope import create_target


def test_risk_v2_determinism_and_factor_sensitivity() -> None:
    now = datetime(2026, 12, 3, 12, 0, tzinfo=UTC)
    a = compute_risk_v2(
        severity="high",
        cvss_score=7.5,
        epss_score=0.40,
        in_kev=False,
        asset_criticality="high",
        exposure="internet",
        auth_required=False,
        sensitive_data=True,
        created_at=now,
        now=now,
    )
    b = compute_risk_v2(
        severity="high",
        cvss_score=7.5,
        epss_score=0.40,
        in_kev=False,
        asset_criticality="high",
        exposure="internet",
        auth_required=False,
        sensitive_data=True,
        created_at=now,
        now=now,
    )
    assert a == b
    assert a.risk_model_version == RISK_MODEL_VERSION
    assert 0.0 <= a.risk_score <= 100.0
    assert a.risk_factors["epss_bonus"] == 8.0
    assert a.risk_factors["asset_criticality_bonus"] == 6.0
    assert a.risk_factors["exposure_bonus"] == 8.0

    # KEV force un plancher >= 80 (bande critical) même sur une gravité medium.
    kev_low = compute_risk_v2(severity="medium", in_kev=True)
    assert kev_low.risk_score >= 80.0
    assert kev_low.risk_band == "critical"

    # L'authentification requise réduit légèrement l'exposition.
    auth_req = compute_risk_v2(severity="high", auth_required=True)
    no_auth = compute_risk_v2(severity="high", auth_required=False)
    assert auth_req.risk_score < no_auth.risk_score


def test_sla_statuses_and_edge_cases() -> None:
    created = datetime(2026, 12, 1, 10, 0, tzinfo=UTC)
    assert compute_sla_status(severity="critical", created_at=created, now=created + timedelta(days=2)).status == "ok"
    assert compute_sla_status(severity="critical", created_at=created, now=created + timedelta(days=6)).status == "at_risk"
    assert compute_sla_status(severity="critical", created_at=created, now=created + timedelta(days=8)).status == "breached"
    assert compute_sla_status(
        severity="critical",
        created_at=created,
        is_closed=True,
        now=created + timedelta(days=10),
    ).status == "closed"

    # Cas limite : sans CVE/EPSS/actif classé, le modèle reste déterministe et borné.
    minimal = compute_risk_v2(severity="unknown")
    assert minimal.risk_score >= 0.0
    assert minimal.sla is None


def test_risk_v2_in_report_and_cli_show(tmp_path: Path, monkeypatch) -> None:
    db_path = tmp_path / "risk.db"
    eng = get_engine(db_path)
    init_db(eng)
    monkeypatch.setattr("tscan_cli.main.get_engine", lambda *a, **kw: get_engine(db_path))

    with get_session(eng) as session:
        tgt = create_target(session, "https://crit.local/", criticality="critical")
        scan = Scan(
            scan_type=ScanType.ACTIVE_SCAN,
            source="tscan_engine",
            target="https://crit.local/",
            target_id=tgt.id,
            authorized=True,
        )
        session.add(scan)
        session.flush()
        finding = Finding(
            scan_id=scan.id,
            title="Injection SQL critique",
            category="sqli",
            severity="critical",
            status=FindingStatus.PROBABLE,
            confidence_score=0.78,
            matched_at="https://crit.local/api",
        )
        session.add(finding)
        session.commit()

        report = generate_report(session, target="https://crit.local/")
        rf = report.targets[0].findings[0]
        assert rf.risk_model_version == RISK_MODEL_VERSION
        assert rf.risk_band in ("high", "critical")
        assert rf.sla_status == "ok"
        # confidence_score et status inchangés par le modèle de risque.
        assert rf.confidence_score == 0.78
        assert rf.status == FindingStatus.PROBABLE

        md = render_markdown(report)
        assert "[SLA: ok]" in md

    res = CliRunner().invoke(app, ["show", "1"])
    assert res.exit_code == 0, res.output
    assert "Risque v2.0" in res.output
    assert "SLA=ok" in res.output
