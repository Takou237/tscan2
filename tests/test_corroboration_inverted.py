"""Tests pour LOT-14 — Corroboration inversée."""

from __future__ import annotations

import json

import httpx
from typer.testing import CliRunner

from tscan_cli.main import app
from tscan_core.db import get_engine, get_session, init_db
from tscan_core.importers.reobserve_service import targeted_reobserve_detail
from tscan_core.models import (
    CorroborationStatus,
    Finding,
    FindingStatus,
    Scan,
    ScanType,
)
from tscan_core.reporting import generate_report
from tscan_core.reporting.render_html import render_html
from tscan_core.reporting.render_markdown import render_markdown
from tscan_gui.viewmodel import list_findings


def _seed_finding(session, *, matched_at: str | None, category: str = "xss", status: FindingStatus = FindingStatus.PROBABLE) -> Finding:
    scan = Scan(
        scan_type=ScanType.IMPORT,
        source="zap",
        target="http://lab.local/",
        authorized=True,
    )
    session.add(scan)
    session.flush()
    finding = Finding(
        scan_id=scan.id,
        title="XSS réfléchi",
        category=category,
        severity="high",
        status=status,
        confidence_score=0.70,
        matched_at=matched_at,
    )
    session.add(finding)
    session.flush()
    return finding


def test_lot14_404_contradicts_and_flags_potential_fp() -> None:
    eng = get_engine(":memory:")
    init_db(eng)
    transport = httpx.MockTransport(lambda req: httpx.Response(404, text="Not found"))
    with httpx.Client(transport=transport) as client, get_session(eng) as session:
        finding = _seed_finding(session, matched_at="http://lab.local/gone")
        detail = targeted_reobserve_detail(session, finding, client)
        assert detail.status == CorroborationStatus.CONTRADICTED
        assert detail.contradicted is True
        assert finding.corroboration_status == "contradicted"
        assert finding.review_priority == "high"
        history = json.loads(finding.corroboration_history_json or "[]")
        assert len(history) == 1
        assert history[0]["status_code"] == 404


def test_lot14_200_not_reproduced_keeps_probable_with_high_priority() -> None:
    eng = get_engine(":memory:")
    init_db(eng)
    transport = httpx.MockTransport(lambda req: httpx.Response(200, text="OK"))
    with httpx.Client(transport=transport) as client, get_session(eng) as session:
        finding = _seed_finding(session, matched_at="http://lab.local/page")
        detail = targeted_reobserve_detail(session, finding, client)
        assert detail.status == CorroborationStatus.NOT_REPRODUCED
        assert detail.contradicted is False
        assert finding.status == FindingStatus.PROBABLE
        assert finding.status != FindingStatus.FALSE_POSITIVE
        assert finding.corroboration_status == "not_reproduced"
        assert finding.review_priority == "high"
        history = json.loads(finding.corroboration_history_json or "[]")
        assert len(history) == 1
        assert history[0]["status"] == "not_reproduced"


def test_lot14_network_error_records_error_without_fp() -> None:
    eng = get_engine(":memory:")
    init_db(eng)

    def _boom(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=request)

    transport = httpx.MockTransport(_boom)
    with httpx.Client(transport=transport) as client, get_session(eng) as session:
        finding = _seed_finding(session, matched_at="http://lab.local/err")
        detail = targeted_reobserve_detail(session, finding, client)
        assert detail.status == CorroborationStatus.ERROR
        assert detail.contradicted is False
        assert finding.status == FindingStatus.PROBABLE
        assert finding.corroboration_status == "error"
        assert finding.review_priority == "high"


def test_lot14_skipped_when_not_reobservable() -> None:
    eng = get_engine(":memory:")
    init_db(eng)
    transport = httpx.MockTransport(lambda req: httpx.Response(200, text="OK"))
    with httpx.Client(transport=transport) as client, get_session(eng) as session:
        finding = _seed_finding(session, matched_at=None, category="tls")
        detail = targeted_reobserve_detail(session, finding, client)
        assert detail.status == CorroborationStatus.SKIPPED
        assert detail.contradicted is False
        assert finding.status == FindingStatus.PROBABLE
        assert finding.corroboration_status == "skipped"


def test_lot14_cli_gui_and_report_filters(tmp_path, monkeypatch) -> None:
    db_path = tmp_path / "lot14.db"
    monkeypatch.setattr("tscan_cli.main.get_engine", lambda: get_engine(db_path))
    eng = get_engine(db_path)
    init_db(eng)
    with get_session(eng) as session:
        f_prio = _seed_finding(session, matched_at="http://lab.local/a")
        f_prio.corroboration_status = "not_reproduced"
        f_prio.review_priority = "high"

        f_contra = _seed_finding(
            session,
            matched_at="http://lab.local/b",
            status=FindingStatus.POTENTIAL_FALSE_POSITIVE,
        )
        f_contra.title = "Contredit 404"
        f_contra.corroboration_status = "contradicted"
        f_contra.review_priority = "high"

        f_ok = _seed_finding(session, matched_at="http://lab.local/c")
        f_ok.title = "Déjà reproduit"
        f_ok.corroboration_status = "reproduced"
        f_ok.review_priority = "normal"
        session.commit()

        rows_prio = list_findings(session, priority_review_only=True)
        assert len(rows_prio) == 2
        assert all(r.review_priority == "high" for r in rows_prio)

        report = generate_report(session)
        md = render_markdown(report)
        html = render_html(report)
        assert "Non reproduit (à revoir en priorité)" in md
        assert "Contredit (potentiel faux positif)" in md
        assert "Non reproduit (à revoir en priorité)" in html
        assert "Contredit (potentiel faux positif)" in html

    runner = CliRunner()
    res = runner.invoke(app, ["list", "--priority-review"])
    assert res.exit_code == 0
    assert "[À REVOIR]" in res.stdout
    assert "Déjà reproduit" not in res.stdout
