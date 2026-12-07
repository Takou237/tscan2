"""Tests des statistiques de faux positifs par règle (LOT-05)."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

from typer.testing import CliRunner

import tscan_cli.main as cli
from tscan_core.db import get_engine, get_session, init_db
from tscan_core.history import (
    compute_fp_stats,
    render_stats_json,
    render_stats_markdown,
    render_stats_table,
    wilson_interval,
)
from tscan_core.models import Finding, FindingStatus, Scan, ScanType, StatusHistory
from tscan_core.status import AUTOMATIC_ACTOR, change_status, correct_status_manually

runner = CliRunner()


def test_stats_unreviewed_do_not_dilute_and_multiple_transitions() -> None:
    engine = get_engine(":memory:")
    init_db(engine)
    with get_session(engine) as session:
        scan = Scan(
            scan_type=ScanType.ACTIVE_SCAN,
            source="tscan_engine",
            target="https://example.local/",
            authorized=True,
        )
        session.add(scan)
        session.flush()

        # f1 : revue humaine multiple -> confirmé au final
        f1 = Finding(
            scan_id=scan.id,
            rule_id="RULE-XSS-001",
            title="XSS 1",
            category="xss",
            severity="high",
            status=FindingStatus.PROBABLE,
            confidence_score=0.70,
        )
        # f2 : revue humaine -> faux positif
        f2 = Finding(
            scan_id=scan.id,
            rule_id="RULE-XSS-001",
            title="XSS 2",
            category="xss",
            severity="high",
            status=FindingStatus.PROBABLE,
            confidence_score=0.70,
        )
        # f3 : non revu (uniquement moteur) -> ne doit pas diluer fp_rate
        f3 = Finding(
            scan_id=scan.id,
            rule_id="RULE-XSS-001",
            title="XSS 3",
            category="xss",
            severity="high",
            status=FindingStatus.PROBABLE,
            confidence_score=0.70,
        )
        session.add_all([f1, f2, f3])
        session.flush()

        change_status(session, f3, FindingStatus.PROBABLE, changed_by=AUTOMATIC_ACTOR, reason="init")
        correct_status_manually(session, f1, FindingStatus.POTENTIAL_FALSE_POSITIVE, changed_by="alice", reason="doute")
        correct_status_manually(session, f1, FindingStatus.CONFIRMED, changed_by="alice", reason="confirmé")
        correct_status_manually(session, f2, FindingStatus.FALSE_POSITIVE, changed_by="bob", reason="FP")

        hist_before = session.query(StatusHistory).count()
        score_f3_before = f3.confidence_score

        stats = compute_fp_stats(session, by="rule", include_wilson=True)
        assert session.query(StatusHistory).count() == hist_before
        assert f3.confidence_score == score_f3_before

        assert len(stats.rows) == 1
        row = stats.rows[0]
        assert row.key == "RULE-XSS-001"
        assert row.total_findings == 3
        assert row.reviewed == 2
        assert row.confirmed == 1
        assert row.false_positive == 1
        assert row.fp_rate == 0.5
        assert row.wilson_low is not None and row.wilson_high is not None
        assert 0.0 <= row.wilson_low < row.fp_rate < row.wilson_high <= 1.0


def test_stats_since_filter_and_groupings() -> None:
    engine = get_engine(":memory:")
    init_db(engine)
    with get_session(engine) as session:
        scan = Scan(
            scan_type=ScanType.ACTIVE_SCAN,
            source="tscan_engine",
            target="https://target-a.local/",
            authorized=True,
        )
        session.add(scan)
        session.flush()

        old_dt = datetime(2026, 1, 1, 10, 0, tzinfo=UTC)
        new_dt = datetime(2026, 12, 1, 10, 0, tzinfo=UTC)

        f_old = Finding(
            scan_id=scan.id,
            rule_id="RULE-OLD-001",
            title="Old",
            category="misconfig",
            severity="low",
            status=FindingStatus.PROBABLE,
            created_at=old_dt,
        )
        f_new = Finding(
            scan_id=scan.id,
            rule_id="RULE-NEW-001",
            title="New",
            category="misconfig",
            severity="medium",
            status=FindingStatus.PROBABLE,
            created_at=new_dt,
        )
        session.add_all([f_old, f_new])
        session.flush()

        h_old = StatusHistory(
            finding_id=f_old.id,
            old_status=FindingStatus.PROBABLE,
            new_status=FindingStatus.FALSE_POSITIVE,
            changed_by="alice",
            changed_at=old_dt + timedelta(minutes=5),
        )
        h_new = StatusHistory(
            finding_id=f_new.id,
            old_status=FindingStatus.PROBABLE,
            new_status=FindingStatus.CONFIRMED,
            changed_by="alice",
            changed_at=new_dt + timedelta(minutes=5),
        )
        session.add_all([h_old, h_new])
        session.commit()

        filtered = compute_fp_stats(session, by="rule", since=datetime(2026, 6, 1, tzinfo=UTC))
        assert [r.key for r in filtered.rows] == ["RULE-NEW-001"]

        for mode in ("status", "target", "severity"):
            rep = compute_fp_stats(session, by=mode)
            assert len(rep.rows) >= 1
            assert "Statistiques" in render_stats_table(rep)
            assert "Statistiques de faux positifs" in render_stats_markdown(rep)
            assert json.loads(render_stats_json(rep))["group_by"] == mode


def test_wilson_interval_zero_total() -> None:
    assert wilson_interval(0, 0) is None


def test_cli_stats_command(tmp_path: Path) -> None:
    db_path = tmp_path / "stats_cli.db"
    orig_get_engine, orig_init_db = cli.get_engine, cli.init_db
    cli.get_engine = lambda: get_engine(db_path)
    cli.init_db = init_db
    try:
        eng = get_engine(db_path)
        init_db(eng)
        with get_session(eng) as session:
            scan = Scan(
                scan_type=ScanType.ACTIVE_SCAN,
                source="tscan_engine",
                target="https://example.local/",
                authorized=True,
            )
            session.add(scan)
            session.flush()
            f = Finding(
                scan_id=scan.id,
                rule_id="RULE-BAC-001",
                title="Admin exposé",
                category="bac",
                severity="high",
                status=FindingStatus.PROBABLE,
            )
            session.add(f)
            session.flush()
            correct_status_manually(session, f, FindingStatus.FALSE_POSITIVE, changed_by="analyst", reason="FP")

        res = runner.invoke(
            cli.app, ["stats", "--by", "rule", "--format", "json", "--wilson"]
        )
        assert res.exit_code == 0, res.stdout
        data = json.loads(res.stdout)
        assert data["rows"][0]["fp_rate"] == 1.0
    finally:
        cli.get_engine, cli.init_db = orig_get_engine, orig_init_db
