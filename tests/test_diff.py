"""Tests du diff de scans et des empreintes stables (LOT-03)."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

from typer.testing import CliRunner

import tscan_cli.main as cli
from tscan_core.db import get_engine, get_session, init_db
from tscan_core.history import (
    FINGERPRINT_VERSION,
    compute_diff,
    compute_finding_fingerprint,
    compute_target_diff,
    reindex_fingerprints,
    render_diff_json,
    render_diff_markdown,
    render_diff_table,
)
from tscan_core.importers import import_file
from tscan_core.models import Finding, FindingStatus, Scan, ScanType, StatusHistory
from tscan_core.reporting import generate_report

runner = CliRunner()


def _make_scan(session, target: str, offset_min: int, source: str = "tscan_engine") -> Scan:
    scan = Scan(
        scan_type=ScanType.ACTIVE_SCAN if source == "tscan_engine" else ScanType.IMPORT,
        source=source,
        target=target,
        started_at=datetime(2026, 12, 1, 9, 0, tzinfo=UTC) + timedelta(minutes=offset_min),
        authorized=True,
    )
    session.add(scan)
    session.flush()
    return scan


def _add_finding(
    session,
    scan: Scan,
    *,
    rule_id: str | None = "RULE-MISCONFIG-001",
    check_id: str | None = None,
    title: str = "En-tête manquant",
    category: str = "misconfig",
    severity: str = "medium",
    status: FindingStatus = FindingStatus.PROBABLE,
    matched_at: str = "https://example.local/",
) -> Finding:
    finding = Finding(
        scan_id=scan.id,
        rule_id=rule_id,
        check_id=check_id,
        title=title,
        category=category,
        severity=severity,
        status=status,
        matched_at=matched_at,
    )
    finding.fingerprint = compute_finding_fingerprint(finding, target=scan.target)
    finding.fingerprint_version = FINGERPRINT_VERSION
    session.add(finding)
    session.flush()
    return finding


def test_diff_identical_scans_has_no_changes() -> None:
    engine = get_engine(":memory:")
    init_db(engine)
    with get_session(engine) as session:
        s1 = _make_scan(session, "https://example.local/", 0)
        s2 = _make_scan(session, "https://example.local/", 10)
        _add_finding(session, s1, check_id="hsts")
        _add_finding(session, s2, check_id="hsts")
        session.commit()

        diff = compute_diff(s1, s2)
        assert not diff.has_changes
        assert diff.counts["persisting"] == 1
        assert diff.counts["new"] == 0
        assert diff.counts["fixed"] == 0


def test_diff_all_categories_and_reopened_and_readonly() -> None:
    engine = get_engine(":memory:")
    init_db(engine)
    with get_session(engine) as session:
        target = "https://example.local/"
        s1 = _make_scan(session, target, 0)
        s2 = _make_scan(session, target, 10)
        s3 = _make_scan(session, target, 20)

        # s1 : f_reopen + f_fixed_early
        _add_finding(session, s1, rule_id="RULE-XSS-001", matched_at="https://example.local/?q=1")
        # s2 : f_reopen absent (corrigé), + f_persist + f_status + f_sev + f_fixed
        _add_finding(session, s2, check_id="persist")
        _add_finding(session, s2, check_id="status", status=FindingStatus.PROBABLE)
        _add_finding(session, s2, check_id="sev", severity="low")
        _add_finding(session, s2, check_id="will_fix")
        # s3 : f_reopen réapparu, f_persist, f_status changé, f_sev changé, f_new
        _add_finding(session, s3, rule_id="RULE-XSS-001", matched_at="https://example.local/?q=1")
        _add_finding(session, s3, check_id="persist")
        _add_finding(session, s3, check_id="status", status=FindingStatus.CONFIRMED)
        _add_finding(session, s3, check_id="sev", severity="high")
        _add_finding(session, s3, check_id="brand_new")
        session.commit()

        history_before = session.query(StatusHistory).count()
        diff = compute_target_diff(session, target, last=2)
        assert session.query(StatusHistory).count() == history_before

        assert diff.has_changes
        assert diff.counts["new"] == 1
        assert diff.counts["reopened"] == 1
        assert diff.counts["fixed"] == 1
        assert diff.counts["status_changed"] == 1
        assert diff.counts["severity_changed"] == 1
        assert diff.counts["persisting"] == 1
        assert "Diff de scans" in render_diff_table(diff)
        assert "Évolution des scans" in render_diff_markdown(diff)
        parsed_json = json.loads(render_diff_json(diff))
        assert parsed_json["counts"]["reopened"] == 1


def test_diff_title_change_with_same_rule_id_is_persisting() -> None:
    engine = get_engine(":memory:")
    init_db(engine)
    with get_session(engine) as session:
        s1 = _make_scan(session, "https://example.local/", 0)
        s2 = _make_scan(session, "https://example.local/", 10)
        _add_finding(session, s1, rule_id="RULE-CSP-NOTSET-001", title="CSP manquante")
        _add_finding(session, s2, rule_id="RULE-CSP-NOTSET-001", title="Content Security Policy Header Not Set")
        session.commit()

        diff = compute_diff(s1, s2)
        assert not diff.has_changes
        assert diff.counts["persisting"] == 1


def test_fingerprint_stability_across_imports() -> None:
    fixture = Path("tests/fixtures/nuclei_sample.jsonl")
    engine = get_engine(":memory:")
    init_db(engine)
    with get_session(engine) as session:
        s1 = import_file(session, "nuclei", "https://target.local/", fixture)
        s2 = import_file(session, "nuclei", "https://target.local/", fixture)
        fps1 = sorted(f.fingerprint for f in s1.findings)
        fps2 = sorted(f.fingerprint for f in s2.findings)
        assert fps1 == fps2
        assert all(fp is not None and len(fp) == 64 for fp in fps1)
        assert not compute_diff(s1, s2).has_changes


def test_reindex_fingerprints_idempotent_and_cli(tmp_path: Path) -> None:
    db_path = tmp_path / "diff_cli.db"
    orig_get_engine, orig_init_db = cli.get_engine, cli.init_db
    cli.get_engine = lambda: get_engine(db_path)
    cli.init_db = init_db
    try:
        eng = get_engine(db_path)
        init_db(eng)
        with get_session(eng) as session:
            s1 = _make_scan(session, "https://example.local/", 0)
            s2 = _make_scan(session, "https://example.local/", 10)
            f1 = _add_finding(session, s1, check_id="hsts")
            f1.fingerprint = None
            f1.fingerprint_version = None
            _add_finding(session, s2, check_id="hsts")
            _add_finding(session, s2, check_id="xcto")
            session.commit()

            assert reindex_fingerprints(session) == 1
            assert reindex_fingerprints(session) == 0

            rep = generate_report(session, target="https://example.local/")
            assert rep.targets[0].diff_summary is not None
            assert rep.targets[0].diff_summary["counts"]["new"] == 1

        res_reindex = runner.invoke(cli.app, ["db", "reindex-fingerprints"])
        assert res_reindex.exit_code == 0, res_reindex.stdout
        assert "0 constat(s)" in res_reindex.stdout

        res_diff = runner.invoke(
            cli.app, ["diff", "--target", "https://example.local/", "--format", "json"]
        )
        assert res_diff.exit_code == 0, res_diff.stdout
        assert json.loads(res_diff.stdout)["counts"]["new"] == 1
    finally:
        cli.get_engine, cli.init_db = orig_get_engine, orig_init_db
