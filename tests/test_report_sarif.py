"""Tests de l'export SARIF 2.1.0 (LOT-02)."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

import tscan_cli.main as cli
from tscan_core.db import get_engine, get_session, init_db
from tscan_core.models import Finding, FindingStatus, Scan, ScanType
from tscan_core.reporting import Report, ReportFinding, ReportTarget, generate_report
from tscan_core.reporting.sarif import SARIF_SCHEMA_URL, SARIF_VERSION, build_sarif, render_sarif

runner = CliRunner()


def _finding(
    idx: int,
    *,
    severity: str = "medium",
    rule_id: str | None = "RULE-MISCONFIG-001",
    matched_at: str | None = "https://example.local/admin",
    status: FindingStatus = FindingStatus.PROBABLE,
) -> ReportFinding:
    return ReportFinding(
        id=idx,
        title=f"Constat #{idx}",
        description="Description technique.",
        severity=severity,
        status=status,
        confidence_score=0.75,
        category="misconfig",
        matched_at=matched_at,
        external_id=None,
        scan_source="tscan_engine",
        scan_started_at="2026-12-03T09:00:00+00:00",
        score_explanation=["Score 0.75"],
        evidences=["En-tête absent"],
        status_history=["unvalidated -> probable (tscan_engine)"],
        recommendation="Corriger la configuration.",
        references=["https://owasp.org/"],
        cwe_ids=["CWE-693"],
        cwe_links=["https://cwe.mitre.org/data/definitions/693.html"],
        rule_id=rule_id,
    )


def test_sarif_empty_report_is_valid() -> None:
    report = Report(
        generated_at="2026-12-03T09:00:00+00:00",
        targets=[],
        total_findings=0,
    )
    doc = json.loads(render_sarif(report))
    assert doc["$schema"] == SARIF_SCHEMA_URL
    assert doc["version"] == SARIF_VERSION
    assert doc["runs"] == []


def test_sarif_severity_status_mapping_and_driver_rules() -> None:
    findings = [
        _finding(1, severity="critical", status=FindingStatus.CONFIRMED),
        _finding(2, severity="high", status=FindingStatus.PROBABLE),
        _finding(3, severity="medium", status=FindingStatus.POTENTIAL_FALSE_POSITIVE),
        _finding(4, severity="low", rule_id=None),
        _finding(5, severity="info", rule_id="RULE-SERVER-HEADER-001"),
    ]
    report = Report(
        generated_at="2026-12-03T09:00:00+00:00",
        targets=[ReportTarget(target="https://example.local/", findings=findings)],
        total_findings=len(findings),
    )
    sarif = build_sarif(report)
    assert len(sarif["runs"]) == 1
    run = sarif["runs"][0]

    driver = run["tool"]["driver"]
    assert driver["name"] == "Tscan"
    driver_rule_ids = [r["id"] for r in driver["rules"]]
    assert "RULE-MISCONFIG-001" in driver_rule_ids

    results = run["results"]
    assert [r["level"] for r in results] == ["error", "error", "warning", "note", "note"]
    assert [r["properties"]["status"] for r in results] == [
        "confirmed",
        "probable",
        "potential_false_positive",
        "probable",
        "probable",
    ]
    for result in results:
        assert result["ruleId"] == driver["rules"][result["ruleIndex"]]["id"]
        loc = result["locations"][0]["physicalLocation"]["artifactLocation"]
        assert "uri" in loc
        assert "region" not in result["locations"][0]["physicalLocation"]


def test_sarif_uri_encoding_non_ascii_and_spaces() -> None:
    finding = _finding(
        1,
        matched_at="https://example.local/espace ici/éàü?q=test valeur",
    )
    report = Report(
        generated_at="2026-12-03T09:00:00+00:00",
        targets=[ReportTarget(target="https://example.local/", findings=[finding])],
        total_findings=1,
    )
    sarif = build_sarif(report)
    uri = sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert " " not in uri
    assert "%20" in uri
    assert "%C3%A9" in uri


def test_cli_report_sarif_file_and_stdout(tmp_path: Path) -> None:
    db_path = tmp_path / "cli_sarif.db"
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
            session.add(
                Finding(
                    scan_id=scan.id,
                    rule_id="RULE-MISCONFIG-001",
                    title="En-tête X-Content-Type-Options manquant",
                    category="misconfig",
                    severity="low",
                    matched_at="https://example.local/",
                    status=FindingStatus.PROBABLE,
                    confidence_score=0.7,
                )
            )
            session.commit()
            assert generate_report(session).total_findings == 1

        out_sarif = tmp_path / "rapport.sarif"
        res_file = runner.invoke(
            cli.app, ["report", "--format", "sarif", "--output", str(out_sarif)]
        )
        assert res_file.exit_code == 0, res_file.stdout
        parsed = json.loads(out_sarif.read_text(encoding="utf-8"))
        assert parsed["version"] == "2.1.0"
        assert len(parsed["runs"][0]["results"]) == 1

        res_stdout = runner.invoke(cli.app, ["report", "--format", "sarif"])
        assert res_stdout.exit_code == 0
        parsed_stdout = json.loads(res_stdout.stdout)
        assert parsed_stdout["version"] == "2.1.0"
    finally:
        cli.get_engine, cli.init_db = orig_get_engine, orig_init_db
