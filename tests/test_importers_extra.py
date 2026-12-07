"""Tests pour LOT-15 — Importeurs supplémentaires (Burp, SARIF, Acunetix, DefectDojo) & auto-détection."""

from __future__ import annotations

import json

import httpx
import pytest
from typer.testing import CliRunner

from tscan_cli.main import app
from tscan_core.db import get_engine, get_session, init_db
from tscan_core.importers import (
    UnsupportedFormatError,
    detect_import_format,
    fetch_defectdojo_findings,
    import_file,
)
from tscan_core.importers.acunetix import AcunetixParseError, parse_acunetix_xml
from tscan_core.importers.burp import BurpParseError, parse_burp_xml
from tscan_core.importers.defectdojo import DefectDojoParseError
from tscan_core.importers.sarif_import import SarifParseError


def test_lot15_burp_xml_and_xxe_rejection(tmp_path) -> None:
    burp_file = tmp_path / "burp.xml"
    burp_file.write_text(
        """<?xml version="1.0" encoding="utf-8"?>
<issues>
  <issue>
    <serialNumber>1</serialNumber>
    <type>2097408</type>
    <name>Cross-site scripting (reflected)</name>
    <host>https://example.test</host>
    <path>/search?q=1</path>
    <severity>High</severity>
    <issueDetail>Reflected XSS payload</issueDetail>
  </issue>
</issues>""",
        encoding="utf-8",
    )
    assert detect_import_format(burp_file) == "burp"
    eng = get_engine(":memory:")
    init_db(eng)
    with get_session(eng) as session:
        scan = import_file(session, "auto", "https://example.test", burp_file)
        assert scan.source == "burp"
        assert len(scan.findings) == 1
        f = scan.findings[0]
        assert f.category == "xss"
        assert f.severity == "high"
        assert f.matched_at == "https://example.test/search?q=1"
        assert "<issue>" in (f.raw_result or "")

    xxe_file = tmp_path / "xxe.xml"
    xxe_file.write_text('<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><issues/>', encoding="utf-8")
    with pytest.raises(BurpParseError):
        parse_burp_xml(xxe_file)


def test_lot15_sarif_import_and_malformed(tmp_path) -> None:
    sarif_file = tmp_path / "report.sarif"
    sarif_file.write_text(
        json.dumps(
            {
                "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
                "version": "2.1.0",
                "runs": [
                    {
                        "tool": {
                            "driver": {
                                "name": "semgrep",
                                "rules": [
                                    {
                                        "id": "sql-injection",
                                        "shortDescription": {"text": "SQL Injection"},
                                    }
                                ],
                            }
                        },
                        "results": [
                            {
                                "ruleId": "sql-injection",
                                "level": "error",
                                "message": {"text": "Unsanitized SQL query"},
                                "locations": [
                                    {"physicalLocation": {"artifactLocation": {"uri": "https://example.test/api"}}}
                                ],
                            }
                        ],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    assert detect_import_format(sarif_file) == "sarif"
    eng = get_engine(":memory:")
    init_db(eng)
    with get_session(eng) as session:
        scan = import_file(session, "auto", "https://example.test", sarif_file)
        assert scan.source == "sarif"
        assert len(scan.findings) == 1
        assert scan.findings[0].category == "sqli"
        assert scan.findings[0].severity == "high"

    bad_sarif = tmp_path / "bad.sarif"
    bad_sarif.write_text('{"invalid": true}', encoding="utf-8")
    with pytest.raises(SarifParseError):
        import_file(get_session(eng), "sarif", "https://example.test", bad_sarif)


def test_lot15_acunetix_and_defectdojo_and_cli_auto(tmp_path, monkeypatch) -> None:
    acu_file = tmp_path / "acunetix.xml"
    acu_file.write_text(
        """<?xml version="1.0"?>
<ScanGroup>
  <Scan>
    <StartURL>https://example.test</StartURL>
    <ReportItems>
      <ReportItem>
        <Name>Directory Listing</Name>
        <Severity>medium</Severity>
        <Affects>/backup/</Affects>
        <Description>Directory listing enabled</Description>
        <CWE>CWE-548</CWE>
      </ReportItem>
    </ReportItems>
  </Scan>
</ScanGroup>""",
        encoding="utf-8",
    )
    assert detect_import_format(acu_file) == "acunetix"
    parsed_acu = parse_acunetix_xml(acu_file)
    assert len(parsed_acu) == 1
    assert parsed_acu[0].matched_at == "https://example.test/backup/"

    bad_acu = tmp_path / "bad_acu.xml"
    bad_acu.write_text("<not_acunetix/>", encoding="utf-8")
    with pytest.raises(AcunetixParseError):
        parse_acunetix_xml(bad_acu)

    dd_file = tmp_path / "defectdojo.json"
    dd_file.write_text(
        json.dumps(
            {
                "results": [
                    {
                        "id": 42,
                        "title": "Server-Side Request Forgery",
                        "severity": "Critical",
                        "description": "SSRF in proxy endpoint",
                        "url": "https://example.test/proxy",
                        "cve": "CVE-2024-9999",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    assert detect_import_format(dd_file) == "defectdojo"

    db_path = tmp_path / "lot15.db"
    monkeypatch.setattr("tscan_cli.main.get_engine", lambda: get_engine(db_path))
    runner = CliRunner()
    res = runner.invoke(app, ["import", str(dd_file), "-t", "https://example.test"])
    assert res.exit_code == 0
    assert "1 résultat(s) importé(s)" in res.stdout

    # API DefectDojo optionnelle (simulée)
    monkeypatch.setenv("DD_TOKEN", "tok-123")
    transport = httpx.MockTransport(
        lambda req: httpx.Response(
            200,
            json={"results": [{"id": 7, "title": "Unvalidated Redirect", "severity": "Low"}]},
        )
    )
    api_findings = fetch_defectdojo_findings(
        "https://dd.local", "env:DD_TOKEN", engagement_id=1, transport=transport
    )
    assert len(api_findings) == 1
    assert api_findings[0].category == "open-redirect"

    bad_dd = tmp_path / "bad_dd.json"
    bad_dd.write_text("{corrupt", encoding="utf-8")
    with pytest.raises(DefectDojoParseError):
        import_file(get_session(get_engine(":memory:")), "defectdojo", "t", bad_dd)

    unknown = tmp_path / "unknown.txt"
    unknown.write_text("hello world", encoding="utf-8")
    with pytest.raises(UnsupportedFormatError):
        detect_import_format(unknown)
