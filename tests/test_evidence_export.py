"""Tests de LOT-06 — Preuves enrichies (HAR 1.2, captures optionnelles, purge)."""

from __future__ import annotations

import builtins
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

from typer.testing import CliRunner

from tscan_cli.main import app
from tscan_core.db import get_engine, get_session, init_db
from tscan_core.evidence import (
    REDACTED,
    build_har,
    capture_screenshot,
    export_finding_evidence,
    prune_evidence,
    records_to_har_inputs,
)
from tscan_core.models import Evidence, EvidenceType, Finding, FindingStatus, Scan, ScanType
from tscan_core.scan.request_log import RequestHistory, RequestRecord


def _seed_finding(db_path: Path) -> int:
    eng = get_engine(db_path)
    init_db(eng)
    with get_session(eng) as session:
        scan = Scan(
            scan_type=ScanType.ACTIVE_SCAN,
            source="tscan_engine",
            target="http://lab.local/",
            authorized=True,
        )
        session.add(scan)
        session.flush()
        finding = Finding(
            scan_id=scan.id,
            rule_id="RULE-XSS-001",
            title="XSS réfléchi",
            category="xss",
            severity="high",
            status=FindingStatus.PROBABLE,
            matched_at="http://lab.local/search?q=1&token=supersecret123&password=pw",
            probe_json=json.dumps(
                {
                    "request_url": "http://lab.local/search?q=1&api_key=XYZ999",
                    "method": "GET",
                    "status_code": 200,
                    "request_headers": {
                        "Authorization": "Bearer secret-jwt-token",
                        "Cookie": "sessionid=abc123",
                        "X-Custom": "safe-value",
                    },
                }
            ),
        )
        session.add(finding)
        session.commit()
        return finding.id


def test_har_structure_and_secret_masking(tmp_path: Path) -> None:
    history = RequestHistory()
    history.add(
        RequestRecord(
            id=1,
            sent_at="Wed Sep 02 14:10:44 WAT 2026",
            received_at="Wed Sep 02 14:10:45 WAT 2026",
            method="GET",
            url="http://lab.local/login?user=alice&password=MyPassword123&token=tok999",
            status_code=200,
            reason="OK",
            request_headers={
                "Authorization": "Basic dXNlcjpwYXNz",
                "Cookie": "PHPSESSID=deadbeef",
                "Accept": "text/html",
            },
            response_headers={
                "Set-Cookie": "sid=xyz; HttpOnly",
                "Content-Type": "text/html",
            },
            rtt_ms=12.5,
        )
    )
    har = build_har(records_to_har_inputs(history))
    assert har["log"]["version"] == "1.2"
    assert har["log"]["creator"]["name"] == "Tscan"
    assert len(har["log"]["entries"]) == 1

    entry = har["log"]["entries"][0]
    assert "T14:10:44+01:00" in entry["startedDateTime"]
    assert entry["time"] == 12.5

    raw = json.dumps(har)
    for secret in ("MyPassword123", "tok999", "dXNlcjpwYXNz", "deadbeef", "sid=xyz"):
        assert secret not in raw
    assert REDACTED in raw
    assert "safe" not in raw or "Accept" in raw

    req_headers = {h["name"]: h["value"] for h in entry["request"]["headers"]}
    assert req_headers["Authorization"] == REDACTED
    assert req_headers["Cookie"] == REDACTED
    assert req_headers["Accept"] == "text/html"

    resp_headers = {h["name"]: h["value"] for h in entry["response"]["headers"]}
    assert resp_headers["Set-Cookie"] == REDACTED


def test_export_finding_evidence_and_no_playwright_graceful(tmp_path: Path, monkeypatch) -> None:
    db_path = tmp_path / "tscan.db"
    ev_root = tmp_path / "evidence"
    finding_id = _seed_finding(db_path)

    # Simule l'absence de Playwright
    real_import = builtins.__import__

    def _fake_import(name, *args, **kwargs):
        if name == "playwright.sync_api" or name.startswith("playwright"):
            raise ImportError("playwright absent")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", _fake_import)

    eng = get_engine(db_path)
    with get_session(eng) as session:
        res = export_finding_evidence(
            session,
            finding_id,
            include_screenshot=True,
            evidence_root=ev_root,
        )
        assert res.har_path.is_file()
        assert res.manifest_path.is_file()
        assert res.screenshot_path is None
        assert any("Playwright" in note for note in res.notes)

        har_data = json.loads(res.har_path.read_text(encoding="utf-8"))
        assert har_data["log"]["version"] == "1.2"
        assert len(har_data["log"]["entries"]) >= 2
        raw_har = res.har_path.read_text(encoding="utf-8")
        assert "secret-jwt-token" not in raw_har
        assert "supersecret123" not in raw_har
        assert "XYZ999" not in raw_har
        assert "abc123" not in raw_har

        manifest = json.loads(res.manifest_path.read_text(encoding="utf-8"))
        assert manifest["finding_id"] == finding_id
        assert manifest["files"][0]["filename"] == "evidence.har"
        assert len(manifest["files"][0]["sha256"]) == 64

        ev_rows = session.query(Evidence).filter_by(finding_id=finding_id).all()
        assert any(
            e.evidence_type == EvidenceType.REQUEST_RESPONSE
            and e.content_path == str(res.har_path)
            for e in ev_rows
        )

    # capture_screenshot refuse les URL non HTTP ou hors hôte autorisé
    bad_scheme = capture_screenshot("file:///etc/passwd", tmp_path / "x.png")
    assert bad_scheme.captured is False
    bad_host = capture_screenshot(
        "http://evil.invalid/", tmp_path / "y.png", allowed_hosts={"lab.local"}
    )
    assert bad_host.captured is False


def test_prune_evidence_and_cli(tmp_path: Path, monkeypatch) -> None:
    db_path = tmp_path / "tscan.db"
    ev_root = tmp_path / "evidence"
    finding_id = _seed_finding(db_path)

    eng = get_engine(db_path)
    with get_session(eng) as session:
        res = export_finding_evidence(session, finding_id, evidence_root=ev_root)
        # Vieillir le manifeste de 120 jours
        manifest = json.loads(res.manifest_path.read_text(encoding="utf-8"))
        manifest["created_at"] = (datetime.now(UTC) - timedelta(days=120)).isoformat()
        res.manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

        pruned = prune_evidence(session, older_than_days=90, evidence_root=ev_root)
        assert pruned.deleted_dirs == 1
        assert pruned.deleted_files >= 2
        assert pruned.removed_db_rows == 1
        assert not res.directory.exists()
        assert session.query(Evidence).filter_by(finding_id=finding_id).count() == 0

    # Test CLI export + prune
    monkeypatch.setenv("TSCAN_DB_PATH", str(db_path))
    monkeypatch.setattr("tscan_cli.main.get_engine", lambda: get_engine(db_path))
    runner = CliRunner()
    exp = runner.invoke(
        app, ["evidence", "export", str(finding_id), "--output-dir", str(ev_root)]
    )
    assert exp.exit_code == 0, exp.output
    assert "Preuves exportées" in exp.output

    prn = runner.invoke(
        app, ["evidence", "prune", "--older-than", "0", "--evidence-dir", str(ev_root)]
    )
    assert prn.exit_code == 0, prn.output
    assert "Purge effectuée" in prn.output
