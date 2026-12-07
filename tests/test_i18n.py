"""Tests pour LOT-17 — Internationalisation FR/EN et pseudo-locale."""

from __future__ import annotations

from datetime import date
from pathlib import Path

from typer.testing import CliRunner

from tscan_cli.main import app
from tscan_core.db import get_engine, get_session, init_db
from tscan_core.i18n import (
    catalog_keys,
    detect_language,
    format_date,
    format_number,
    get_language,
    get_translator,
    set_language,
    t,
    translate_rule,
)
from tscan_core.models import Finding, FindingStatus, Scan, ScanType
from tscan_core.reporting import generate_report
from tscan_core.reporting.render_markdown import render_markdown
from tscan_core.rule_engine import load_rules


def test_lot17_catalog_key_coverage_and_fallback() -> None:
    fr_keys = catalog_keys("fr")
    en_keys = catalog_keys("en")
    assert fr_keys == en_keys
    assert len(fr_keys) > 15

    # Clé manquante -> repli sans exception
    assert t("missing.key.example", lang="en") == "missing.key.example"
    assert t("report.title", lang="en") == "Tscan Security Report"
    assert t("report.title", lang="fr") == "Rapport de sécurité Tscan"

    # Pseudo-locale
    pseudo = t("report.title", lang="pseudo")
    assert pseudo.startswith("[!!") and pseudo.endswith("!!]")

    # Gettext
    tr = get_translator("en")
    assert tr.gettext("report.title") == "Tscan Security Report"


def test_lot17_rule_i18n_files_and_formatting(monkeypatch) -> None:
    rules = load_rules(Path("rules"))
    assert len(rules) >= 55
    for rule in rules:
        assert translate_rule(rule.id, "name", lang="fr")
        assert translate_rule(rule.id, "name", lang="en")

    d = date(2026, 12, 3)
    assert format_date(d, lang="fr") == "03/12/2026"
    assert format_date(d, lang="en") == "2026-12-03"
    assert format_number(12.5, decimals=2, lang="fr") == "12,50"
    assert format_number(12.5, decimals=2, lang="en") == "12.50"

    monkeypatch.setenv("TSCAN_LANG", "en_US.UTF-8")
    assert detect_language() == "en"
    set_language(None)
    assert get_language() == "en"
    set_language("fr")


def test_lot17_report_in_fr_and_en_and_cli_lang(tmp_path, monkeypatch) -> None:
    db_path = tmp_path / "lot17.db"
    monkeypatch.setattr("tscan_cli.main.get_engine", lambda: get_engine(db_path))
    eng = get_engine(db_path)
    init_db(eng)
    with get_session(eng) as session:
        scan = Scan(scan_type=ScanType.IMPORT, source="zap", target="http://lab.local/", authorized=True)
        session.add(scan)
        session.flush()
        session.add(
            Finding(
                scan_id=scan.id,
                title="XSS",
                category="xss",
                severity="high",
                status=FindingStatus.PROBABLE,
                confidence_score=0.75,
            )
        )
        session.commit()

        rep_fr = generate_report(session, lang="fr")
        md_fr = render_markdown(rep_fr)
        assert "# Rapport de sécurité Tscan" in md_fr

        rep_en = generate_report(session, lang="en")
        md_en = render_markdown(rep_en)
        assert "# Tscan Security Report" in md_en
        assert "Global Executive Summary" in md_en

    runner = CliRunner()
    out_en = tmp_path / "rep_en.md"
    res = runner.invoke(app, ["--lang", "en", "report", "-f", "markdown", "-o", str(out_en)])
    assert res.exit_code == 0
    assert "# Tscan Security Report" in out_en.read_text(encoding="utf-8")
    set_language("fr")
