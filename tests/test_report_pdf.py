"""Tests de l'export PDF (LOT-01) en mode Qt offscreen."""

from __future__ import annotations

import os
import re
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtPdf import QPdfDocument
from typer.testing import CliRunner

import tscan_cli.main as cli
from tscan_core.db import get_engine, get_session, init_db
from tscan_core.models import FindingStatus
from tscan_core.reporting import Report, ReportFinding, ReportTarget, generate_report
from tscan_core.reporting.render_pdf import (
    _ensure_qapp,
    _render_with_qpdfwriter,
    build_pdf_html,
    render_pdf,
)

runner = CliRunner()


def _extract_pdf_text(pdf_path: Path) -> tuple[int, str]:
    _ensure_qapp()
    doc = QPdfDocument()
    status = doc.load(str(pdf_path))
    assert status == QPdfDocument.Error.None_, f"Erreur chargement PDF : {status}"
    pages = doc.pageCount()
    text = "\n".join(doc.getAllText(i).text() for i in range(pages))
    doc.close()
    return pages, text


def _sample_finding(idx: int) -> ReportFinding:
    return ReportFinding(
        id=idx,
        title=f"En-tête manquant #{idx}",
        description="En-tête de sécurité absent de la réponse HTTP.",
        severity="medium" if idx % 2 == 0 else "high",
        status=FindingStatus.PROBABLE,
        confidence_score=0.75,
        category="misconfig",
        matched_at=f"https://example.local/page/{idx}",
        external_id=None,
        scan_source="tscan_engine",
        scan_started_at="2026-12-03T09:00:00+00:00",
        score_explanation=["Score de base 0.50", "Re-vérifié +0.10"],
        evidences=[f"GET /page/{idx} -> 200 OK"],
        status_history=["unvalidated -> probable (tscan_engine)"],
        recommendation="Configurer l'en-tête HTTP recommandé.",
        references=["https://owasp.org/"],
        cwe_ids=["CWE-693"],
        cwe_links=["https://cwe.mitre.org/data/definitions/693.html"],
    )


def test_pdf_empty_report_offscreen(tmp_path: Path) -> None:
    report = Report(
        generated_at="2026-12-03T09:00:00+00:00",
        targets=[],
        total_findings=0,
        overall_severity_counts={"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, "other": 0},
        overall_status_counts={},
    )
    out = tmp_path / "empty.pdf"
    pdf_bytes = render_pdf(report, out)

    assert pdf_bytes.startswith(b"%PDF-")
    assert out.exists() and out.stat().st_size == len(pdf_bytes)
    pages, text = _extract_pdf_text(out)
    assert pages >= 1
    assert "Tscan" in text
    assert "Aucun constat de sécurité" in text


def test_pdf_no_external_resource_urls() -> None:
    report = Report(
        generated_at="2026-12-03T09:00:00+00:00",
        targets=[ReportTarget(target="https://example.local/", findings=[_sample_finding(1)])],
        total_findings=1,
        overall_severity_counts={"critical": 0, "high": 1, "medium": 0, "low": 0, "info": 0, "other": 0},
        overall_status_counts={"probable": 1},
    )
    html = build_pdf_html(report)
    assert not re.search(r"<img[^>]+src=[\"']https?://", html, re.IGNORECASE)
    assert not re.search(r"<link[^>]+href=[\"']https?://", html, re.IGNORECASE)
    assert not re.search(r"<script[^>]+src=[\"']https?://", html, re.IGNORECASE)
    assert not re.search(r"@import\s+url\(", html, re.IGNORECASE)


def test_pdf_large_report_size_and_text(tmp_path: Path) -> None:
    findings = [_sample_finding(i) for i in range(1, 151)]
    report = Report(
        generated_at="2026-12-03T09:00:00+00:00",
        targets=[ReportTarget(target="https://example.local/", findings=findings)],
        total_findings=len(findings),
        overall_severity_counts={"critical": 0, "high": 75, "medium": 75, "low": 0, "info": 0, "other": 0},
        overall_status_counts={"probable": len(findings)},
    )
    out = tmp_path / "large.pdf"
    pdf_bytes = render_pdf(report, out)

    assert len(pdf_bytes) < 5 * 1024 * 1024
    pages, text = _extract_pdf_text(out)
    assert pages >= 2
    assert "example.local" in text
    assert "Annexe méthodologique" in text


def test_pdf_qpdfwriter_fallback_produces_valid_pdf(tmp_path: Path) -> None:
    from PySide6.QtGui import QTextDocument

    _ensure_qapp()
    report = Report(
        generated_at="2026-12-03T09:00:00+00:00",
        targets=[ReportTarget(target="https://example.local/", findings=[_sample_finding(1)])],
        total_findings=1,
        overall_severity_counts={"critical": 0, "high": 1, "medium": 0, "low": 0, "info": 0, "other": 0},
        overall_status_counts={"probable": 1},
    )
    doc = QTextDocument()
    doc.setHtml(build_pdf_html(report))
    out = tmp_path / "fallback.pdf"
    _render_with_qpdfwriter(
        doc, out, "Tscan", "Tscan", "CONFIDENTIEL", report.generated_at
    )
    assert out.read_bytes().startswith(b"%PDF-")
    pages, text = _extract_pdf_text(out)
    assert pages >= 1
    assert "Page 1/" in text


def test_cli_report_pdf_and_missing_output_error(tmp_path: Path) -> None:
    db_path = tmp_path / "cli_pdf.db"
    orig_get_engine, orig_init_db = cli.get_engine, cli.init_db
    cli.get_engine = lambda: get_engine(db_path)
    cli.init_db = init_db
    try:
        eng = get_engine(db_path)
        init_db(eng)
        with get_session(eng) as session:
            assert generate_report(session).total_findings == 0

        res_err = runner.invoke(cli.app, ["report", "--format", "pdf"])
        assert res_err.exit_code == 1

        out_pdf = tmp_path / "cli_out.pdf"
        res_ok = runner.invoke(cli.app, ["report", "--format", "pdf", "--output", str(out_pdf)])
        assert res_ok.exit_code == 0, res_ok.stdout
        assert out_pdf.exists() and out_pdf.read_bytes().startswith(b"%PDF-")
    finally:
        cli.get_engine, cli.init_db = orig_get_engine, orig_init_db
