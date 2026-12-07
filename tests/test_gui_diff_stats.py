"""Tests GUI offscreen et annexe statistique des rapports pour LOT-03 & LOT-05."""

from __future__ import annotations

import os
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

from tscan_core.db import get_engine, get_session, init_db
from tscan_core.models import Finding, FindingStatus, Scan, ScanType
from tscan_core.reporting import generate_report
from tscan_core.reporting.render_html import render_html
from tscan_core.reporting.render_markdown import render_markdown
from tscan_core.status import correct_status_manually
from tscan_gui.dialogs import DiffDialog, StatsDialog
from tscan_gui.viewmodel import compare_scans_for_gui, get_fp_stats_for_gui, list_scans_for_gui


def _qapp() -> QApplication:
    app = QApplication.instance()
    return app if app is not None else QApplication([])


def test_gui_diff_stats_dialogs_and_report_appendix(tmp_path: Path) -> None:
    _qapp()
    eng = get_engine(tmp_path / "t.db")
    init_db(eng)
    with get_session(eng) as session:
        s1 = Scan(
            scan_type=ScanType.IMPORT,
            source="nuclei",
            target="https://demo.local/",
            authorized=False,
        )
        s2 = Scan(
            scan_type=ScanType.IMPORT,
            source="nuclei",
            target="https://demo.local/",
            authorized=False,
        )
        session.add_all([s1, s2])
        session.flush()

        f1 = Finding(
            scan_id=s1.id,
            rule_id="RULE-XSS-001",
            title="XSS",
            category="xss",
            severity="high",
            status=FindingStatus.PROBABLE,
            matched_at="https://demo.local/a",
        )
        f2 = Finding(
            scan_id=s2.id,
            rule_id="RULE-XSS-001",
            title="XSS",
            category="xss",
            severity="high",
            status=FindingStatus.PROBABLE,
            matched_at="https://demo.local/a",
        )
        f3 = Finding(
            scan_id=s2.id,
            rule_id="RULE-SQLI-001",
            title="SQLi",
            category="sqli",
            severity="critical",
            status=FindingStatus.PROBABLE,
            matched_at="https://demo.local/b",
        )
        session.add_all([f1, f2, f3])
        session.flush()

        correct_status_manually(session, f1, FindingStatus.FALSE_POSITIVE, "analyst", reason="FP")
        correct_status_manually(session, f3, FindingStatus.CONFIRMED, "analyst", reason="OK")
        session.commit()

        scans = list_scans_for_gui(session)
        assert len(scans) == 2
        diff = compare_scans_for_gui(session, s1.id, s2.id)
        assert diff.counts["new"] == 1

        stats = get_fp_stats_for_gui(session, by="rule")
        assert sum(r.reviewed for r in stats.rows) == 2

        diff_dlg = DiffDialog(session)
        assert diff_dlg.table.rowCount() >= 2
        assert "Nouveaux : 1" in diff_dlg.summary_label.text()

        stats_dlg = StatsDialog(session)
        assert stats_dlg.table.rowCount() >= 2
        assert "Revus par analyste : 2" in stats_dlg.summary_label.text()

        report = generate_report(session)
        assert len(report.fp_stats) >= 2
        html = render_html(report)
        assert "Annexe statistique" in html
        assert "RULE-XSS-001" in html
        md = render_markdown(report)
        assert "Annexe statistique" in md
        assert "RULE-SQLI-001" in md
