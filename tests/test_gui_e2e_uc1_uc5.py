"""Tests GUI de bout en bout UC1 à UC5 avec pytest-qt en mode offscreen (LOT-25)."""

from __future__ import annotations

from pathlib import Path

import pytest

from tscan_core import db
from tscan_core.db import get_engine, get_session, init_db
from tscan_core.models import Finding, FindingStatus, Scan, ScanType, StatusHistory
from tscan_gui import viewmodel as vm
from tscan_gui.main import MainWindow
from tscan_gui.workers import (
    TaskWorker,
    correlate_task,
    import_task,
    report_task,
    scan_task,
)

FIXTURES = Path(__file__).resolve().parent / "fixtures"


@pytest.fixture()
def isolated_gui_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Isole la base SQLite utilisée par MainWindow et les TaskWorker."""
    db_file = tmp_path / "gui_e2e.db"
    engine = get_engine(db_file)
    init_db(engine)
    engine.dispose()

    def _open_test_db():
        eng = get_engine(db_file)
        init_db(eng)
        return get_session(eng)

    monkeypatch.setattr(db, "DEFAULT_DB_PATH", db_file)
    monkeypatch.setattr(vm, "open_default_db", _open_test_db)
    import tscan_gui.main as gui_main

    monkeypatch.setattr(gui_main, "open_default_db", _open_test_db)
    return db_file


def test_uc1_startup_list_filters_and_detail(qtbot, isolated_gui_db: Path) -> None:
    """UC1 : démarrage, affichage liste, filtrage et panneau de détail."""
    eng = get_engine(isolated_gui_db)
    with get_session(eng) as session:
        scan = Scan(scan_type=ScanType.IMPORT, source="zap", target="http://uc1.test")
        session.add(scan)
        session.flush()
        f1 = Finding(
            scan_id=scan.id,
            rule_id="RULE-XSS-001",
            title="XSS réfléchi UC1",
            category="xss",
            severity="high",
            matched_at="http://uc1.test/search?q=1",
            status=FindingStatus.PROBABLE,
            confidence_score=0.75,
        )
        f2 = Finding(
            scan_id=scan.id,
            rule_id="RULE-COOKIE-001",
            title="Cookie sans HttpOnly",
            category="misconfig",
            severity="low",
            matched_at="http://uc1.test/",
            status=FindingStatus.POTENTIAL_FALSE_POSITIVE,
            confidence_score=0.2,
        )
        session.add_all([f1, f2])
        session.commit()
        f1_id = f1.id
    eng.dispose()

    win = MainWindow()
    qtbot.addWidget(win)
    assert win.table.rowCount() == 2

    # Filtrage par texte
    win.filter_bar.search_edit.setText("XSS")
    assert win.table.rowCount() == 1

    # Réinitialisation et sélection du détail
    win.filter_bar.search_edit.setText("")
    assert win.table.rowCount() == 2
    win._show_detail(f1_id)
    assert win.detail_panel.current_id == f1_id
    assert "XSS" in win.detail_panel.title_label.text()
    win.close()


def test_uc2_manual_status_correction_persists_history(qtbot, isolated_gui_db: Path) -> None:
    """UC2 : correction manuelle de statut (invariant I3 / ES-06)."""
    eng = get_engine(isolated_gui_db)
    with get_session(eng) as session:
        scan = Scan(scan_type=ScanType.IMPORT, source="nuclei", target="http://uc2.test")
        session.add(scan)
        session.flush()
        f = Finding(
            scan_id=scan.id,
            rule_id="RULE-SQLI-001",
            title="SQLi UC2",
            category="sqli",
            severity="high",
            matched_at="http://uc2.test/item?id=1",
            status=FindingStatus.PROBABLE,
            confidence_score=0.75,
        )
        session.add(f)
        session.commit()
        fid = f.id
    eng.dispose()

    win = MainWindow()
    qtbot.addWidget(win)
    win._show_detail(fid)
    win._correct_status(fid, "confirmed", "Reproduit manuellement (UC2)")

    eng2 = get_engine(isolated_gui_db)
    with get_session(eng2) as session:
        updated = session.get(Finding, fid)
        assert updated is not None
        assert updated.status == FindingStatus.CONFIRMED
        assert updated.confidence_score == pytest.approx(0.95)
        hist = session.query(StatusHistory).filter_by(finding_id=fid).all()
        assert len(hist) == 1
        assert "UC2" in (hist[0].reason or "")
    eng2.dispose()
    win.close()


def test_uc3_import_and_correlate_workers(qtbot, isolated_gui_db: Path) -> None:
    """UC3 : import multi-sources et corrélation via TaskWorker."""
    w1 = TaskWorker(import_task(str(FIXTURES / "nuclei_sample.jsonl"), "nuclei", "http://example.com"))
    with qtbot.waitSignal(w1.task_done, timeout=10_000) as sig1:
        w1.start()
    res1 = sig1.args[0]
    assert res1.ok, res1.message

    w2 = TaskWorker(import_task(str(FIXTURES / "zap_sample.json"), "zap", "http://example.com"))
    with qtbot.waitSignal(w2.task_done, timeout=10_000) as sig2:
        w2.start()
    res2 = sig2.args[0]
    assert res2.ok, res2.message

    wc = TaskWorker(correlate_task("http://example.com"))
    with qtbot.waitSignal(wc.task_done, timeout=10_000) as sig_c:
        wc.start()
    res_c = sig_c.args[0]
    assert res_c.ok, res_c.message
    assert res_c.detail["count"] >= 1

    win = MainWindow()
    qtbot.addWidget(win)
    assert win.table.rowCount() >= 1
    win.close()


def test_uc4_active_scan_worker_on_lab_server(qtbot, isolated_gui_db: Path, lab_server) -> None:
    """UC4 : scan actif autorisé sur serveur local via TaskWorker."""
    fn, interrupt = scan_task(
        {
            "target": lab_server.base_url,
            "authorized": True,
            "allowed_tests": frozenset({"xss", "sensitive-files"}),
            "crawl_max_pages": 3,
            "max_duration_seconds": 15,
        }
    )
    assert interrupt is not None
    worker = TaskWorker(fn)
    with qtbot.waitSignal(worker.task_done, timeout=15_000) as sig:
        worker.start()
    res = sig.args[0]
    assert res.ok, res.message
    assert res.detail["findings"] >= 1

    win = MainWindow()
    qtbot.addWidget(win)
    assert win.table.rowCount() >= 1
    win.close()


def test_uc5_report_generation_worker(qtbot, isolated_gui_db: Path, tmp_path: Path) -> None:
    """UC5 : génération de rapport HTML via TaskWorker."""
    eng = get_engine(isolated_gui_db)
    with get_session(eng) as session:
        scan = Scan(scan_type=ScanType.IMPORT, source="zap", target="http://uc5.test")
        session.add(scan)
        session.flush()
        session.add(
            Finding(
                scan_id=scan.id,
                rule_id="RULE-HSTS-NOTSET-001",
                title="En-tête HSTS absent",
                category="misconfig",
                severity="medium",
                matched_at="http://uc5.test/",
                status=FindingStatus.PROBABLE,
                confidence_score=0.7,
            )
        )
        session.commit()
    eng.dispose()

    out_html = tmp_path / "uc5_report.html"
    worker = TaskWorker(report_task(str(out_html), "html", "http://uc5.test"))
    with qtbot.waitSignal(worker.task_done, timeout=10_000) as sig:
        worker.start()
    res = sig.args[0]
    assert res.ok, res.message
    assert out_html.is_file()
    assert "En-tête HSTS absent" in out_html.read_text(encoding="utf-8")
