"""Tests de l'espace de travail 3 panneaux inspiré d'OWASP ZAP (`tscan_gui`)."""

from __future__ import annotations

from pathlib import Path

import pytest

from tscan_core import db
from tscan_core.db import get_engine, get_session, init_db
from tscan_core.models import Finding, FindingStatus, Scan, ScanType
from tscan_gui import viewmodel as vm
from tscan_gui.main import MainWindow


@pytest.fixture()
def isolated_workbench_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    db_file = tmp_path / "workbench.db"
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


def test_sites_tree_alerts_tree_inspector_and_statusbar(
    qtbot, isolated_workbench_db: Path
) -> None:
    """Vérifie l'arbre Sites, l'arbre Alertes ZAP, Requête/Réponse et la barre d'état."""
    eng = get_engine(isolated_workbench_db)
    with get_session(eng) as session:
        s1 = Scan(scan_type=ScanType.IMPORT, source="zap", target="https://alpha.test")
        s2 = Scan(scan_type=ScanType.ACTIVE_SCAN, source="tscan_engine", target="https://beta.test")
        session.add_all([s1, s2])
        session.flush()
        f1 = Finding(
            scan_id=s1.id,
            rule_id="RULE-XSS-001",
            title="XSS réfléchi",
            category="xss",
            severity="high",
            matched_at="https://alpha.test/search?q=1",
            status=FindingStatus.PROBABLE,
            confidence_score=0.75,
        )
        f2 = Finding(
            scan_id=s2.id,
            rule_id="RULE-HSTS-001",
            title="En-tête HSTS absent",
            category="misconfig",
            severity="medium",
            matched_at="https://beta.test/",
            status=FindingStatus.CONFIRMED,
            confidence_score=0.95,
        )
        session.add_all([f1, f2])
        session.commit()
        f1_id = f1.id
    eng.dispose()

    win = MainWindow()
    qtbot.addWidget(win)

    # Barre d'état : 1 high, 1 medium
    assert win._sev_status_labels["high"].text() == "1"
    assert win._sev_status_labels["medium"].text() == "1"
    assert "Probable : 1" in win._status_summary_label.text()
    assert "Confirmé : 1" in win._status_summary_label.text()

    # Arbre Sites : racine + 2 cibles
    root_item = win.sites_panel.tree.topLevelItem(0)
    assert root_item is not None
    assert root_item.childCount() == 2

    # Filtrage via sélection d'une cible dans l'arbre Sites
    win._on_site_selected("https://alpha.test")
    assert win.table.rowCount() == 1
    win._on_site_selected(None)
    assert win.table.rowCount() == 2

    # Arbre Alertes ZAP : racine + 2 groupes
    alerts_root = win.alerts_tree.tree.topLevelItem(0)
    assert alerts_root is not None
    assert alerts_root.childCount() == 2

    # Sélection d'une alerte -> met à jour Détail + Requête + Réponse
    win._show_detail(f1_id)
    assert "https://alpha.test/search?q=1" in win.request_panel.editor.toPlainText()
    assert "XSS" in win.response_panel.header_label.text()
    win.close()


def test_quick_start_panel_switches_and_enforces_authorization(
    qtbot, isolated_workbench_db: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Vérifie Démarrage rapide -> Scan rapide et le garde-fou ES-01."""
    win = MainWindow()
    qtbot.addWidget(win)

    assert win.quick_panel.stack.currentIndex() == 0
    win.quick_panel.stack.setCurrentIndex(1)
    win.quick_panel.url_edit.setText("https://exemple.test/")
    win.quick_panel.authorized_check.setChecked(False)

    warnings: list[str] = []
    monkeypatch.setattr(
        "tscan_gui.main.QMessageBox.warning",
        lambda _parent, title, text: warnings.append(f"{title}: {text}"),
    )
    win.quick_panel._emit_scan()
    assert warnings and "ES-01" in warnings[0]
    assert not win._workers

    # Avec autorisation : vérifie que les kwargs produits sont acceptés par ScanConfig
    from tscan_core.scan.config import ScanConfig

    captured: list[dict] = []
    monkeypatch.setattr(win, "_start_scan", lambda kw: captured.append(kw))
    win.quick_panel.authorized_check.setChecked(True)
    win.quick_panel.ajax_spider_check.setChecked(True)
    win.quick_panel.max_pages_spin.setValue(0)  # 0 = Illimité -> None
    win.quick_panel.preset_combo.setCurrentIndex(1)  # Profil restreint
    win.quick_panel._emit_scan()
    assert len(captured) == 1
    cfg = ScanConfig(**captured[0])
    assert cfg.crawl_max_pages is None
    assert cfg.ajax_spider is True
    assert "headers" in cfg.allowed_tests

    # Profil « Tout lancer (les 3 profils combinés) » : active toutes les détections
    from tscan_core.scan.config import DEFAULT_ALLOWED_TESTS

    captured.clear()
    win.quick_panel.preset_combo.setCurrentIndex(3)
    win.quick_panel._emit_scan()
    assert len(captured) == 1
    cfg_all = ScanConfig(**captured[0])
    assert cfg_all.allowed_tests == DEFAULT_ALLOWED_TESTS

    # Mode unsafe : refus si l'utilisateur annule la double confirmation ES-03
    from PySide6.QtWidgets import QMessageBox

    captured.clear()
    win.quick_panel.unsafe_mode_check.setChecked(True)
    monkeypatch.setattr(
        "tscan_gui.main.QMessageBox.warning",
        lambda *_args, **_kwargs: QMessageBox.StandardButton.No,
    )
    win.quick_panel._emit_scan()
    assert captured == []

    # Mode unsafe : accepté si l'utilisateur confirme Yes
    monkeypatch.setattr(
        "tscan_gui.main.QMessageBox.warning",
        lambda *_args, **_kwargs: QMessageBox.StandardButton.Yes,
    )
    win.quick_panel._emit_scan()
    assert len(captured) == 1
    cfg_unsafe = ScanConfig(**captured[0])
    assert cfg_unsafe.safe_mode is False
    assert cfg_unsafe.unsafe_confirmed is True
    win.close()
