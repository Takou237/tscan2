"""Composants d'espace de travail inspirés d'OWASP ZAP pour `tscan_gui`.

Ce module regroupe les panneaux visuels de la disposition en 3 zones :
- `SitesTreePanel` : arbre des cibles et scans à gauche (« Sites ») ;
- `QuickStartPanel` : onglet « Démarrage rapide » en haut à droite (cartes
  d'action + formulaire de scan actif inline, façon *Automated Scan* de ZAP) ;
- `RequestResponsePanel` : inspecteur « Requête / Réponse » en haut à droite ;
- `AlertsTreePanel` : arbre des alertes regroupées par règle/titre avec
  drapeaux colorés par gravité (« Alertes » de ZAP).

Aucune logique métier ni couleur codée en dur : tout passe par `viewmodel`
et `theme`.
"""

from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QFont
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QFormLayout,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QSpinBox,
    QStackedWidget,
    QStyle,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from tscan_gui.theme import severity_flag_icon
from tscan_gui.viewmodel import SEVERITY_ORDER, FindingDetail, FindingRow, severity_label


class SitesTreePanel(QWidget):
    """Arbre des cibles et scans (panneau gauche, façon « Sites » de ZAP)."""

    target_selected = Signal(object)  # str | None (None = toutes les cibles)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(4, 4, 4, 4)
        layout.setSpacing(4)

        # Barre d'outils compacte au-dessus de l'arbre
        bar = QHBoxLayout()
        bar.setSpacing(4)
        style = QApplication.style()
        expand_btn = QPushButton("Tout déplier")
        expand_btn.clicked.connect(lambda: self.tree.expandAll())
        collapse_btn = QPushButton("Tout replier")
        collapse_btn.clicked.connect(lambda: self.tree.collapseAll())
        self.clear_filter_btn = QPushButton(
            style.standardIcon(QStyle.StandardPixmap.SP_DialogResetButton), "Toutes"
        )
        self.clear_filter_btn.setToolTip("Afficher les résultats de toutes les cibles")
        self.clear_filter_btn.clicked.connect(self._select_all)
        bar.addWidget(self.clear_filter_btn)
        bar.addWidget(expand_btn)
        bar.addWidget(collapse_btn)
        bar.addStretch(1)
        layout.addLayout(bar)

        self.tree = QTreeWidget()
        self.tree.setHeaderHidden(True)
        self.tree.setAlternatingRowColors(True)
        self.tree.itemSelectionChanged.connect(self._on_selection)
        layout.addWidget(self.tree)

    def set_sites(self, sites: list[dict]) -> None:
        """Reconstruit l'arbre à partir de `viewmodel.list_sites_summary()`."""
        self.tree.blockSignals(True)
        self.tree.clear()
        total = sum(s["total_findings"] for s in sites)
        root = QTreeWidgetItem([f"Sites ({len(sites)}) — {total} constat(s)"])
        root.setData(0, Qt.ItemDataRole.UserRole, None)
        style = QApplication.style()
        root.setIcon(0, style.standardIcon(QStyle.StandardPixmap.SP_DirIcon))
        self.tree.addTopLevelItem(root)

        for site in sites:
            target = site["target"]
            count = site["total_findings"]
            site_item = QTreeWidgetItem([f"{target} ({count})"])
            site_item.setData(0, Qt.ItemDataRole.UserRole, target)
            site_item.setIcon(0, style.standardIcon(QStyle.StandardPixmap.SP_ComputerIcon))
            root.addChild(site_item)
            for scan in site["scans"]:
                label = (
                    f"#{scan['id']} · {scan['source']} ({scan['finding_count']}) "
                    f"[{scan['started_at']}]"
                )
                scan_item = QTreeWidgetItem([label])
                scan_item.setData(0, Qt.ItemDataRole.UserRole, target)
                scan_item.setIcon(0, style.standardIcon(QStyle.StandardPixmap.SP_FileIcon))
                site_item.addChild(scan_item)

        root.setExpanded(True)
        self.tree.blockSignals(False)

    def _select_all(self) -> None:
        self.tree.clearSelection()
        self.target_selected.emit(None)

    def _on_selection(self) -> None:
        items = self.tree.selectedItems()
        if not items:
            return
        target = items[0].data(0, Qt.ItemDataRole.UserRole)
        self.target_selected.emit(target)


class QuickStartPanel(QWidget):
    """Onglet « Démarrage rapide » (haut droite, façon Welcome / Automated Scan de ZAP)."""

    scan_requested = Signal(dict)  # kwargs pour scan_task
    stop_requested = Signal()
    import_requested = Signal()
    correlate_requested = Signal()
    report_requested = Signal()
    advanced_scan_requested = Signal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        self.stack = QStackedWidget()
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setWidget(self.stack)
        root.addWidget(scroll)

        # --- Page 0 : Accueil (cartes d'action façon ZAP) ---
        welcome = QWidget()
        w_layout = QVBoxLayout(welcome)
        w_layout.setContentsMargins(14, 12, 14, 12)
        w_layout.setSpacing(12)

        title = QLabel("Bienvenue dans Tscan")
        title.setObjectName("quickTitle")
        subtitle = QLabel(
            "Plateforme d'analyse, de corrélation et de validation non destructive de vulnérabilités web."
        )
        subtitle.setObjectName("quickSubtitle")
        subtitle.setWordWrap(True)
        w_layout.addWidget(title)
        w_layout.addWidget(subtitle)

        cards_row = QHBoxLayout()
        cards_row.setSpacing(12)
        style = QApplication.style()

        cards_row.addWidget(
            self._make_card(
                style.standardIcon(QStyle.StandardPixmap.SP_MediaPlay),
                "Scan actif",
                "Lancer un scan ciblé GET-only avec re-vérification active (RF-23).",
                "Ouvrir le scan rapide",
                lambda: self.stack.setCurrentIndex(1),
                primary=True,
            )
        )
        cards_row.addWidget(
            self._make_card(
                style.standardIcon(QStyle.StandardPixmap.SP_DialogOpenButton),
                "Importer un rapport",
                "Nuclei, OWASP ZAP, Nessus, Burp, Acunetix, SARIF ou DefectDojo.",
                "Importer…",
                self.import_requested.emit,
            )
        )
        cards_row.addWidget(
            self._make_card(
                style.standardIcon(QStyle.StandardPixmap.SP_DialogSaveButton),
                "Corréler & Rapport",
                "Regrouper les sources, scorer et exporter en HTML, MD, PDF ou SARIF.",
                "Générer un rapport…",
                self.report_requested.emit,
            )
        )
        w_layout.addLayout(cards_row)

        quick_bar = QHBoxLayout()
        corr_btn = QPushButton("Corréler les constats en base")
        corr_btn.setMinimumHeight(28)
        corr_btn.clicked.connect(self.correlate_requested.emit)
        adv_btn = QPushButton("Scan avec options avancées…")
        adv_btn.setMinimumHeight(28)
        adv_btn.clicked.connect(self.advanced_scan_requested.emit)
        quick_bar.addWidget(corr_btn)
        quick_bar.addWidget(adv_btn)
        quick_bar.addStretch(1)
        w_layout.addLayout(quick_bar)
        w_layout.addStretch(1)

        # --- Page 1 : Formulaire Scan actif rapide (façon Automated Scan de ZAP) ---
        scan_page = QWidget()
        s_layout = QVBoxLayout(scan_page)
        s_layout.setContentsMargins(14, 12, 14, 12)
        s_layout.setSpacing(10)

        head_row = QHBoxLayout()
        back_btn = QPushButton("< Retour")
        back_btn.setMinimumHeight(28)
        back_btn.clicked.connect(lambda: self.stack.setCurrentIndex(0))
        scan_title = QLabel("Scan actif rapide (Automated Scan)")
        scan_title.setObjectName("quickTitle")
        head_row.addWidget(back_btn)
        head_row.addWidget(scan_title)
        head_row.addStretch(1)
        s_layout.addLayout(head_row)

        warn = QLabel(
            "Mode sécurisé GET-only (ES-03). Ne scannez que les applications pour lesquelles "
            "vous disposez d'une autorisation explicite (ES-01)."
        )
        warn.setObjectName("quickSubtitle")
        warn.setWordWrap(True)
        s_layout.addWidget(warn)

        form = QFormLayout()
        form.setSpacing(8)
        self.url_edit = QLineEdit()
        self.url_edit.setMinimumHeight(28)
        self.url_edit.setPlaceholderText("https://exemple.cible/")
        form.addRow("URL cible :", self.url_edit)

        self.preset_combo = QComboBox()
        self.preset_combo.setMinimumHeight(28)
        self.preset_combo.addItem("Toutes les détections non destructives (défaut)", None)
        self.preset_combo.addItem(
            "Reconnaissance + En-têtes + TLS",
            "recon,fingerprint,headers,security-headers,header-notset,csp,permissions-policy,tls",
        )
        self.preset_combo.addItem(
            "Audit web ciblé (XSS, SQLi, CSRF, SSRF, Path Traversal)",
            "recon,xss,sqli,csrf,ssrf,path-traversal,open-redirect,cors",
        )
        self.preset_combo.addItem(
            "Tout lancer (les 3 profils combinés — audit complet)",
            "__ALL__",
        )
        self.preset_combo.setToolTip(
            "« Toutes les détections non destructives » et « Tout lancer » activent l'ensemble "
            "des modules de détection (Recon, En-têtes, TLS, XSS, SQLi, CSRF, SSRF, Path Traversal, etc.)."
        )
        form.addRow("Profil de tests :", self.preset_combo)

        self.max_pages_spin = QSpinBox()
        self.max_pages_spin.setMinimumHeight(28)
        self.max_pages_spin.setRange(0, 500)
        self.max_pages_spin.setValue(40)
        self.max_pages_spin.setSpecialValueText("Illimité")
        form.addRow("Pages max (crawl) :", self.max_pages_spin)

        self.ajax_spider_check = QCheckBox(
            "Utiliser l'AJAX Spider (Playwright — rendu JavaScript / SPA)"
        )
        self.ajax_spider_check.setMinimumHeight(24)
        form.addRow("", self.ajax_spider_check)

        self.unsafe_mode_check = QCheckBox(
            "Mode potentiellement destructif : requêtes POST / PUT / DELETE (ES-03)"
        )
        self.unsafe_mode_check.setMinimumHeight(24)
        form.addRow("", self.unsafe_mode_check)

        self.authorized_check = QCheckBox(
            "Je confirme disposer d'une autorisation explicite pour tester cette cible (ES-01)"
        )
        self.authorized_check.setMinimumHeight(24)
        form.addRow("", self.authorized_check)
        s_layout.addLayout(form)

        btn_row = QHBoxLayout()
        self.launch_btn = QPushButton("Lancer le scan")
        self.launch_btn.setObjectName("primaryButton")
        self.launch_btn.setMinimumHeight(30)
        self.launch_btn.clicked.connect(self._emit_scan)
        self.stop_btn = QPushButton("Arrêter")
        self.stop_btn.setMinimumHeight(30)
        self.stop_btn.setEnabled(False)
        self.stop_btn.clicked.connect(self.stop_requested.emit)
        adv2_btn = QPushButton("Options avancées…")
        adv2_btn.setMinimumHeight(30)
        adv2_btn.clicked.connect(self.advanced_scan_requested.emit)
        btn_row.addWidget(self.launch_btn)
        btn_row.addWidget(self.stop_btn)
        btn_row.addWidget(adv2_btn)
        btn_row.addStretch(1)
        s_layout.addLayout(btn_row)

        self.status_label = QLabel("Progression : Non démarré")
        self.status_label.setObjectName("mutedLabel")
        s_layout.addWidget(self.status_label)
        s_layout.addStretch(1)

        self.stack.addWidget(welcome)
        self.stack.addWidget(scan_page)

    def _make_card(
        self,
        icon,
        title: str,
        desc: str,
        btn_text: str,
        callback,
        *,
        primary: bool = False,
    ) -> QFrame:
        card = QFrame()
        card.setObjectName("quickCard")
        card.setMinimumHeight(140)
        lay = QVBoxLayout(card)
        lay.setSpacing(6)
        icon_lbl = QLabel()
        icon_lbl.setPixmap(icon.pixmap(28, 28))
        t_lbl = QLabel(f"<b>{title}</b>")
        d_lbl = QLabel(desc)
        d_lbl.setObjectName("quickSubtitle")
        d_lbl.setWordWrap(True)
        d_lbl.setAlignment(Qt.AlignmentFlag.AlignTop | Qt.AlignmentFlag.AlignLeft)
        btn = QPushButton(btn_text)
        btn.setMinimumHeight(28)
        if primary:
            btn.setObjectName("primaryButton")
        btn.clicked.connect(callback)
        lay.addWidget(icon_lbl)
        lay.addWidget(t_lbl)
        lay.addWidget(d_lbl, stretch=1)
        lay.addWidget(btn)
        return card

    def set_running(self, running: bool, status_text: str | None = None) -> None:
        self.launch_btn.setEnabled(not running)
        self.stop_btn.setEnabled(running)
        if status_text is not None:
            self.status_label.setText(f"Progression : {status_text}")

    def _emit_scan(self) -> None:
        target = self.url_edit.text().strip()
        tests = self.preset_combo.currentData()
        self.scan_requested.emit(
            {
                "target": target,
                "authorized": self.authorized_check.isChecked(),
                "tests_text": tests,
                "max_pages": self.max_pages_spin.value(),
                "ajax_spider": self.ajax_spider_check.isChecked(),
                "unsafe_mode": self.unsafe_mode_check.isChecked(),
            }
        )


class RequestResponsePanel(QWidget):
    """Inspecteur « Requête / Réponse » (haut droite, façon ZAP)."""

    def __init__(self, mode: str = "response", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._mode = mode
        layout = QVBoxLayout(self)
        layout.setContentsMargins(6, 6, 6, 6)
        layout.setSpacing(4)

        self.header_label = QLabel("Sélectionnez une alerte ou une requête pour inspecter les preuves.")
        self.header_label.setObjectName("mutedLabel")
        layout.addWidget(self.header_label)

        self.editor = QPlainTextEdit()
        self.editor.setReadOnly(True)
        mono = QFont("Consolas")
        mono.setStyleHint(QFont.StyleHint.Monospace)
        mono.setPointSize(9)
        self.editor.setFont(mono)
        layout.addWidget(self.editor)

    def show_finding(self, detail: FindingDetail) -> None:
        url = detail.matched_at or detail.target or "—"
        if self._mode == "request":
            self.header_label.setText(f"Cible : {url}  |  Source : {detail.source}")
            lines = [
                f"GET {url} HTTP/1.1",
                f"X-Tscan-Rule: {detail.external_id or detail.category}",
                f"X-Tscan-Source: {detail.source}",
                "",
                detail.description or "(aucune description)",
            ]
            self.editor.setPlainText("\n".join(lines))
        else:
            self.header_label.setText(f"Preuve(s) pour : {detail.title}")
            parts = list(detail.evidences) if detail.evidences else []
            if detail.score_explanation:
                parts.append("--- Explication du score ---\n" + "\n".join(detail.score_explanation))
            self.editor.setPlainText("\n\n".join(parts) if parts else "(aucune preuve enregistrée)")

    def show_http_record(self, method: str, url: str, status: str, reason: str, sent: str) -> None:
        self.header_label.setText(f"{method} {url} -> {status} {reason}")
        if self._mode == "request":
            self.editor.setPlainText(f"{method} {url} HTTP/1.1\nSent-At: {sent}\n")
        else:
            self.editor.setPlainText(f"HTTP/1.1 {status} {reason}\nURL: {url}\n")


class AlertsTreePanel(QWidget):
    """Arbre des alertes regroupées par titre/gravité (façon « Alertes » de ZAP)."""

    finding_selected = Signal(int)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(4)

        self.tree = QTreeWidget()
        self.tree.setHeaderHidden(True)
        self.tree.setAlternatingRowColors(True)
        self.tree.itemSelectionChanged.connect(self._on_selection)
        layout.addWidget(self.tree)

    def populate(self, rows: list[FindingRow]) -> None:
        self.tree.blockSignals(True)
        self.tree.clear()
        root = QTreeWidgetItem([f"Alertes ({len(rows)})"])
        style = QApplication.style()
        root.setIcon(0, style.standardIcon(QStyle.StandardPixmap.SP_DirIcon))
        self.tree.addTopLevelItem(root)

        # Regrouper par (gravité, titre) comme ZAP
        grouped: dict[tuple[str, str], list[FindingRow]] = {}
        for row in rows:
            grouped.setdefault((row.severity.lower(), row.title), []).append(row)

        def _sort_key(item: tuple[tuple[str, str], list[FindingRow]]) -> tuple[int, str]:
            (sev, title), _ = item
            rank = SEVERITY_ORDER.index(sev) if sev in SEVERITY_ORDER else len(SEVERITY_ORDER)
            return (rank, title.lower())

        for (sev, title), group in sorted(grouped.items(), key=_sort_key):
            group_item = QTreeWidgetItem(
                [f"{title} ({len(group)}) [{severity_label(sev)}]"]
            )
            group_item.setIcon(0, severity_flag_icon(sev))
            group_item.setData(0, Qt.ItemDataRole.UserRole, group[0].id)
            root.addChild(group_item)
            for r in group:
                loc = r.matched_at or r.target or f"#{r.id}"
                child = QTreeWidgetItem([loc])
                child.setIcon(0, severity_flag_icon(sev, size=12))
                child.setData(0, Qt.ItemDataRole.UserRole, r.id)
                group_item.addChild(child)

        root.setExpanded(True)
        self.tree.blockSignals(False)

    def _on_selection(self) -> None:
        items = self.tree.selectedItems()
        if not items:
            return
        fid = items[0].data(0, Qt.ItemDataRole.UserRole)
        if fid is not None:
            self.finding_selected.emit(int(fid))
