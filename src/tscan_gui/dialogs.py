"""Dialogues de l'application desktop Tscan (S10).

`ImportDialog`, `ScanDialog` et `ReportDialog` collectent les paramètres
des actions longues (import, scan actif autorisé, rapport) ; chaque dialogue
expose `config_kwargs()` prêt pour la fabrique de tâche de `workers.py`.
"""

from __future__ import annotations

from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QSpinBox,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)


class ImportDialog(QDialog):
    """Fichier à importer (RF-01), source et cible concernée."""

    def __init__(
        self,
        parent: QWidget | None = None,
        auth_profiles: list[str] | None = None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle("Importer un résultat de scanner")

        form = QFormLayout()
        self.file_edit = QLineEdit()
        self.file_edit.setReadOnly(True)
        browse = QPushButton("Parcourir…")
        browse.clicked.connect(self._browse)
        file_row = QHBoxLayout()
        file_row.addWidget(self.file_edit, stretch=1)
        file_row.addWidget(browse)
        form.addRow("Fichier :", file_row)

        self.source_combo = QComboBox()
        for value in ("nuclei", "zap", "nessus", "openvas"):
            self.source_combo.addItem(value, value)
        form.addRow("Source :", self.source_combo)

        self.target_edit = QLineEdit()
        self.target_edit.setPlaceholderText("https://example.test/")
        form.addRow("Cible concernée :", self.target_edit)

        self.rex = QCheckBox("Lancer une ré-observation active (détecter d'éventuels faux positifs)")
        self.rex.setToolTip(
            "Après l'import, relance un scan actif Tscan sur la cible, corrèle les "
            "constats importés et place en « potentiel faux positif » ceux dont le "
            "fait décisif n'est plus reproduit (autorisation implicite)."
        )
        form.addRow(self.rex)

        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        buttons.accepted.connect(self._on_accept)
        buttons.rejected.connect(self.reject)

        layout = QVBoxLayout(self)
        layout.addLayout(form)
        layout.addWidget(buttons)

    def _browse(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Choisir un résultat de scanner")
        if path:
            self.file_edit.setText(path)

    def _on_accept(self) -> None:
        if not self.file_edit.text().strip():
            QMessageBox.warning(self, "Champ requis", "Sélectionnez un fichier à importer.")
            return
        if not self.target_edit.text().strip():
            QMessageBox.warning(self, "Champ requis", "Indiquez la cible concernée.")
            return
        self.accept()

    def config_kwargs(self) -> dict:
        return {
            "path": self.file_edit.text().strip(),
            "source": self.source_combo.currentData(),
            "target": self.target_edit.text().strip(),
            "rex": self.rex.isChecked(),
        }


class ScanDialog(QDialog):
    """Périmètre d'un scan actif : cible autorisée (ES-01), durée/profondeur/
    types de test (ES-02). Le mode sécurisé non destructif est le défaut (ES-03)."""

    def __init__(
        self,
        parent: QWidget | None = None,
        auth_profiles: list[str] | None = None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle("Lancer un scan actif (cible autorisée)")

        form = QFormLayout()
        self.target_edit = QLineEdit()
        self.target_edit.setPlaceholderText("https://example.test/")
        form.addRow("Cible (autorisée, http/https) :", self.target_edit)

        self.authorized = QCheckBox("Je confirme explicitement que cette cible est autorisée")
        form.addRow(self.authorized)

        self.duration_spin = QSpinBox()
        # 0 = aucune limite (parité OWASP ZAP : le scan s'arrête à l'épuisement
        # du crawl ou quand l'utilisateur clique sur « Arrêter »).
        self.duration_spin.setRange(0, 3600)
        self.duration_spin.setValue(0)
        self.duration_spin.setSuffix(" s")
        self.duration_spin.setSpecialValueText("Aucune limite (défaut)")
        form.addRow("Durée maximale (0 = aucune) :", self.duration_spin)

        self.depth_spin = QSpinBox()
        # 0 = aucune profondeur maximale : le crawl explore toutes les pages
        # du site, comme le spider d'OWASP ZAP.
        self.depth_spin.setRange(0, 50)
        self.depth_spin.setValue(0)
        self.depth_spin.setSpecialValueText("Aucune limite (défaut)")
        form.addRow("Profondeur de crawl (0 = aucune) :", self.depth_spin)

        self.tests_edit = QLineEdit()
        self.tests_edit.setPlaceholderText("vide = toutes les détections (headers, xss, csrf, sqli…)")
        form.addRow(
            "Types de test (optionnel) :",
            self.tests_edit,
        )

        self.auth_combo = QComboBox()
        self.auth_combo.addItem("(Aucun — scan anonyme)", None)
        for name in auth_profiles or []:
            self.auth_combo.addItem(name, name)
        self.auth_combo.setToolTip("Limites : MFA et CAPTCHA ne sont pas pris en charge (LOT-10).")
        form.addRow("Profil d'authentification :", self.auth_combo)

        self.ajax_spider = QCheckBox(
            "Utiliser l'AJAX Spider (Playwright — rendu JavaScript / SPA)"
        )
        form.addRow(self.ajax_spider)

        self.unsafe_mode = QCheckBox(
            "Mode potentiellement destructif : POST / PUT / DELETE (ES-03)"
        )
        form.addRow(self.unsafe_mode)

        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        buttons.accepted.connect(self._on_accept)
        buttons.rejected.connect(self.reject)

        layout = QVBoxLayout(self)
        layout.addLayout(form)
        layout.addWidget(buttons)

    def _on_accept(self) -> None:
        if not self.target_edit.text().strip():
            QMessageBox.warning(self, "Champ requis", "Précisez une cible (URL http/https).")
            return
        if not self.authorized.isChecked():
            QMessageBox.warning(
                self,
                "Autorisation requise (ES-01)",
                "Confirmez explicitement que la cible est autorisée avant de scanner.",
            )
            return
        if self.unsafe_mode.isChecked():
            answer = QMessageBox.warning(
                self,
                "Confirmation mode potentiellement destructif (ES-03)",
                "Le mode potentiellement destructif envoie des requêtes POST, PUT et DELETE "
                "pouvant créer ou modifier des données sur la cible.\n\n"
                "Confirmez-vous disposer d'une autorisation écrite pour un test actif complet ?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if answer != QMessageBox.StandardButton.Yes:
                return
        self.accept()

    def config_kwargs(self) -> dict:
        kwargs: dict = {
            "target": self.target_edit.text().strip(),
            "authorized": self.authorized.isChecked(),
        }
        if self.duration_spin.value() > 0:
            kwargs["max_duration_seconds"] = self.duration_spin.value()
        if self.depth_spin.value() > 0:
            kwargs["crawl_max_depth"] = self.depth_spin.value()
            kwargs["max_depth"] = self.depth_spin.value()
        tests = self.tests_edit.text().strip()
        if tests:
            kwargs["allowed_tests"] = frozenset(
                part.strip() for part in tests.split(",") if part.strip()
            )
        auth_name = self.auth_combo.currentData()
        if auth_name:
            kwargs["auth_profile"] = auth_name
        if self.ajax_spider.isChecked():
            kwargs["ajax_spider"] = True
        if self.unsafe_mode.isChecked():
            kwargs["safe_mode"] = False
            kwargs["unsafe_confirmed"] = True
        return kwargs
class CorrelateDialog(QDialog):
    """Corrélation des résultats importés : cible optionnelle et ré-observation
    ciblée par URL (détection de faux positifs pendant la corrélation, RF-23)."""

    def __init__(
        self,
        parent: QWidget | None = None,
        auth_profiles: list[str] | None = None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle("Corréler les résultats")

        form = QFormLayout()
        self.target_edit = QLineEdit()
        self.target_edit.setPlaceholderText("(vide = toutes les cibles)")
        form.addRow("Cible (optionnel) :", self.target_edit)

        self.reobserve = QCheckBox(
            "Ré-observer les URLs des constats importés (détecter les faux positifs)"
        )
        self.reobserve.setChecked(True)
        self.reobserve.setToolTip(
            "Pendant la corrélation, vérifie la disponibilité des ressources des "
            "constats importés non corroborés : une ressource introuvable (404/410) "
            "place le constat en « potentiel faux positif ». Best-effort : en l'absence "
            "de réseau, les constats restent tels quels."
        )
        form.addRow(self.reobserve)

        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)

        layout = QVBoxLayout(self)
        layout.addLayout(form)
        layout.addWidget(buttons)

    def config_kwargs(self) -> dict:
        return {
            "target": self.target_edit.text().strip() or None,
            "rex": self.reobserve.isChecked(),
        }


class ReportDialog(QDialog):
    """Génération d'un rapport : fichier de sortie (HTML/Markdown) et cible
    optionnelle (RF-27 à RF-29)."""

    def __init__(
        self,
        parent: QWidget | None = None,
        auth_profiles: list[str] | None = None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle("Générer un rapport")

        form = QFormLayout()
        self.file_edit = QLineEdit()
        self.file_edit.setReadOnly(True)
        browse = QPushButton("Parcourir…")
        browse.clicked.connect(self._browse)
        file_row = QHBoxLayout()
        file_row.addWidget(self.file_edit, stretch=1)
        file_row.addWidget(browse)
        form.addRow("Fichier de sortie :", file_row)

        self.fmt_combo = QComboBox()
        self.fmt_combo.addItem("HTML", "html")
        self.fmt_combo.addItem("Markdown", "markdown")
        self.fmt_combo.addItem("PDF", "pdf")
        self.fmt_combo.addItem("SARIF", "sarif")
        form.addRow("Format :", self.fmt_combo)

        self.target_edit = QLineEdit()
        self.target_edit.setPlaceholderText("(vide = toutes les cibles)")
        form.addRow("Cible (optionnel) :", self.target_edit)

        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        buttons.accepted.connect(self._on_accept)
        buttons.rejected.connect(self.reject)

        layout = QVBoxLayout(self)
        layout.addLayout(form)
        layout.addWidget(buttons)

    def _browse(self) -> None:
        path, _ = QFileDialog.getSaveFileName(
            self,
            "Enregistrer le rapport",
            "tscan_report.html",
            "Rapports (*.html *.md *.pdf *.sarif);;Tous les fichiers (*)",
        )
        if path:
            self.file_edit.setText(path)

    def _on_accept(self) -> None:
        if not self.file_edit.text().strip():
            QMessageBox.warning(self, "Champ requis", "Choisissez un fichier de sortie.")
            return
        self.accept()

    def config_kwargs(self) -> dict:
        return {
            "output_path": self.file_edit.text().strip(),
            "fmt": self.fmt_combo.currentData(),
            "target": self.target_edit.text().strip() or None,
        }


_DIFF_BADGE_COLORS = {
    "new": ("Nouveau", "#cf222e"),
    "reopened": ("Réouvert", "#d29922"),
    "fixed": ("Corrigé", "#1a7f37"),
    "status_changed": ("Statut modifié", "#0969da"),
    "severity_changed": ("Gravité modifiée", "#8250df"),
    "persisting": ("Persistant", "#6e7781"),
}


class DiffDialog(QDialog):
    """Vue de comparaison de deux scans avec badges de statut (LOT-03)."""

    def __init__(self, session, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._session = session
        self.setWindowTitle("Comparer deux scans (LOT-03)")
        self.resize(820, 500)

        from tscan_gui.viewmodel import list_scans_for_gui

        scans = list_scans_for_gui(session)

        top = QHBoxLayout()
        self.scan_a_combo = QComboBox()
        self.scan_b_combo = QComboBox()
        for item in scans:
            self.scan_a_combo.addItem(item["label"], item["id"])
            self.scan_b_combo.addItem(item["label"], item["id"])
        if len(scans) >= 2:
            self.scan_a_combo.setCurrentIndex(1)
            self.scan_b_combo.setCurrentIndex(0)

        compare_btn = QPushButton("Comparer")
        compare_btn.clicked.connect(self._run_diff)

        top.addWidget(QLabel("Référence :"))
        top.addWidget(self.scan_a_combo, stretch=1)
        top.addWidget(QLabel("Récent :"))
        top.addWidget(self.scan_b_combo, stretch=1)
        top.addWidget(compare_btn)

        self.summary_label = QLabel("")
        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(
            ["Évolution", "Gravité", "Statut", "Constat", "Emplacement"]
        )
        self.table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        self.table.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)

        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(self.reject)

        layout = QVBoxLayout(self)
        layout.addLayout(top)
        layout.addWidget(self.summary_label)
        layout.addWidget(self.table, stretch=1)
        layout.addWidget(buttons)

        if len(scans) >= 2:
            self._run_diff()
        else:
            self.summary_label.setText("Au moins deux scans sont nécessaires pour comparer.")

    def _run_diff(self) -> None:
        from tscan_gui.viewmodel import compare_scans_for_gui, severity_label

        a_id = self.scan_a_combo.currentData()
        b_id = self.scan_b_combo.currentData()
        if a_id is None or b_id is None:
            return
        diff = compare_scans_for_gui(self._session, int(a_id), int(b_id))
        c = diff.counts
        self.summary_label.setText(
            f"Nouveaux : {c['new']} | Réouverts : {c['reopened']} | Corrigés : {c['fixed']} | "
            f"Statut modifié : {c['status_changed']} | Gravité modifiée : {c['severity_changed']} | "
            f"Persistants : {c['persisting']}"
        )
        rows = diff.entries
        self.table.setRowCount(len(rows))
        for idx, entry in enumerate(rows):
            snap = entry.after or entry.before
            label, hex_color = _DIFF_BADGE_COLORS.get(entry.change, (entry.change, "#6e7781"))
            badge = QTableWidgetItem(label)
            badge.setBackground(QColor(hex_color))
            badge.setForeground(QColor("#ffffff"))
            self.table.setItem(idx, 0, badge)
            self.table.setItem(
                idx, 1, QTableWidgetItem(severity_label(snap.severity) if snap else "")
            )
            self.table.setItem(idx, 2, QTableWidgetItem(snap.status if snap else ""))
            self.table.setItem(idx, 3, QTableWidgetItem(snap.title if snap else ""))
            self.table.setItem(idx, 4, QTableWidgetItem((snap.matched_at or "") if snap else ""))


class StatsDialog(QDialog):
    """Vue Statistiques de faux positifs par règle/statut/cible/gravité (LOT-05)."""

    def __init__(self, session, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._session = session
        self.setWindowTitle("Statistiques de faux positifs (LOT-05)")
        self.resize(780, 440)

        top = QHBoxLayout()
        self.by_combo = QComboBox()
        for key, label in (
            ("rule", "Par règle"),
            ("status", "Par statut"),
            ("target", "Par cible"),
            ("severity", "Par gravité"),
        ):
            self.by_combo.addItem(label, key)
        self.by_combo.currentIndexChanged.connect(self._reload)
        top.addWidget(QLabel("Regroupement :"))
        top.addWidget(self.by_combo)
        top.addStretch(1)

        self.summary_label = QLabel("")
        self.table = QTableWidget(0, 7)
        self.table.setHorizontalHeaderLabels(
            ["Clé", "Revus", "Confirmés", "Faux positifs", "Potentiels FP", "Taux FP", "IC Wilson 95 %"]
        )
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)

        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(self.reject)

        layout = QVBoxLayout(self)
        layout.addLayout(top)
        layout.addWidget(self.summary_label)
        layout.addWidget(self.table, stretch=1)
        layout.addWidget(buttons)

        self._reload()

    def _reload(self) -> None:
        from tscan_gui.viewmodel import get_fp_stats_for_gui

        by = self.by_combo.currentData() or "rule"
        stats = get_fp_stats_for_gui(self._session, by=by)
        total_findings = sum(r.total_findings for r in stats.rows)
        total_reviewed = sum(r.reviewed for r in stats.rows)
        self.summary_label.setText(
            f"Total constats : {total_findings} | Revus par analyste : {total_reviewed} "
            "(les constats non revus ne diluent pas le taux)"
        )
        self.table.setRowCount(len(stats.rows))
        for idx, row in enumerate(stats.rows):
            rate_txt = f"{row.fp_rate * 100:.1f}%" if row.fp_rate is not None else "—"
            ci_txt = (
                f"[{row.wilson_low * 100:.1f}%, {row.wilson_high * 100:.1f}%]"
                if row.wilson_low is not None and row.wilson_high is not None
                else "—"
            )
            self.table.setItem(idx, 0, QTableWidgetItem(row.key))
            self.table.setItem(idx, 1, QTableWidgetItem(str(row.reviewed)))
            self.table.setItem(idx, 2, QTableWidgetItem(str(row.confirmed)))
            self.table.setItem(idx, 3, QTableWidgetItem(str(row.false_positive)))
            self.table.setItem(idx, 4, QTableWidgetItem(str(row.potential_false_positive)))
            self.table.setItem(idx, 5, QTableWidgetItem(rate_txt))
            self.table.setItem(idx, 6, QTableWidgetItem(ci_txt))
