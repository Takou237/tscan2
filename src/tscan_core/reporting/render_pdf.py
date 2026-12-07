"""Export PDF du rapport de sécurité (LOT-01).

Produit un rapport PDF autonome, archivable et présentable sans aucune
dépendance externe (ni pandoc, ni LaTeX, ni service en ligne) en s'appuyant
sur PySide6 (``QTextDocument`` + ``QPrinter`` avec repli ``QPdfWriter``).

``render_html.py`` reste la source unique de contenu pour les constats ; ce
module l'habille d'une page de garde, d'une table des matières, d'une feuille
de style d'impression et d'une annexe méthodologique (I2, I8, I9).
"""

from __future__ import annotations

import re
import sys
import tempfile
from html import escape
from pathlib import Path

from PySide6.QtCore import QMarginsF, QRectF, QSizeF
from PySide6.QtGui import (
    QFont,
    QFontDatabase,
    QPageLayout,
    QPageSize,
    QPainter,
    QPdfWriter,
    QTextDocument,
)
from PySide6.QtWidgets import QApplication

from tscan_core.reporting import SEVERITY_LABEL, SEVERITY_ORDER, Report
from tscan_core.reporting.render_html import render_html

PDF_SCHEMA_VERSION = "1.0"

_PDF_STYLESHEET = """
body {
    font-family: "DejaVu Sans", "Segoe UI", Arial, sans-serif;
    font-size: 9.5pt;
    color: #1c1c1c;
}
h1 { color: #0b3d5c; font-size: 18pt; margin-top: 10px; margin-bottom: 6px; }
h2 { color: #0b3d5c; font-size: 13.5pt; margin-top: 14px; margin-bottom: 6px; }
h3 { color: #17527a; font-size: 11.5pt; margin-top: 10px; margin-bottom: 4px; }
h4 { color: #17527a; font-size: 10pt; margin-top: 6px; margin-bottom: 4px; }
p { margin-top: 2px; margin-bottom: 6px; }
table { border-collapse: collapse; width: 100%; margin-top: 6px; margin-bottom: 10px; font-size: 9pt; }
th { background-color: #0b3d5c; color: #ffffff; border: 1px solid #9bb0bf; padding: 4px 6px; text-align: left; }
td { background-color: #f7f9fb; border: 1px solid #c5d1db; padding: 4px 6px; }
.cover {
    border: 1px solid #0b3d5c;
    background-color: #f3f7fa;
    padding: 18px;
    margin-bottom: 16px;
}
.classification {
    color: #8a1f11;
    font-weight: bold;
    font-size: 9.5pt;
    letter-spacing: 0.5px;
}
.meta { color: #445566; font-size: 9pt; }
.toc {
    background-color: #f8fafc;
    border: 1px solid #d0dbe5;
    padding: 10px 14px;
    margin-bottom: 14px;
}
.appendix {
    background-color: #f8fafc;
    border-top: 2px solid #0b3d5c;
    padding: 10px 12px;
    margin-top: 18px;
}
.risk-3 { background-color: #cf222e; color: #ffffff; font-weight: bold; }
.risk-2 { background-color: #d97706; color: #ffffff; font-weight: bold; }
.risk-1 { background-color: #eab308; color: #000000; font-weight: bold; }
.risk-0 { background-color: #0969da; color: #ffffff; font-weight: bold; }
.spacer { margin: 8px; }
.spacer-lg { margin: 14px; }
code { font-family: "DejaVu Sans Mono", Consolas, monospace; font-size: 8.5pt; background-color: #eef2f6; }
"""


_FONT_CANDIDATES = (
    Path("C:/Windows/Fonts/segoeui.ttf"),
    Path("C:/Windows/Fonts/arial.ttf"),
    Path("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"),
    Path("/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf"),
)


def _ensure_qapp() -> QApplication:
    """Garantit une instance ``QApplication`` et au moins une police chargée."""
    app = QApplication.instance()
    if app is None:
        app = QApplication(sys.argv[:1])
    if not QFontDatabase.families():
        from tscan_core.app_paths import data_root

        bundled_dir = data_root() / "assets" / "fonts"
        candidates = list(bundled_dir.glob("*.ttf")) if bundled_dir.is_dir() else []
        candidates.extend(_FONT_CANDIDATES)
        for font_path in candidates:
            if font_path.is_file():
                font_id = QFontDatabase.addApplicationFont(str(font_path))
                if font_id >= 0:
                    families = QFontDatabase.applicationFontFamilies(font_id)
                    if families:
                        app.setFont(QFont(families[0], 10))
                        break
    return app


def _extract_html_body(html_doc: str) -> str:
    """Extrait le contenu interne de ``<body>...</body>`` produit par ``render_html``."""
    match = re.search(r"<body[^>]*>(.*)</body>", html_doc, flags=re.DOTALL | re.IGNORECASE)
    body = match.group(1) if match else html_doc
    # Retire le titre h1 redondant de render_html (remplacé par la page de garde).
    return re.sub(r"<h1>\s*Tscan\s*-\s*Rapport de sécurité\s*</h1>", "", body, count=1)


def build_pdf_html(
    report: Report,
    *,
    classification: str = "CONFIDENTIEL — Usage interne",
    author: str = "Tscan",
) -> str:
    """Construit le document HTML complet destiné à l'impression PDF.

    N'inclut aucune ressource distante (polices locales uniquement, aucune image
    ou feuille de style externe).
    """
    target_names = ", ".join(rt.target for rt in report.targets) if report.targets else "Aucune cible"

    severity_rows = "".join(
        f"<tr><td>{escape(SEVERITY_LABEL.get(sev, sev))}</td>"
        f"<td align='right'>{report.overall_severity_counts.get(sev, 0)}</td></tr>"
        for sev in SEVERITY_ORDER
    )

    toc_items = [
        "<li>1. Résumé exécutif global</li>",
        "<li>2. Détail par cible et constats</li>",
    ]
    for idx, rt in enumerate(report.targets, start=1):
        toc_items.append(
            f"<ul><li>2.{idx}. {escape(rt.target)} ({len(rt.findings)} constat(s))</li></ul>"
        )
    toc_items.append("<li>3. Annexe méthodologique et traçabilité</li>")

    raw_body = _extract_html_body(render_html(report))
    if not report.targets:
        raw_body = "<p><em>Aucun constat de sécurité enregistré pour ce périmètre.</em></p>"

    return f"""<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8" />
<title>Tscan - Rapport de sécurité</title>
<style>{_PDF_STYLESHEET}</style>
</head>
<body>
<div class="cover">
  <p class="classification">{escape(classification)}</p>
  <h1>Tscan — Rapport de sécurité</h1>
  <p class="meta"><strong>Cible(s) :</strong> {escape(target_names)}</p>
  <p class="meta"><strong>Généré le :</strong> {escape(report.generated_at)}</p>
  <p class="meta"><strong>Auteur / Outil :</strong> {escape(author)} (schéma PDF v{PDF_SCHEMA_VERSION})</p>
  <p class="meta"><strong>Total des constats :</strong> {report.total_findings}</p>
</div>

<div class="toc">
  <h3>Table des matières</h3>
  <ul>{''.join(toc_items)}</ul>
</div>

<h2>1. Résumé exécutif global</h2>
<table>
  <tr><th>Gravité</th><th align="right">Nombre de constats</th></tr>
  {severity_rows}
</table>

<h2>2. Détail par cible et constats</h2>
{raw_body}

<div class="appendix">
  <h2>3. Annexe méthodologique et traçabilité</h2>
  <p>Ce rapport est généré localement à partir des preuves enregistrées en base SQLite, sans appel réseau externe (I2, I8, I9).</p>
  <p>{escape("Politique de preuves (LOT-06) : captures d'écran opt-in (Playwright [capture]), secrets HTTP masqués ([REDACTED]) dans les exports HAR 1.2, rétention par défaut de 90 jours.")}</p>
  <ul>
    <li><strong>Statuts automatiques :</strong> le moteur produit au maximum <em>Probable</em> (confiance plafonnée à 0,85) ou <em>Potentiel faux positif</em> (I4).</li>
    <li><strong>Verdicts d'analyste :</strong> les statuts <em>Confirmé</em> (0,95) et <em>Faux positif</em> (0,00) résultent exclusivement d'une revue humaine tracée dans <code>StatusHistory</code> (I3).</li>
    <li><strong>Non-destructivité :</strong> les sondes actives Tscan sont GET-only avec charges bénignes à nonce (I5).</li>
  </ul>
</div>
</body>
</html>
"""


def _render_with_qpdfwriter(
    document: QTextDocument,
    out_path: Path,
    title: str,
    author: str,
    classification: str,
    generated_at: str,
) -> None:
    """Rend le document via ``QPdfWriter`` (autonome, sans spouleur d'impression)."""
    writer = QPdfWriter(str(out_path))
    writer.setTitle(title)
    writer.setCreator(author)
    writer.setResolution(96)
    writer.setPageSize(QPageSize(QPageSize.PageSizeId.A4))
    writer.setPageMargins(QMarginsF(14, 16, 14, 16), QPageLayout.Unit.Millimeter)

    painter = QPainter(writer)
    try:
        page_rect = writer.pageLayout().paintRectPixels(writer.resolution())
        footer_height = 24.0
        doc_page_size = QSizeF(
            max(float(page_rect.width()), 100.0),
            max(float(page_rect.height()) - footer_height, 100.0),
        )
        document.setPageSize(doc_page_size)
        total_pages = max(document.pageCount(), 1)
        for page_idx in range(total_pages):
            if page_idx > 0:
                writer.newPage()
            painter.save()
            painter.translate(0, -page_idx * doc_page_size.height())
            clip = QRectF(
                0,
                page_idx * doc_page_size.height(),
                doc_page_size.width(),
                doc_page_size.height(),
            )
            document.drawContents(painter, clip)
            painter.restore()
            painter.drawText(
                QRectF(0, doc_page_size.height() + 6, doc_page_size.width(), 18),
                f"{classification} | Généré le {generated_at} | Page {page_idx + 1}/{total_pages}",
            )
    finally:
        painter.end()


def render_pdf(
    report: Report,
    output_path: Path | str | None = None,
    *,
    classification: str = "CONFIDENTIEL — Usage interne",
    author: str = "Tscan",
) -> bytes:
    """Rend un ``Report`` au format PDF (retourne les octets et écrit ``output_path`` si fourni)."""
    _ensure_qapp()
    html = build_pdf_html(report, classification=classification, author=author)
    document = QTextDocument()
    document.setHtml(html)
    title = "Tscan - Rapport de sécurité"

    if output_path is not None:
        target_path = Path(output_path)
        target_path.parent.mkdir(parents=True, exist_ok=True)
        _render_with_qpdfwriter(
            document, target_path, title, author, classification, report.generated_at
        )
        return target_path.read_bytes()

    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_pdf = Path(tmpdir) / "report.pdf"
        _render_with_qpdfwriter(
            document, tmp_pdf, title, author, classification, report.generated_at
        )
        return tmp_pdf.read_bytes()
