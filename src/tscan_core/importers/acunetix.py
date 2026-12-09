"""Parseur d'import pour les exports XML Acunetix (LOT-15)."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path

from tscan_core.importers.common import ParsedFinding, normalize_category, normalize_severity
from tscan_core.importers.xml_safe import UnsafeXmlError, safe_parse_xml


class AcunetixParseError(ValueError):
    """Levée lorsque le fichier n'est pas un export XML Acunetix exploitable."""


def _text(elem: ET.Element, tag: str) -> str:
    child = elem.find(tag)
    if child is None or child.text is None:
        return ""
    return child.text.strip()


def parse_acunetix_xml(file_path: str | Path) -> list[ParsedFinding]:
    """Convertit un export XML Acunetix (``ScanGroup`` / ``ReportItem``) en ``ParsedFinding``."""
    try:
        root = safe_parse_xml(file_path)
    except (ET.ParseError, UnsafeXmlError, OSError) as exc:
        raise AcunetixParseError(f"XML Acunetix invalide ({file_path}) : {exc}") from exc

    if root.tag not in ("ScanGroup", "ReportItems", "Scan"):
        raise AcunetixParseError(f"Racine XML Acunetix inattendue : {root.tag!r}.")

    findings: list[ParsedFinding] = []
    scans = root.findall(".//Scan") if root.tag == "ScanGroup" else [root]
    for scan_el in scans:
        start_url = _text(scan_el, "StartURL").rstrip("/")
        for item in scan_el.findall(".//ReportItem"):
            title = _text(item, "Name") or "Alerte Acunetix"
            affects = _text(item, "Affects")
            if affects.startswith(("http://", "https://")):
                matched_at = affects
            elif start_url and affects:
                matched_at = f"{start_url}/{affects.lstrip('/')}"
            else:
                matched_at = affects or start_url or None
            description = _text(item, "Description") or _text(item, "Details") or None
            severity = normalize_severity(_text(item, "Severity") or "info")
            cwe = _text(item, "CWE") or _text(item, "ModuleName") or None
            findings.append(
                ParsedFinding(
                    title=title,
                    category=normalize_category(f"{title} {description or ''}"),
                    severity=severity,
                    description=description,
                    external_id=cwe,
                    matched_at=matched_at,
                    raw_result=ET.tostring(item, encoding="unicode"),
                )
            )
    return findings
