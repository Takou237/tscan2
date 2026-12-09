"""Parseur d'import pour les exports XML Burp Suite (LOT-15)."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path

from tscan_core.importers.common import ParsedFinding, normalize_category, normalize_severity
from tscan_core.importers.xml_safe import UnsafeXmlError, safe_parse_xml


class BurpParseError(ValueError):
    """Levée lorsque le fichier n'est pas un export XML Burp exploitable."""


def _text(elem: ET.Element, tag: str) -> str:
    child = elem.find(tag)
    if child is None or child.text is None:
        return ""
    return child.text.strip()


def parse_burp_xml(file_path: str | Path) -> list[ParsedFinding]:
    """Convertit un export XML Burp Suite (``<issues><issue>...``) en ``ParsedFinding``."""
    try:
        root = safe_parse_xml(file_path)
    except (ET.ParseError, UnsafeXmlError, OSError) as exc:
        raise BurpParseError(f"XML Burp invalide ({file_path}) : {exc}") from exc

    if root.tag != "issues":
        raise BurpParseError(f"Racine XML attendue 'issues', reçu {root.tag!r}.")

    findings: list[ParsedFinding] = []
    for issue in root.findall("issue"):
        title = _text(issue, "name") or "Alerte Burp sans titre"
        host = _text(issue, "host")
        path = _text(issue, "path")
        location = _text(issue, "location")
        matched_at = f"{host.rstrip('/')}{path}" if host else (location or path or None)
        description = _text(issue, "issueDetail") or _text(issue, "issueBackground") or None
        severity = normalize_severity(_text(issue, "severity") or "info")
        external_id = _text(issue, "type") or _text(issue, "serialNumber") or None
        category = normalize_category(f"{title} {description or ''}")
        findings.append(
            ParsedFinding(
                title=title,
                category=category,
                severity=severity,
                description=description,
                external_id=external_id,
                matched_at=matched_at,
                raw_result=ET.tostring(issue, encoding="unicode"),
            )
        )
    return findings
