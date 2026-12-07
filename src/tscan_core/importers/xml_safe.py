"""Parsing XML sécurisé contre les entités externes (XXE) pour LOT-15."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path

_FORBIDDEN_XML_RE = re.compile(r"<!(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)


class UnsafeXmlError(ValueError):
    """Levée lorsqu'un document XML contient une déclaration DOCTYPE/ENTITY."""


def safe_parse_xml(file_path: str | Path) -> ET.Element:
    """Lit et parse un fichier XML en interdisant DOCTYPE et ENTITY."""
    path = Path(file_path)
    try:
        raw = path.read_text(encoding="utf-8", errors="strict")
    except UnicodeDecodeError:
        raw = path.read_text(encoding="latin-1")
    if _FORBIDDEN_XML_RE.search(raw):
        raise UnsafeXmlError("Déclaration DOCTYPE/ENTITY interdite dans le fichier XML.")
    return ET.fromstring(raw)
