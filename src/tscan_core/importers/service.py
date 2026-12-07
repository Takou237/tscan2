"""Service d'orchestration de l'import (RF-01, RF-02, RF-04, RF-05).

Ce module fait le lien entre un parseur (`nuclei.py`, `zap.py`) et la
persistance en base : il crée le `Scan` représentant le lot importé, convertit
chaque `ParsedFinding` en `Finding` du modèle pivot, et conserve le résultat
brut d'origine (RF-05 / ES-07).

C'est volontairement le seul endroit du cœur qui connaît à la fois le monde
des parseurs et celui des modèles SQLAlchemy : le reste du cœur (corrélation,
scoring, reporting) ne manipule que des `Finding`, jamais un format externe.
"""

from __future__ import annotations

import json
from pathlib import Path

from sqlalchemy.orm import Session

from tscan_core.importers.acunetix import parse_acunetix_xml
from tscan_core.importers.burp import parse_burp_xml
from tscan_core.importers.common import ParsedFinding
from tscan_core.importers.defectdojo import parse_defectdojo_json
from tscan_core.importers.nessus import parse_nessus_xml
from tscan_core.importers.nuclei import parse_nuclei_jsonl
from tscan_core.importers.sarif_import import parse_sarif_json
from tscan_core.importers.zap import parse_zap_json
from tscan_core.models import Finding, Scan, ScanType

_PARSERS = {
    "nuclei": parse_nuclei_jsonl,
    "zap": parse_zap_json,
    "nessus": parse_nessus_xml,
    "openvas": parse_nessus_xml,
    "burp": parse_burp_xml,
    "sarif": parse_sarif_json,
    "acunetix": parse_acunetix_xml,
    "defectdojo": parse_defectdojo_json,
}

SUPPORTED_FORMATS = tuple(_PARSERS.keys())


class UnsupportedFormatError(ValueError):
    """Levée lorsqu'un format d'import demandé n'a pas de parseur associé."""


def detect_import_format(file_path: str | Path) -> str:
    """Détecte automatiquement le format d'un fichier d'import (LOT-15)."""
    path = Path(file_path)
    try:
        text = path.read_text(encoding="utf-8", errors="replace").lstrip()
    except OSError as exc:
        raise UnsupportedFormatError(f"Impossible de lire {file_path} : {exc}") from exc

    if text.startswith("<"):
        head = text[:2000]
        if "<NessusClientData" in head:
            return "nessus"
        if "<issues" in head:
            return "burp"
        if "<ScanGroup" in head or "<ReportItems" in head:
            return "acunetix"
        raise UnsupportedFormatError(f"Format XML non reconnu pour {file_path}.")

    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        # JSONL (Nuclei)
        first_line = text.splitlines()[0] if text else ""
        try:
            obj = json.loads(first_line)
            if isinstance(obj, dict) and ("template-id" in obj or "matched-at" in obj or "info" in obj):
                return "nuclei"
        except json.JSONDecodeError:
            pass
        raise UnsupportedFormatError(f"Format JSON/JSONL non reconnu pour {file_path}.")

    if isinstance(data, dict):
        if "runs" in data and ("$schema" in data or "version" in data):
            return "sarif"
        if "site" in data or "alerts" in data:
            return "zap"
        if "results" in data and isinstance(data["results"], list):
            return "defectdojo"
    elif isinstance(data, list):
        if data and isinstance(data[0], dict):
            if "template-id" in data[0]:
                return "nuclei"
            if "title" in data[0] and "severity" in data[0]:
                return "defectdojo"
        elif not data:
            return "defectdojo"

    raise UnsupportedFormatError(f"Format JSON non reconnu pour {file_path}.")


def import_file(session: Session, source: str, target: str, file_path: str | Path) -> Scan:
    """Importe un fichier de résultats et retourne le `Scan` créé, avec ses
    `Finding` déjà rattachés et commités en base.

    `source` peut être l'une des clés de `SUPPORTED_FORMATS` ou ``'auto'``
    (détection automatique par inspection du contenu, LOT-15).
    """
    resolved_source = detect_import_format(file_path) if source == "auto" else source
    parser = _PARSERS.get(resolved_source)
    if parser is None:
        raise UnsupportedFormatError(
            f"Format d'import inconnu : {source!r}. Formats supportés : {SUPPORTED_FORMATS}."
        )

    try:
        parsed_findings = parser(file_path)
    except ValueError:
        raise
    except Exception as exc:
        raise ValueError(f"Fichier {resolved_source} malformé ou illisible : {exc}") from exc

    scan = Scan(scan_type=ScanType.IMPORT, source=resolved_source, target=target)
    session.add(scan)
    session.flush()  # attribue scan.id sans clore la transaction

    for parsed in parsed_findings:
        session.add(_to_finding(parsed, scan.id, target=target))

    session.commit()
    return scan


def _to_finding(parsed: ParsedFinding, scan_id: int, *, target: str = "") -> Finding:
    from tscan_core.history.diff import FINGERPRINT_VERSION, compute_finding_fingerprint

    finding = Finding(
        scan_id=scan_id,
        title=parsed.title,
        description=parsed.description,
        category=parsed.category,
        severity=parsed.severity,
        external_id=parsed.external_id,
        matched_at=parsed.matched_at,
        raw_result=parsed.raw_result,
    )
    finding.fingerprint = compute_finding_fingerprint(finding, target=target)
    finding.fingerprint_version = FINGERPRINT_VERSION
    return finding
