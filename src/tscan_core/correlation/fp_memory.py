"""Mémoire inter-scans des faux positifs par empreinte SHA-256 (invariants I3, I4, I10).

Lorsqu'un analyste classe un constat en `FALSE_POSITIVE` (`StatusHistory` avec
`changed_by != AUTOMATIC_ACTOR`), son empreinte stable (`Finding.fingerprint`)
est mémorisée. Sur les scans ou imports ultérieurs portant sur la même cible,
tout constat éligible (`UNVALIDATED` ou `PROBABLE`) partageant cette empreinte
est automatiquement signalé en `POTENTIAL_FALSE_POSITIVE` (`review_priority="low"`)
avec explication traçable — sans jamais poser `FALSE_POSITIVE` automatiquement (I4).
"""

from __future__ import annotations

import json
from urllib.parse import urlparse

from sqlalchemy.orm import Session

from tscan_core.history.diff import FINGERPRINT_VERSION, compute_finding_fingerprint
from tscan_core.models import Finding, FindingStatus, Scan, StatusHistory
from tscan_core.status import AUTOMATIC_ACTOR, change_status


def normalize_target_key(target: str | None) -> str:
    """Normalise une URL ou hôte cible pour partager la mémoire FP entre variantes."""
    raw = (target or "").strip()
    if not raw:
        return ""
    if "://" not in raw:
        return raw.rstrip("/").lower()
    parsed = urlparse(raw)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        pass
    port = parsed.port
    default_port = 80 if scheme == "http" else (443 if scheme == "https" else None)
    port_part = f":{port}" if port is not None and port != default_port else ""
    path = (parsed.path or "").rstrip("/")
    return f"{scheme}://{host}{port_part}{path}"


def _human_fp_index(session: Session, target: str | None = None) -> dict[str, tuple[str, str]]:
    """Indexe `{fingerprint: (changed_by, changed_at_iso)}` des verdicts humains `FALSE_POSITIVE`."""
    query = (
        session.query(Finding, StatusHistory, Scan.target)
        .join(StatusHistory, StatusHistory.finding_id == Finding.id)
        .join(Scan, Scan.id == Finding.scan_id)
        .filter(
            StatusHistory.new_status == FindingStatus.FALSE_POSITIVE,
            StatusHistory.changed_by != AUTOMATIC_ACTOR,
        )
    )
    target_key = normalize_target_key(target) if target is not None else None

    index: dict[str, tuple[str, str]] = {}
    for finding, hist, scan_target in query.order_by(StatusHistory.changed_at.asc()).all():
        if target_key is not None and normalize_target_key(scan_target) != target_key:
            continue
        fp = finding.fingerprint or compute_finding_fingerprint(finding)
        if fp:
            dt_iso = hist.changed_at.isoformat(timespec="seconds") if hist.changed_at else ""
            index[fp] = (hist.changed_by, dt_iso)
    return index


def apply_fp_memory(
    session: Session,
    *,
    target: str | None = None,
    scan_id: int | None = None,
) -> int:
    """Pré-étiquette en `POTENTIAL_FALSE_POSITIVE` les constats correspondant à un FP humain antérieur."""
    fp_index = _human_fp_index(session, target=target)
    if not fp_index:
        return 0

    query = session.query(Finding).filter(
        Finding.status.in_([FindingStatus.UNVALIDATED, FindingStatus.PROBABLE])
    )
    target_key = normalize_target_key(target) if (scan_id is None and target is not None) else None
    if scan_id is not None:
        query = query.filter(Finding.scan_id == scan_id)

    flagged = 0
    for finding in query.all():
        if target_key is not None:
            scan_target = finding.scan.target if finding.scan is not None else None
            if normalize_target_key(scan_target) != target_key:
                continue
        fp = finding.fingerprint or compute_finding_fingerprint(finding)
        if not fp or fp not in fp_index:
            continue
        if not finding.fingerprint:
            finding.fingerprint = fp
            finding.fingerprint_version = FINGERPRINT_VERSION

        analyst, dt_iso = fp_index[fp]
        reason = (
            f"Mémoire FP (empreinte {fp[:12]}) : constat identique précédemment classé "
            f"faux positif par {analyst}" + (f" le {dt_iso}" if dt_iso else "") + " (I4)."
        )
        try:
            expl = json.loads(finding.score_explanation) if finding.score_explanation else []
            if not isinstance(expl, list):
                expl = [str(expl)]
        except json.JSONDecodeError:
            expl = []
        if reason not in expl:
            expl.append(reason)
        finding.score_explanation = json.dumps(expl, ensure_ascii=False)
        finding.review_priority = "low"
        change_status(
            session,
            finding,
            FindingStatus.POTENTIAL_FALSE_POSITIVE,
            changed_by=AUTOMATIC_ACTOR,
            reason=reason,
        )
        flagged += 1
    return flagged
