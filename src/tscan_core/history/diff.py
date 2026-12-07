"""Comparaison de scans et empreintes stables de constats (LOT-03).

Permet de comparer deux scans d'une même cible en lecture seule et de classer
chaque constat en : ``new``, ``persisting``, ``fixed``, ``reopened``,
``status_changed`` ou ``severity_changed``.

Invariants préservés :
- I3/I4 : aucune modification de statut ni d'historique ;
- I10 : formule d'empreinte versionnée (``FINGERPRINT_VERSION = 1``) et
  reconstructible de façon idempotente via ``reindex_fingerprints``.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from urllib.parse import urlsplit, urlunsplit

from sqlalchemy.orm import Session

from tscan_core.models import Finding, FindingStatus, Scan

FINGERPRINT_VERSION = 1

DIFF_CATEGORIES = (
    "new",
    "reopened",
    "fixed",
    "status_changed",
    "severity_changed",
    "persisting",
)


def _normalize_url(raw: str | None) -> str:
    value = (raw or "").strip()
    if not value:
        return ""
    parts = urlsplit(value)
    if parts.scheme and parts.netloc:
        path = parts.path.rstrip("/") or "/"
        return urlunsplit((parts.scheme.lower(), parts.netloc.lower(), path, parts.query, ""))
    return value.rstrip("/").lower()


def _normalize_text(raw: str | None) -> str:
    return " ".join((raw or "").strip().lower().split())


def compute_finding_fingerprint(finding: Finding, *, target: str | None = None) -> str:
    """Calcule l'empreinte SHA-256 stable d'un ``Finding`` (v1).

    Lorsque ``rule_id`` est présent, l'empreinte ne dépend pas du titre afin
    qu'un changement de libellé sans changement de règle ne crée pas un faux
    « nouveau » constat. En l'absence de ``rule_id``, repli sur ``external_id``
    et le titre normalisé.
    """
    raw_target = target if target is not None else (finding.scan.target if finding.scan else "")
    norm_target = _normalize_url(raw_target)
    norm_loc = _normalize_url(finding.matched_at)
    norm_cat = _normalize_text(finding.category)

    if finding.rule_id:
        identity = f"rule:{finding.rule_id.strip()}|{_normalize_text(finding.check_id)}"
    else:
        identity = (
            f"norule:{_normalize_text(finding.external_id)}|{_normalize_text(finding.title)}"
        )

    payload = f"v{FINGERPRINT_VERSION}|{identity}|{norm_cat}|{norm_target}|{norm_loc}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def reindex_fingerprints(session: Session) -> int:
    """Recalcule de manière idempotente les empreintes manquantes ou obsolètes."""
    updated = 0
    findings = session.query(Finding).all()
    for finding in findings:
        fp = compute_finding_fingerprint(finding)
        if finding.fingerprint != fp or finding.fingerprint_version != FINGERPRINT_VERSION:
            finding.fingerprint = fp
            finding.fingerprint_version = FINGERPRINT_VERSION
            session.add(finding)
            updated += 1
    if updated:
        session.commit()
    return updated


@dataclass(frozen=True)
class FindingSnapshot:
    """Vue immuable d'un constat pour la comparaison en lecture seule."""

    id: int
    title: str
    category: str
    severity: str
    status: str
    rule_id: str | None
    matched_at: str | None
    source: str
    fingerprint: str

    @classmethod
    def from_finding(cls, finding: Finding, target: str | None = None) -> FindingSnapshot:
        fp = finding.fingerprint or compute_finding_fingerprint(finding, target=target)
        return cls(
            id=finding.id,
            title=finding.title,
            category=finding.category,
            severity=finding.severity,
            status=finding.status.value,
            rule_id=finding.rule_id,
            matched_at=finding.matched_at,
            source=finding.scan.source if finding.scan else "",
            fingerprint=fp,
        )


@dataclass(frozen=True)
class DiffEntry:
    """Une entrée de comparaison entre deux scans."""

    change: str
    fingerprint: str
    before: FindingSnapshot | None = None
    after: FindingSnapshot | None = None
    detail: str = ""


@dataclass
class ScanDiff:
    """Résultat complet de la comparaison de ``scan_a`` (ancien) vers ``scan_b`` (récent)."""

    scan_a_id: int
    scan_b_id: int
    target: str
    entries: list[DiffEntry] = field(default_factory=list)

    @property
    def counts(self) -> dict[str, int]:
        result = {cat: 0 for cat in DIFF_CATEGORIES}
        for entry in self.entries:
            result[entry.change] = result.get(entry.change, 0) + 1
        return result

    @property
    def has_changes(self) -> bool:
        return any(entry.change != "persisting" for entry in self.entries)

    def by_change(self, change: str) -> list[DiffEntry]:
        return [entry for entry in self.entries if entry.change == change]


def _matches_filters(
    snap: FindingSnapshot,
    *,
    severity: str | None,
    category: str | None,
    status: FindingStatus | None,
    source: str | None,
) -> bool:
    if severity and snap.severity.lower() != severity.strip().lower():
        return False
    if category and snap.category.lower() != category.strip().lower():
        return False
    if status and snap.status != status.value:
        return False
    if source and snap.source.lower() != source.strip().lower():
        return False
    return True


def compute_diff(
    scan_a: Scan,
    scan_b: Scan,
    *,
    prior_fixed_fingerprints: set[str] | None = None,
    severity: str | None = None,
    category: str | None = None,
    status: FindingStatus | None = None,
    source: str | None = None,
) -> ScanDiff:
    """Compare ``scan_a`` (référence) et ``scan_b`` (cible) en lecture seule."""
    prior_fixed = prior_fixed_fingerprints or set()

    map_a: dict[str, FindingSnapshot] = {}
    for finding in scan_a.findings:
        snap = FindingSnapshot.from_finding(finding, target=scan_a.target)
        if _matches_filters(
            snap, severity=severity, category=category, status=status, source=source
        ):
            map_a.setdefault(snap.fingerprint, snap)

    map_b: dict[str, FindingSnapshot] = {}
    for finding in scan_b.findings:
        snap = FindingSnapshot.from_finding(finding, target=scan_b.target)
        if _matches_filters(
            snap, severity=severity, category=category, status=status, source=source
        ):
            map_b.setdefault(snap.fingerprint, snap)

    entries: list[DiffEntry] = []

    for fp, snap_b in map_b.items():
        if fp not in map_a:
            if fp in prior_fixed:
                entries.append(
                    DiffEntry(
                        change="reopened",
                        fingerprint=fp,
                        after=snap_b,
                        detail="Constat précédemment corrigé et réapparu.",
                    )
                )
            else:
                entries.append(
                    DiffEntry(change="new", fingerprint=fp, after=snap_b, detail="Nouveau constat.")
                )
            continue

        snap_a = map_a[fp]
        if snap_a.severity != snap_b.severity:
            entries.append(
                DiffEntry(
                    change="severity_changed",
                    fingerprint=fp,
                    before=snap_a,
                    after=snap_b,
                    detail=f"Gravité : {snap_a.severity} -> {snap_b.severity}",
                )
            )
        elif snap_a.status != snap_b.status:
            entries.append(
                DiffEntry(
                    change="status_changed",
                    fingerprint=fp,
                    before=snap_a,
                    after=snap_b,
                    detail=f"Statut : {snap_a.status} -> {snap_b.status}",
                )
            )
        else:
            entries.append(DiffEntry(change="persisting", fingerprint=fp, before=snap_a, after=snap_b))

    for fp, snap_a in map_a.items():
        if fp not in map_b:
            entries.append(
                DiffEntry(change="fixed", fingerprint=fp, before=snap_a, detail="Constat absent du scan récent.")
            )

    order = {cat: i for i, cat in enumerate(DIFF_CATEGORIES)}
    entries.sort(key=lambda e: (order.get(e.change, 99), e.fingerprint))

    return ScanDiff(
        scan_a_id=scan_a.id,
        scan_b_id=scan_b.id,
        target=scan_b.target or scan_a.target,
        entries=entries,
    )


def compute_target_diff(
    session: Session,
    target: str,
    *,
    last: int = 2,
    severity: str | None = None,
    category: str | None = None,
    status: FindingStatus | None = None,
    source: str | None = None,
) -> ScanDiff:
    """Compare les deux derniers scans d'une cible (ou le N-ième avant-dernier au dernier)."""
    if last < 2:
        raise ValueError("--last doit être supérieur ou égal à 2.")
    scans = (
        session.query(Scan)
        .filter(Scan.target == target)
        .order_by(Scan.started_at.asc(), Scan.id.asc())
        .all()
    )
    if len(scans) < last:
        raise ValueError(
            f"Pas assez de scans pour {target!r} ({len(scans)} trouvé(s), {last} requis)."
        )

    scan_a = scans[-last]
    scan_b = scans[-1]
    fps_in_a = {compute_finding_fingerprint(f, target=scan_a.target) for f in scan_a.findings}
    prior_fps: set[str] = set()
    for earlier in scans[: len(scans) - last]:
        for finding in earlier.findings:
            fp = compute_finding_fingerprint(finding, target=earlier.target)
            if fp not in fps_in_a:
                prior_fps.add(fp)

    return compute_diff(
        scan_a,
        scan_b,
        prior_fixed_fingerprints=prior_fps,
        severity=severity,
        category=category,
        status=status,
        source=source,
    )


def render_diff_table(diff: ScanDiff) -> str:
    """Formatage lisible en terminal du diff de scans."""
    counts = diff.counts
    lines = [
        f"Diff de scans #{diff.scan_a_id} -> #{diff.scan_b_id} ({diff.target})",
        (
            f"Résumé : {counts['new']} nouveau(x), {counts['reopened']} réouvert(s), "
            f"{counts['fixed']} corrigé(s), {counts['status_changed']} statut(s) modifié(s), "
            f"{counts['severity_changed']} gravité(s) modifiée(s), {counts['persisting']} persistant(s)."
        ),
    ]
    if not diff.has_changes:
        lines.append("Aucune évolution détectée entre les deux scans.")
        return "\n".join(lines)

    for entry in diff.entries:
        if entry.change == "persisting":
            continue
        snap = entry.after or entry.before
        assert snap is not None
        detail = f" — {entry.detail}" if entry.detail else ""
        lines.append(
            f"  [{entry.change.upper()}] [{snap.severity}] {snap.title} ({snap.matched_at or '-'}){detail}"
        )
    return "\n".join(lines)


def render_diff_markdown(diff: ScanDiff) -> str:
    """Formatage Markdown du diff de scans."""
    counts = diff.counts
    lines = [
        f"# Évolution des scans #{diff.scan_a_id} → #{diff.scan_b_id}",
        "",
        f"- **Cible :** {diff.target}",
        f"- **Nouveaux :** {counts['new']}",
        f"- **Réouverts :** {counts['reopened']}",
        f"- **Corrigés :** {counts['fixed']}",
        f"- **Statut modifié :** {counts['status_changed']}",
        f"- **Gravité modifiée :** {counts['severity_changed']}",
        f"- **Persistants :** {counts['persisting']}",
        "",
    ]
    if not diff.has_changes:
        lines.append("Aucune évolution détectée entre les deux scans.")
        return "\n".join(lines)

    lines += ["| Évolution | Gravité | Titre | Emplacement | Détail |", "| --- | --- | --- | --- | --- |"]
    for entry in diff.entries:
        if entry.change == "persisting":
            continue
        snap = entry.after or entry.before
        assert snap is not None
        lines.append(
            f"| {entry.change} | {snap.severity} | {snap.title} | {snap.matched_at or '-'} | {entry.detail or '-'} |"
        )
    return "\n".join(lines)


def render_diff_json(diff: ScanDiff) -> str:
    """Formatage JSON du diff de scans."""
    payload = {
        "scan_a_id": diff.scan_a_id,
        "scan_b_id": diff.scan_b_id,
        "target": diff.target,
        "has_changes": diff.has_changes,
        "counts": diff.counts,
        "entries": [
            {
                "change": entry.change,
                "fingerprint": entry.fingerprint,
                "detail": entry.detail,
                "before": entry.before.__dict__ if entry.before else None,
                "after": entry.after.__dict__ if entry.after else None,
            }
            for entry in diff.entries
        ],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)
