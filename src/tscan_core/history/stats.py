"""Statistiques de qualité et de faux positifs par règle (LOT-05).

Agrégation en lecture seule sur ``Finding``, ``StatusHistory`` et ``Scan``
permettant de mesurer le taux de faux positifs issu des verdicts humains,
sans jamais modifier les scores ni les statuts (I3, I4, I10).
"""

from __future__ import annotations

import json
import math
from dataclasses import dataclass, field
from datetime import UTC, datetime

from sqlalchemy.orm import Session

from tscan_core.models import Finding, FindingStatus, StatusHistory
from tscan_core.status import AUTOMATIC_ACTOR

SUPPORTED_GROUP_BY = ("rule", "status", "target", "severity")


@dataclass(frozen=True)
class StatsRow:
    """Ligne agrégée d'indicateurs pour une clé (règle, statut, cible ou gravité)."""

    key: str
    total_findings: int
    reviewed: int
    confirmed: int
    false_positive: int
    potential_false_positive: int
    fp_rate: float | None
    wilson_low: float | None = None
    wilson_high: float | None = None


@dataclass
class StatsReport:
    """Résultat complet de l'agrégation statistique en lecture seule."""

    group_by: str
    since: str | None
    include_wilson: bool
    rows: list[StatsRow] = field(default_factory=list)


def wilson_interval(successes: int, total: int, z: float = 1.96) -> tuple[float, float] | None:
    """Intervalle de confiance de Wilson (95 % par défaut) pour faibles volumes."""
    if total <= 0:
        return None
    p = successes / total
    z2 = z * z
    denom = 1.0 + z2 / total
    center = (p + z2 / (2.0 * total)) / denom
    margin = (z * math.sqrt((p * (1.0 - p) + z2 / (4.0 * total)) / total)) / denom
    return (round(max(0.0, center - margin), 4), round(min(1.0, center + margin), 4))


def _latest_human_verdict(
    finding: Finding,
    since: datetime | None,
) -> FindingStatus | None:
    """Retourne le dernier verdict d'analyste (hors moteur) dans la période."""
    human_entries = [
        entry
        for entry in finding.status_history
        if entry.changed_by != AUTOMATIC_ACTOR
        and (
            since is None
            or _as_utc(entry.changed_at) >= since
        )
    ]
    if not human_entries:
        return None
    human_entries.sort(key=lambda e: (_as_utc(e.changed_at), e.id))
    return human_entries[-1].new_status


def _as_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _group_key(finding: Finding, group_by: str) -> str:
    if group_by == "rule":
        return finding.rule_id or finding.external_id or "(sans règle)"
    if group_by == "status":
        return finding.status.value
    if group_by == "target":
        return finding.scan.target if finding.scan else "(sans cible)"
    if group_by == "severity":
        return finding.severity
    raise ValueError(
        f"Critère de regroupement inconnu : {group_by!r} "
        f"(attendu : {', '.join(SUPPORTED_GROUP_BY)})."
    )


def compute_fp_stats(
    session: Session,
    *,
    by: str = "rule",
    since: datetime | None = None,
    include_wilson: bool = False,
) -> StatsReport:
    """Calcule les statistiques de faux positifs en lecture seule."""
    group_by = (by or "rule").strip().lower()
    if group_by not in SUPPORTED_GROUP_BY:
        raise ValueError(
            f"Critère de regroupement inconnu : {by!r} "
            f"(attendu : {', '.join(SUPPORTED_GROUP_BY)})."
        )

    since_utc = _as_utc(since) if since is not None else None
    query = session.query(Finding).join(Finding.scan)
    if since_utc is not None:
        # Inclut les constats créés ou revus depuis `since_utc`.
        reviewed_ids = (
            session.query(StatusHistory.finding_id)
            .filter(StatusHistory.changed_by != AUTOMATIC_ACTOR)
            .distinct()
        )
        findings = [
            f
            for f in query.all()
            if _as_utc(f.created_at) >= since_utc
            or any(
                e.changed_by != AUTOMATIC_ACTOR and _as_utc(e.changed_at) >= since_utc
                for e in f.status_history
            )
            or f.id in {r[0] for r in reviewed_ids.all()} and any(
                _as_utc(e.changed_at) >= since_utc for e in f.status_history
            )
        ]
    else:
        findings = query.all()

    buckets: dict[str, dict[str, int]] = {}
    for finding in findings:
        key = _group_key(finding, group_by)
        bucket = buckets.setdefault(
            key,
            {
                "total": 0,
                "reviewed": 0,
                "confirmed": 0,
                "false_positive": 0,
                "potential_false_positive": 0,
            },
        )
        bucket["total"] += 1
        verdict = _latest_human_verdict(finding, since_utc)
        if verdict is None:
            continue
        bucket["reviewed"] += 1
        if verdict == FindingStatus.CONFIRMED:
            bucket["confirmed"] += 1
        elif verdict == FindingStatus.FALSE_POSITIVE:
            bucket["false_positive"] += 1
        elif verdict == FindingStatus.POTENTIAL_FALSE_POSITIVE:
            bucket["potential_false_positive"] += 1

    rows: list[StatsRow] = []
    for key in sorted(buckets):
        b = buckets[key]
        denom = b["false_positive"] + b["confirmed"]
        fp_rate = round(b["false_positive"] / denom, 4) if denom > 0 else None
        w_low, w_high = (None, None)
        if include_wilson and denom > 0:
            interval = wilson_interval(b["false_positive"], denom)
            if interval is not None:
                w_low, w_high = interval
        rows.append(
            StatsRow(
                key=key,
                total_findings=b["total"],
                reviewed=b["reviewed"],
                confirmed=b["confirmed"],
                false_positive=b["false_positive"],
                potential_false_positive=b["potential_false_positive"],
                fp_rate=fp_rate,
                wilson_low=w_low,
                wilson_high=w_high,
            )
        )

    return StatsReport(
        group_by=group_by,
        since=since_utc.isoformat() if since_utc is not None else None,
        include_wilson=include_wilson,
        rows=rows,
    )


def render_stats_table(report: StatsReport) -> str:
    """Formatage lisible en terminal des statistiques de faux positifs."""
    lines = [
        f"Statistiques par {report.group_by}"
        + (f" (depuis {report.since})" if report.since else ""),
    ]
    if not report.rows:
        lines.append("Aucune donnée disponible.")
        return "\n".join(lines)

    for row in report.rows:
        rate_str = f"{row.fp_rate * 100:.1f}%" if row.fp_rate is not None else "n/a"
        wilson_str = ""
        if report.include_wilson and row.wilson_low is not None and row.wilson_high is not None:
            wilson_str = f" [IC95: {row.wilson_low * 100:.1f}%–{row.wilson_high * 100:.1f}%]"
        lines.append(
            f"  {row.key} : total={row.total_findings}, revus={row.reviewed}, "
            f"confirmés={row.confirmed}, FP={row.false_positive}, "
            f"PFP={row.potential_false_positive}, taux_FP={rate_str}{wilson_str}"
        )
    lines.append("Note : taux_FP = FP / (FP + confirmés) sur les constats revus uniquement (I4).")
    return "\n".join(lines)


def render_stats_markdown(report: StatsReport) -> str:
    """Formatage Markdown des statistiques de faux positifs."""
    lines = [
        f"# Statistiques de faux positifs (par {report.group_by})",
        "",
        "| Clé | Total | Revus | Confirmés | Faux positifs | Potentiels FP | Taux FP |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for row in report.rows:
        rate_str = f"{row.fp_rate * 100:.1f}%" if row.fp_rate is not None else "n/a"
        if report.include_wilson and row.wilson_low is not None and row.wilson_high is not None:
            rate_str += f" ({row.wilson_low * 100:.1f}%–{row.wilson_high * 100:.1f}%)"
        lines.append(
            f"| {row.key} | {row.total_findings} | {row.reviewed} | {row.confirmed} | "
            f"{row.false_positive} | {row.potential_false_positive} | {rate_str} |"
        )
    return "\n".join(lines)


def render_stats_json(report: StatsReport) -> str:
    """Formatage JSON des statistiques de faux positifs."""
    payload = {
        "group_by": report.group_by,
        "since": report.since,
        "include_wilson": report.include_wilson,
        "rows": [row.__dict__ for row in report.rows],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)
