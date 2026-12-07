"""Scoring de risque v2 (0-100) et SLA par gravité (LOT-16, invariants I4/I10).

Ce module sépare strictement la **confiance de détection** (`confidence_score`,
inchangée) de la **priorité métier** (`risk_score` de 0 à 100, `risk_band`,
`risk_factors` et statut SLA). La fonction `compute_risk_v2` est pure et
déterministe : à données égales, elle produit exactement le même résultat.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

RISK_MODEL_VERSION = "2.0"

DEFAULT_SLA_DAYS: dict[str, int] = {
    "critical": 7,
    "high": 14,
    "medium": 30,
    "low": 90,
    "info": 180,
}

_SEVERITY_BASE: dict[str, float] = {
    "critical": 72.0,
    "high": 56.0,
    "medium": 36.0,
    "low": 16.0,
    "info": 4.0,
}

_ASSET_CRITICALITY_BONUS: dict[str, float] = {
    "critical": 10.0,
    "high": 6.0,
    "medium": 0.0,
    "low": -5.0,
}

_EXPOSURE_BONUS: dict[str, float] = {
    "internet": 8.0,
    "external": 8.0,
    "internal": 0.0,
    "restricted": -4.0,
}


@dataclass(frozen=True)
class SlaStatus:
    """État SLA d'un constat par rapport à son échéance."""

    status: str  # ok | at_risk | breached | closed
    due_at: datetime
    days_remaining: float
    sla_days: int


@dataclass(frozen=True)
class RiskAssessment:
    """Résultat complet et explicable du modèle de risque v2."""

    risk_score: float
    risk_band: str
    risk_model_version: str
    risk_factors: dict[str, float | str | bool | None] = field(default_factory=dict)
    sla: SlaStatus | None = None


def _band_for_score(score: float) -> str:
    if score >= 80.0:
        return "critical"
    if score >= 60.0:
        return "high"
    if score >= 35.0:
        return "medium"
    if score >= 12.0:
        return "low"
    return "info"


def compute_sla_status(
    *,
    severity: str,
    created_at: datetime,
    is_closed: bool = False,
    now: datetime | None = None,
    sla_days_by_severity: dict[str, int] | None = None,
) -> SlaStatus:
    """Calcule l'échéance SLA et son statut (`ok`, `at_risk`, `breached`, `closed`)."""
    table = sla_days_by_severity or DEFAULT_SLA_DAYS
    sla_days = table.get((severity or "medium").lower(), 30)
    created_utc = created_at.replace(tzinfo=UTC) if created_at.tzinfo is None else created_at
    due_at = created_utc + timedelta(days=sla_days)

    ref = now or datetime.now(UTC)
    if ref.tzinfo is None:
        ref = ref.replace(tzinfo=UTC)

    remaining = (due_at - ref).total_seconds() / 86400.0
    if is_closed:
        status = "closed"
    elif remaining < 0:
        status = "breached"
    elif remaining <= max(1.0, sla_days * 0.2):
        status = "at_risk"
    else:
        status = "ok"

    return SlaStatus(
        status=status,
        due_at=due_at,
        days_remaining=round(remaining, 2),
        sla_days=sla_days,
    )


def compute_risk_v2(
    *,
    severity: str,
    cvss_score: float | None = None,
    epss_score: float | None = None,
    in_kev: bool = False,
    asset_criticality: str = "medium",
    exposure: str = "internal",
    auth_required: bool = False,
    sensitive_data: bool = False,
    created_at: datetime | None = None,
    is_closed: bool = False,
    now: datetime | None = None,
    sla_days_by_severity: dict[str, int] | None = None,
) -> RiskAssessment:
    """Calcule un score de risque v2 déterministe (0..100) avec facteurs détaillés."""
    sev = (severity or "info").lower()
    base = _SEVERITY_BASE.get(sev, 10.0)
    cvss_bonus = min(10.0, max(0.0, float(cvss_score))) if cvss_score is not None else 0.0
    epss_bonus = round(min(1.0, max(0.0, float(epss_score))) * 20.0, 2) if epss_score is not None else 0.0
    kev_bonus = 20.0 if in_kev else 0.0
    crit_bonus = _ASSET_CRITICALITY_BONUS.get((asset_criticality or "medium").lower(), 0.0)
    exp_bonus = _EXPOSURE_BONUS.get((exposure or "internal").lower(), 0.0)
    auth_adj = -6.0 if auth_required else 0.0
    data_bonus = 6.0 if sensitive_data else 0.0

    raw = base + cvss_bonus + epss_bonus + kev_bonus + crit_bonus + exp_bonus + auth_adj + data_bonus
    if in_kev:
        raw = max(raw, 80.0)
    score = round(max(0.0, min(100.0, raw)), 1)

    factors: dict[str, float | str | bool | None] = {
        "severity": sev,
        "severity_base": base,
        "cvss_score": cvss_score,
        "cvss_bonus": cvss_bonus,
        "epss_score": epss_score,
        "epss_bonus": epss_bonus,
        "in_kev": in_kev,
        "kev_bonus": kev_bonus,
        "asset_criticality": (asset_criticality or "medium").lower(),
        "asset_criticality_bonus": crit_bonus,
        "exposure": (exposure or "internal").lower(),
        "exposure_bonus": exp_bonus,
        "auth_required": auth_required,
        "auth_adjustment": auth_adj,
        "sensitive_data": sensitive_data,
        "sensitive_data_bonus": data_bonus,
    }

    sla = None
    if created_at is not None:
        sla = compute_sla_status(
            severity=sev,
            created_at=created_at,
            is_closed=is_closed,
            now=now,
            sla_days_by_severity=sla_days_by_severity,
        )

    return RiskAssessment(
        risk_score=score,
        risk_band=_band_for_score(score),
        risk_model_version=RISK_MODEL_VERSION,
        risk_factors=factors,
        sla=sla,
    )
