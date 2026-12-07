"""Client EPSS (Exploit Prediction Scoring System, FIRST.org) — LOT-04.

Garde-fous d'intégrité (ES-11) : taille maximale du flux, validation du format
CVE, bornes [0.0, 1.0] sur `epss` et `percentile`, parsing tolérant.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass

import httpx

EPSS_API_URL = "https://api.first.org/data/v1/epss"
MAX_EPSS_BYTES = 10 * 1024 * 1024
EPSS_BATCH_SIZE = 100
CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)

_SEVERITY_RISK_BASE = {
    "critical": 70.0,
    "high": 55.0,
    "medium": 35.0,
    "low": 15.0,
    "info": 5.0,
}


class EpssClientError(Exception):
    """Levée en cas de réponse réseau ou de format EPSS invalide."""


@dataclass(frozen=True)
class EpssRecord:
    """Entrée EPSS normalisée pour une CVE."""

    cve_id: str
    epss_score: float
    percentile: float
    score_date: str | None = None


def normalize_cve_id(cve_id: str) -> str | None:
    """Valide et normalise un identifiant CVE en majuscules, ou retourne None."""
    cleaned = (cve_id or "").strip().upper()
    if not CVE_ID_RE.match(cleaned):
        return None
    return cleaned


def _parse_unit_float(value: object, field_name: str) -> float:
    try:
        parsed = float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise EpssClientError(f"Champ EPSS {field_name!r} non numérique : {value!r}") from exc
    if not (0.0 <= parsed <= 1.0):
        raise EpssClientError(
            f"Champ EPSS {field_name!r} hors bornes [0, 1] : {parsed}"
        )
    return parsed


def fetch_epss_scores(
    http_client: httpx.Client,
    cve_ids: Iterable[str],
) -> list[EpssRecord]:
    """Interroge l'API FIRST EPSS par lots pour une liste d'identifiants CVE."""
    normalized: list[str] = []
    seen: set[str] = set()
    for raw in cve_ids:
        cve = normalize_cve_id(raw)
        if cve and cve not in seen:
            seen.add(cve)
            normalized.append(cve)

    if not normalized:
        return []

    records: list[EpssRecord] = []
    for start in range(0, len(normalized), EPSS_BATCH_SIZE):
        batch = normalized[start : start + EPSS_BATCH_SIZE]
        try:
            response = http_client.get(EPSS_API_URL, params={"cve": ",".join(batch)})
            response.raise_for_status()
        except httpx.HTTPError as exc:
            raise EpssClientError(f"Échec de l'interrogation EPSS : {exc}") from exc

        if len(response.content) > MAX_EPSS_BYTES:
            raise EpssClientError(
                f"Réponse EPSS rejetée : taille {len(response.content)} octets > "
                f"limite d'intégrité {MAX_EPSS_BYTES} (ES-11)."
            )

        try:
            payload = response.json()
        except ValueError as exc:
            raise EpssClientError(f"Réponse EPSS non exploitable (JSON invalide) : {exc}") from exc

        if not isinstance(payload, dict) or not isinstance(payload.get("data"), list):
            raise EpssClientError("Réponse EPSS invalide : clé 'data' manquante ou non-liste.")

        for entry in payload["data"]:
            if not isinstance(entry, dict):
                raise EpssClientError("Entrée EPSS mal formée (objet attendu).")
            cve_raw = entry.get("cve", "")
            cve = normalize_cve_id(str(cve_raw))
            if cve is None:
                raise EpssClientError(
                    f"Identifiant CVE invalide dans la réponse EPSS : {cve_raw!r} (ES-11)."
                )
            epss_val = _parse_unit_float(entry.get("epss"), "epss")
            pct_val = _parse_unit_float(entry.get("percentile", 0.0), "percentile")
            date_val = str(entry["date"]) if entry.get("date") else None
            records.append(
                EpssRecord(
                    cve_id=cve,
                    epss_score=epss_val,
                    percentile=pct_val,
                    score_date=date_val,
                )
            )

    return records


def compute_risk_score(
    *,
    severity: str,
    cvss_score: float | None = None,
    epss_score: float | None = None,
    in_kev: bool = False,
) -> float:
    """Calcule un score de priorité métier déterministe (0..100), distinct de `confidence_score`."""
    base = _SEVERITY_RISK_BASE.get((severity or "info").lower(), 15.0)
    cvss_bonus = (max(0.0, min(10.0, float(cvss_score))) / 10.0) * 15.0 if cvss_score is not None else 0.0
    epss_bonus = max(0.0, min(1.0, float(epss_score))) * 20.0 if epss_score is not None else 0.0
    kev_bonus = 25.0 if in_kev else 0.0
    score = base + cvss_bonus + epss_bonus + kev_bonus
    if in_kev:
        score = max(score, 80.0)
    return round(min(100.0, max(0.0, score)), 1)
