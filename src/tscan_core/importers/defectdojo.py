"""Parseur d'import et client API optionnel pour DefectDojo (LOT-15)."""

from __future__ import annotations

import json
from pathlib import Path

import httpx

from tscan_core.importers.common import ParsedFinding, normalize_category, normalize_severity
from tscan_core.scan.auth import resolve_secret_ref


class DefectDojoParseError(ValueError):
    """Levée lorsque le payload DefectDojo est invalide ou inexploitable."""


def parse_defectdojo_payload(data: object) -> list[ParsedFinding]:
    """Convertit un objet JSON DefectDojo (liste ou ``{'results': [...]}``) en ``ParsedFinding``."""
    if isinstance(data, dict) and isinstance(data.get("results"), list):
        items = data["results"]
    elif isinstance(data, list):
        items = data
    else:
        raise DefectDojoParseError("Payload DefectDojo invalide : liste ou dict {'results': [...]} attendu.")

    findings: list[ParsedFinding] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        title = str(item.get("title") or "Alerte DefectDojo").strip()
        severity = normalize_severity(str(item.get("severity") or "info"))
        description = item.get("description")
        matched_at = item.get("url")
        if not matched_at and isinstance(item.get("endpoints"), list) and item["endpoints"]:
            first_ep = item["endpoints"][0]
            matched_at = str(first_ep) if isinstance(first_ep, (str, int)) else None
        external_id = item.get("cve") or (str(item["id"]) if item.get("id") is not None else None)
        findings.append(
            ParsedFinding(
                title=title,
                category=normalize_category(f"{title} {description or ''}"),
                severity=severity,
                description=str(description) if description else None,
                external_id=str(external_id) if external_id else None,
                matched_at=str(matched_at) if matched_at else None,
                raw_result=json.dumps(item, ensure_ascii=False),
            )
        )
    return findings


def parse_defectdojo_json(file_path: str | Path) -> list[ParsedFinding]:
    """Lit un fichier JSON exporté depuis DefectDojo."""
    path = Path(file_path)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError, OSError) as exc:
        raise DefectDojoParseError(f"JSON DefectDojo invalide ({file_path}) : {exc}") from exc
    return parse_defectdojo_payload(data)


def fetch_defectdojo_findings(
    base_url: str,
    api_token_ref: str,
    *,
    engagement_id: int | None = None,
    transport=None,
    timeout: float = 15.0,
) -> list[ParsedFinding]:
    """Récupère explicitement les constats via l'API REST DefectDojo (jamais hors-ligne)."""
    token = resolve_secret_ref(api_token_ref)
    url = f"{base_url.rstrip('/')}/api/v2/findings/"
    params = {"engagement": engagement_id} if engagement_id is not None else None
    kwargs: dict = {"timeout": timeout}
    if transport is not None:
        kwargs["transport"] = transport
    try:
        with httpx.Client(**kwargs) as client:
            resp = client.get(url, headers={"Authorization": f"Token {token}"}, params=params)
            if resp.status_code >= 400:
                raise DefectDojoParseError(f"Erreur API DefectDojo HTTP {resp.status_code}")
            return parse_defectdojo_payload(resp.json())
    except httpx.HTTPError as exc:
        raise DefectDojoParseError(f"Échec réseau API DefectDojo : {exc}") from exc
