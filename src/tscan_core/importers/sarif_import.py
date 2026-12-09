"""Parseur d'import pour les rapports SARIF 2.1.0 (LOT-15)."""

from __future__ import annotations

import json
from pathlib import Path

from tscan_core.importers.common import ParsedFinding, normalize_category, normalize_severity

_SARIF_LEVEL_TO_SEVERITY = {
    "error": "high",
    "warning": "medium",
    "note": "low",
    "none": "info",
}


class SarifParseError(ValueError):
    """Levée lorsque le fichier n'est pas un document SARIF 2.1.0 exploitable."""


def parse_sarif_json(file_path: str | Path) -> list[ParsedFinding]:
    """Convertit un document SARIF 2.1.0 en ``ParsedFinding``."""
    path = Path(file_path)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError, OSError) as exc:
        raise SarifParseError(f"JSON SARIF invalide ({file_path}) : {exc}") from exc

    if not isinstance(data, dict) or not isinstance(data.get("runs"), list):
        raise SarifParseError("Document SARIF invalide : champ 'runs' manquant ou non-liste.")

    findings: list[ParsedFinding] = []
    for run in data["runs"]:
        if not isinstance(run, dict):
            continue
        driver = ((run.get("tool") or {}).get("driver") or {})
        rules_by_id = {
            r.get("id"): r
            for r in (driver.get("rules") or [])
            if isinstance(r, dict) and r.get("id")
        }
        for res in run.get("results") or []:
            if not isinstance(res, dict):
                continue
            rule_id = res.get("ruleId")
            rule = rules_by_id.get(rule_id) or {}
            props = res.get("properties") or {}
            rule_props = rule.get("properties") or {}
            msg_text = ((res.get("message") or {}).get("text") or "").strip()
            short_desc = ((rule.get("shortDescription") or {}).get("text") or "").strip()
            title = short_desc or msg_text or rule_id or "Résultat SARIF"

            raw_sev = props.get("severity") or rule_props.get("severity")
            if raw_sev:
                severity = normalize_severity(str(raw_sev))
            else:
                level = str(res.get("level") or "warning").lower()
                severity = _SARIF_LEVEL_TO_SEVERITY.get(level, "medium")

            matched_at = None
            locs = res.get("locations") or []
            if isinstance(locs, list) and locs and isinstance(locs[0], dict):
                phys = locs[0].get("physicalLocation") or {}
                matched_at = (phys.get("artifactLocation") or {}).get("uri")

            cat_hint = str(props.get("category") or rule_props.get("category") or f"{title} {msg_text}")
            findings.append(
                ParsedFinding(
                    title=title,
                    category=normalize_category(cat_hint),
                    severity=severity,
                    description=msg_text or None,
                    external_id=str(rule_id) if rule_id else None,
                    matched_at=matched_at,
                    raw_result=json.dumps(res, ensure_ascii=False),
                )
            )
    return findings
