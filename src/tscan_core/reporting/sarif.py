"""Export SARIF 2.1.0 du rapport de sécurité (LOT-02).

Produit un document JSON conforme au schéma SARIF 2.1.0 pour l'intégration
dans un SIEM, un tableau de bord de vulnérabilités ou GitHub Code Scanning.
Un ``run`` est produit par cible ; chaque ``Finding`` devient un ``result``
avec son ``ruleId`` issu des règles YAML, sa gravité mappée sur ``level``,
sa localisation URI encodée et ses propriétés d'explicabilité (I4, I9).
"""

from __future__ import annotations

import json
import re
from urllib.parse import quote, urlsplit, urlunsplit

from tscan_core.reporting import Report, ReportFinding, ReportTarget, _rule_map
from tscan_core.rule_engine.schema import RuleDefinition

SARIF_SCHEMA_URL = (
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
)
SARIF_VERSION = "2.1.0"
TSCAN_VERSION = "0.1.0"
TSCAN_INFO_URI = "https://github.com/Takou237/tscan2"

_SEVERITY_TO_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}

_SAFE_RULE_ID_RE = re.compile(r"[^A-Za-z0-9._-]+")


def severity_to_sarif_level(severity: str) -> str:
    """Cartographie gravité Tscan -> niveau SARIF (``error``/``warning``/``note``)."""
    return _SEVERITY_TO_LEVEL.get((severity or "").strip().lower(), "note")


def _encode_uri(raw_uri: str) -> str:
    """Encode proprement les caractères non ASCII et espaces d'une URI web."""
    value = (raw_uri or "").strip()
    if not value:
        return "about:blank"
    parts = urlsplit(value)
    if parts.scheme and parts.netloc:
        path = quote(parts.path, safe="/:@-._~!$&'()*+,;=%")
        query = quote(parts.query, safe="=&/:?@-._~!$'()*+,;%")
        fragment = quote(parts.fragment, safe="/:?@-._~!$&'()*+,;=%")
        return urlunsplit((parts.scheme, parts.netloc, path, query, fragment))
    return quote(value, safe="/:@-._~!$&'()*+,;=%")


def _rule_id_for(finding: ReportFinding) -> str:
    if finding.rule_id:
        return finding.rule_id
    if finding.external_id:
        return finding.external_id
    slug = _SAFE_RULE_ID_RE.sub("-", (finding.category or "other").upper()).strip("-")
    return f"TSCAN-{slug or 'OTHER'}"


def _build_driver_rule(rule_id: str, rule_def: RuleDefinition | None, sample: ReportFinding) -> dict:
    if rule_def is not None:
        short_desc = rule_def.name or rule_id
        full_desc = rule_def.description or short_desc
        level = severity_to_sarif_level(rule_def.severity)
        help_uri = next(
            (ref for ref in rule_def.references if isinstance(ref, str) and ref.startswith(("http://", "https://"))),
            None,
        )
    else:
        short_desc = sample.title or rule_id
        full_desc = sample.description or short_desc
        level = severity_to_sarif_level(sample.severity)
        help_uri = None

    entry: dict = {
        "id": rule_id,
        "name": short_desc,
        "shortDescription": {"text": short_desc},
        "fullDescription": {"text": full_desc},
        "defaultConfiguration": {"level": level},
    }
    if help_uri:
        entry["helpUri"] = help_uri
    return entry


def _build_result(finding: ReportFinding, rule_id: str, rule_index: int) -> dict:
    uri = _encode_uri(finding.matched_at or "")
    message_text = finding.title
    if finding.matched_at:
        message_text = f"{finding.title} ({finding.matched_at})"

    properties: dict = {
        "status": finding.status.value,
        "confidenceScore": finding.confidence_score,
        "riskScore": finding.risk_score,
        "kev": finding.in_kev,
        "category": finding.category,
        "cwe": list(finding.cwe_ids),
        "evidence": list(finding.evidences),
        "sources": [finding.scan_source],
    }
    if finding.epss_score is not None:
        properties["epss"] = {
            "score": finding.epss_score,
            "percentile": finding.epss_percentile,
            "date": finding.epss_date,
        }
    if finding.external_id:
        properties["externalId"] = finding.external_id

    return {
        "ruleId": rule_id,
        "ruleIndex": rule_index,
        "level": severity_to_sarif_level(finding.severity),
        "message": {"text": message_text},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": uri,
                    }
                }
            }
        ],
        "properties": properties,
    }


def _build_run(target: ReportTarget, rules_by_id: dict[str, RuleDefinition]) -> dict:
    driver_rules: list[dict] = []
    rule_index_map: dict[str, int] = {}
    results: list[dict] = []

    for finding in target.findings:
        rid = _rule_id_for(finding)
        if rid not in rule_index_map:
            rule_index_map[rid] = len(driver_rules)
            driver_rules.append(_build_driver_rule(rid, rules_by_id.get(rid), finding))
        results.append(_build_result(finding, rid, rule_index_map[rid]))

    return {
        "tool": {
            "driver": {
                "name": "Tscan",
                "version": TSCAN_VERSION,
                "informationUri": TSCAN_INFO_URI,
                "rules": driver_rules,
            }
        },
        "invocations": [
            {
                "executionSuccessful": True,
                "properties": {
                    "target": target.target,
                    "generatedAt": None,
                },
            }
        ],
        "results": results,
    }


def build_sarif(report: Report) -> dict:
    """Construit la structure Python d'un rapport SARIF 2.1.0."""
    rules_by_id = _rule_map()
    runs = []
    for target in report.targets:
        run = _build_run(target, rules_by_id)
        run["invocations"][0]["properties"]["generatedAt"] = report.generated_at
        runs.append(run)

    return {
        "$schema": SARIF_SCHEMA_URL,
        "version": SARIF_VERSION,
        "runs": runs,
    }


def render_sarif(report: Report) -> str:
    """Sérialise un ``Report`` au format SARIF 2.1.0 (JSON UTF-8)."""
    return json.dumps(build_sarif(report), indent=2, ensure_ascii=False)
