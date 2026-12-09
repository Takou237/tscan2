"""Générateur de rapport de sécurité (RF-27, RF-28, RF-29).

Assemble un rapport structuré à partir des résultats en base : un résumé
exécutif (compteurs par gravité et par statut, par cible) et des détails
techniques (par résultat : titre, gravité, statut, score, emplacement,
description, explication du score, preuves, historique de statut).

Les recommandations (RF-28) sont issues de la règle YAML liée à chaque
résultat (`recommendation` et `references` du fichier de règle), complétées
par les références CWE de la table `knowledge/cwe_reference.yaml`, avec le
lien MITRE associé : chaque recommandation renvoie ainsi vers une source
vérifiable en ligne.

L'export proprement dit (HTML, Markdown) vit dans `render_html.py` et
`render_markdown.py` : le générateur produit un objet `Report` neutre,
indépendant du format de sortie (RF-29).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime

from sqlalchemy.orm import Session

from tscan_core.knowledge_base import apply_whitelist, load_cwe_reference
from tscan_core.models import Finding, FindingStatus
from tscan_core.models import Scan as _Scan
from tscan_core.rule_engine import load_rules
from tscan_core.rule_engine.schema import RuleDefinition

# Ordre d'affichage des gravités dans le rapport, de la plus critique à la
# plus informative.
SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]

# Ordre d'affichage des statuts dans le résumé exécutif.
STATUS_ORDER = [
    FindingStatus.CONFIRMED,
    FindingStatus.PROBABLE,
    FindingStatus.POTENTIAL_FALSE_POSITIVE,
    FindingStatus.FALSE_POSITIVE,
    FindingStatus.UNVALIDATED,
]

SEVERITY_LABEL = {
    "critical": "Critique",
    "high": "Élevée",
    "medium": "Moyenne",
    "low": "Faible",
    "info": "Information",
    "other": "Autre",
}

STATUS_LABEL = {
    FindingStatus.CONFIRMED.value: "Confirmé",
    FindingStatus.PROBABLE.value: "Probable",
    FindingStatus.POTENTIAL_FALSE_POSITIVE.value: "Potentiel faux positif",
    FindingStatus.FALSE_POSITIVE.value: "Faux positif",
    FindingStatus.UNVALIDATED.value: "Non validé",
}

CWE_LINK_TEMPLATE = "https://cwe.mitre.org/data/definitions/{cwe_id}.html"


@dataclass
class ReportFinding:
    """Détail technique d'un résultat, prêt à être affiché dans un rapport."""

    id: int
    title: str
    description: str | None
    severity: str
    status: FindingStatus
    confidence_score: float | None
    category: str
    matched_at: str | None
    external_id: str | None
    scan_source: str
    scan_started_at: str
    score_explanation: list[str]
    evidences: list[str]
    status_history: list[str]
    recommendation: str
    references: list[str]
    cwe_ids: list[str]
    cwe_links: list[str]
    rule_id: str | None = None
    risk_score: float | None = None
    epss_score: float | None = None
    epss_percentile: float | None = None
    epss_date: str | None = None
    in_kev: bool = False
    cve_ids: list[str] = field(default_factory=list)
    corroborated_sources: list[str] = field(default_factory=list)
    risk_band: str | None = None
    risk_model_version: str | None = None
    risk_factors: dict = field(default_factory=dict)
    sla_status: str | None = None
    sla_due_at: str | None = None
    corroboration_status: str | None = None
    review_priority: str | None = None


@dataclass
class ReportCveContext:
    """Contexte CVE d'un résultat de composant vulnérable, le cas échéant."""

    cve_id: str
    description: str | None
    cvss_severity: str | None


@dataclass
class ReportTarget:
    """Section d'un rapport : tout ce qui concerne une cible donnée."""

    target: str
    findings: list[ReportFinding] = field(default_factory=list)
    severity_counts: dict[str, int] = field(default_factory=dict)
    status_counts: dict[str, int] = field(default_factory=dict)
    # Bilan anti-faux positifs du dernier scan actif de la cible (P5) :
    # preuves d'exécution du contrôle négatif (sentinelle anti soft-404) et
    # des verdicts différentiels (P1/P2). Vide si aucun scan actif.
    anti_fp: dict = field(default_factory=dict)
    # Évolution depuis le scan précédent de la cible (LOT-03), si >= 2 scans.
    diff_summary: dict | None = None


@dataclass
class Report:
    """Rapport complet : en-tête, résumé exécutif global et sections par cible."""

    generated_at: str
    targets: list[ReportTarget]
    total_findings: int
    overall_severity_counts: dict[str, int] = field(default_factory=dict)
    overall_status_counts: dict[str, int] = field(default_factory=dict)
    fp_stats: list[dict] = field(default_factory=list)
    lang: str = "fr"
    has_unsafe_scans: bool = False


def _severity_bucket(severity: str) -> str:
    return severity if severity in SEVERITY_ORDER else "other"


def _status_bucket(status: FindingStatus) -> str:
    return status.value


def _counters(findings: list[ReportFinding]) -> tuple[dict[str, int], dict[str, int]]:
    severity_counts: dict[str, int] = {s: 0 for s in SEVERITY_ORDER}
    severity_counts["other"] = 0
    status_counts: dict[str, int] = {s.value: 0 for s in STATUS_ORDER}
    excluded_from_risk = {
        FindingStatus.FALSE_POSITIVE,
        FindingStatus.POTENTIAL_FALSE_POSITIVE,
    }
    for finding in findings:
        if finding.status not in excluded_from_risk:
            severity_counts[_severity_bucket(finding.severity)] += 1
        status_counts[_status_bucket(finding.status)] += 1
    return severity_counts, status_counts


def _rule_map() -> dict[str, RuleDefinition]:
    """Indexe les règles chargées par identifiant.

    Un échec de chargement des règles n'empêche pas la génération du rapport :
    les résultats restent présentés, simplement sans recommandation associée.
    """
    try:
        return {rule.id: rule for rule in load_rules()}
    except Exception:  # noqa: BLE001 - tout échec de chargement doit rester silencieux ici
        return {}


def generate_report(
    session: Session,
    target: str | None = None,
    statuses: set[FindingStatus] | None = None,
    lang: str | None = None,
) -> Report:
    """Construit un `Report` à partir des résultats en base.

    `target` limite le rapport à une cible ; `statuses` (si fourni) restreint
    aux statuts demandés. Les résultats sont triés par gravité (critique en
    premier) puis par emplacement.
    """
    query = session.query(Finding).order_by(Finding.id)
    if target is not None:
        query = query.join(Finding.scan).filter(_Scan.target == target)
    findings = query.all()
    if statuses is not None:
        findings = [f for f in findings if f.status in statuses]

    # Whitelist non destructive (knowledge/finding_whitelist.yaml) : le bruit
    # déclaré est écarté du rapport, les constats restent intacts en base.
    findings = apply_whitelist(findings)

    # Déduplication légère non-destructive (par cible/catégorie/titre/emplacement)
    deduped: list[Finding] = []
    seen: set[tuple] = set()
    for finding in findings:
        finding_target = finding.scan.target if finding.scan else ""
        title_clean = (finding.title or "").strip().lower()
        mat = (finding.matched_at or "").strip().lower()
        key = (finding_target, finding.category, title_clean, mat)
        if key not in seen:
            seen.add(key)
            deduped.append(finding)
        # si déjà vu: ignorer doublon (garder premier) - non-destructif
    findings = deduped

    rules = _rule_map()
    cwe_by_category = _cwe_index()

    findings_by_target: dict[str, list[Finding]] = {}
    for finding in findings:
        findings_by_target.setdefault(finding.scan.target, []).append(finding)

    report_targets: list[ReportTarget] = []
    for target_name in sorted(findings_by_target):
        raw = findings_by_target[target_name]
        raw.sort(key=lambda f: SEVERITY_ORDER.index(_severity_bucket(f.severity)))
        report_findings = [
            _to_report_finding(f, rules, cwe_by_category, session=session) for f in raw
        ]
        report_findings.sort(
            key=lambda rf: (
                SEVERITY_ORDER.index(_severity_bucket(rf.severity)),
                -(rf.risk_score or 0.0),
            )
        )
        severity_counts, status_counts = _counters(report_findings)
        report_targets.append(
            ReportTarget(
                target=target_name,
                findings=report_findings,
                severity_counts=severity_counts,
                status_counts=status_counts,
                anti_fp=_last_scan_anti_fp(session, target_name),
                diff_summary=_last_scan_diff_summary(session, target_name),
            )
        )

    all_findings = [rf for rt in report_targets for rf in rt.findings]
    overall_severity, overall_status = _counters(all_findings)

    from tscan_core.history.stats import compute_fp_stats

    stats_res = compute_fp_stats(session, by="rule", include_wilson=True)
    fp_stats = [
        {
            "key": row.key,
            "reviewed_count": row.reviewed,
            "confirmed_count": row.confirmed,
            "false_positive_count": row.false_positive,
            "potential_fp_count": row.potential_false_positive,
            "fp_rate": row.fp_rate,
            "wilson_low": row.wilson_low,
            "wilson_high": row.wilson_high,
        }
        for row in stats_res.rows
    ]

    from tscan_core.i18n import get_language

    has_unsafe = any(
        (f.scan is not None and not getattr(f.scan, "safe_mode", True))
        for f in findings
    )
    if not has_unsafe:
        scan_q = session.query(_Scan).filter(_Scan.safe_mode.is_(False))
        if target is not None:
            scan_q = scan_q.filter(_Scan.target == target)
        has_unsafe = scan_q.first() is not None

    return Report(
        generated_at=datetime.now(UTC).isoformat(timespec="seconds"),
        targets=report_targets,
        total_findings=len(all_findings),
        overall_severity_counts=overall_severity,
        overall_status_counts=overall_status,
        fp_stats=fp_stats,
        lang=(lang or get_language()).lower(),
        has_unsafe_scans=has_unsafe,
    )


def _last_scan_anti_fp(session: Session, target: str) -> dict:
    """Bilan anti-faux positifs (P5) du dernier scan actif d'une cible.

    Lit ``recon_json`` du scan : ``sentinelle_meta`` (contrôle négatif
    exécuté) et ``anti_fp`` (sondes écartées, verdicts différentiels). Un
    problème de lecture (ancien scan, JSON incomplet) laisse un dict vide :
    le rapport se contente de ne pas afficher la section.
    """
    import json

    scan = (
        session.query(_Scan)
        .filter(_Scan.target == target, _Scan.source == "tscan_engine")
        .order_by(_Scan.started_at.desc(), _Scan.id.desc())
        .first()
    )
    if scan is None or not scan.recon_json:
        return {}
    try:
        data = json.loads(scan.recon_json)
    except json.JSONDecodeError:
        return {}
    if not isinstance(data, dict):
        return {}
    result: dict = {}
    meta = data.get("sentinelle_meta")
    if isinstance(meta, dict) and meta.get("url"):
        result["sentinelle"] = {
            "url": meta.get("url"),
            "status_code": meta.get("status_code"),
        }
    anti_fp = data.get("anti_fp")
    if isinstance(anti_fp, dict) and anti_fp:
        result["anti_fp"] = anti_fp
    return result


def _last_scan_diff_summary(session: Session, target: str) -> dict | None:
    """Résumé d'évolution entre les deux derniers scans d'une cible (LOT-03)."""
    from tscan_core.history.diff import compute_target_diff

    try:
        diff = compute_target_diff(session, target, last=2)
    except ValueError:
        return None
    return {
        "scan_a_id": diff.scan_a_id,
        "scan_b_id": diff.scan_b_id,
        "has_changes": diff.has_changes,
        "counts": diff.counts,
    }


def _cwe_index() -> dict[str, list[tuple[str, str]]]:
    """Index CWE par catégorie Tscan : `{catégorie: [(CWE-xx, lien MITRE)]}`."""
    cwes = load_cwe_reference()
    index: dict[str, list[tuple[str, str]]] = {}
    for entry in cwes.values():
        link = CWE_LINK_TEMPLATE.format(cwe_id=entry.id)
        index.setdefault(entry.category, []).append((entry.id, link))
    return index


def _extract_cves_from_finding(finding: Finding) -> list[str]:
    import re

    pattern = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
    found: list[str] = []
    seen: set[str] = set()
    for text in (finding.external_id, finding.title, finding.description):
        if not text:
            continue
        for match in pattern.findall(text):
            norm = match.upper()
            if norm not in seen:
                seen.add(norm)
                found.append(norm)
    return found


def _lookup_cached_risk_context(
    session: Session | None,
    finding: Finding,
):
    """Lit EPSS/KEV/CVSS exclusivement depuis le cache local et calcule le risque v2 (LOT-04/LOT-16)."""
    from tscan_core.knowledge_base.update_manager import check_kev, get_epss_cached
    from tscan_core.models import CachedCve, Target
    from tscan_core.risk import compute_risk_v2

    cve_ids = _extract_cves_from_finding(finding)
    best_epss: float | None = None
    best_pct: float | None = None
    epss_date: str | None = None
    in_kev = False
    best_cvss: float | None = None

    if session is not None and cve_ids:
        for cve in cve_ids:
            if check_kev(session, cve) is not None:
                in_kev = True
            epss_row = get_epss_cached(session, cve)
            if epss_row is not None and epss_row.epss_score is not None:
                if best_epss is None or epss_row.epss_score > best_epss:
                    best_epss = epss_row.epss_score
                    best_pct = epss_row.percentile
                    epss_date = epss_row.score_date or (
                        epss_row.fetched_at.date().isoformat() if epss_row.fetched_at else None
                    )
            cve_row = session.query(CachedCve).filter_by(cve_id=cve).first()
            if cve_row is not None and cve_row.cvss_score is not None:
                if best_cvss is None or cve_row.cvss_score > best_cvss:
                    best_cvss = cve_row.cvss_score

    asset_criticality = "medium"
    if session is not None and finding.scan is not None and getattr(finding.scan, "target_id", None):
        tgt = session.get(Target, finding.scan.target_id)
        if tgt is not None:
            asset_criticality = tgt.criticality
    auth_required = bool(finding.scan is not None and getattr(finding.scan, "auth_profile_id", None))

    is_closed = finding.status in {
        FindingStatus.FALSE_POSITIVE,
        FindingStatus.POTENTIAL_FALSE_POSITIVE,
    }
    assessment = compute_risk_v2(
        severity=finding.severity,
        cvss_score=best_cvss,
        epss_score=best_epss,
        in_kev=in_kev,
        asset_criticality=asset_criticality,
        auth_required=auth_required,
        created_at=finding.created_at,
        is_closed=is_closed,
    )
    if is_closed:
        from tscan_core.risk.model import RiskAssessment

        assessment = RiskAssessment(
            risk_score=0.0,
            risk_band="info",
            risk_model_version=assessment.risk_model_version,
            risk_factors=assessment.risk_factors,
            sla=assessment.sla,
        )
    return cve_ids, best_epss, best_pct, epss_date, in_kev, assessment


def _to_report_finding(
    finding: Finding,
    rules: dict[str, RuleDefinition],
    cwe_by_category: dict[str, list[tuple[str, str]]],
    session: Session | None = None,
) -> ReportFinding:
    rule = rules.get(finding.rule_id) if finding.rule_id else None
    if rule is None and finding.category:
        for candidate in rules.values():
            if candidate.category == finding.category:
                rule = candidate
                break

    recommendation = (rule.recommendation if rule else "").strip()
    references = list(rule.references) if rule else []
    cwe_ids = [cwe_id for cwe_id, _link in cwe_by_category.get(finding.category, [])]
    cwe_links = [link for _cwe_id, link in cwe_by_category.get(finding.category, [])]

    score_explanation: list[str] = []
    if finding.score_explanation:
        import json

        try:
            score_explanation = json.loads(finding.score_explanation)
        except json.JSONDecodeError:
            score_explanation = [finding.score_explanation]

    evidences = [e.content_text for e in finding.evidences if e.content_text] or [
        e.content_path for e in finding.evidences if e.content_path
    ]

    history = [
        f"{entry.old_status.value if entry.old_status else '(aucun)'} -> "
        f"{entry.new_status.value} ({entry.changed_by})"
        for entry in finding.status_history
    ]

    cve_ids, best_epss, best_pct, epss_date, in_kev, assessment = _lookup_cached_risk_context(
        session, finding
    )
    corroborated_sources: list[str] = []
    if getattr(finding, "corroborated_sources_json", None):
        try:
            parsed_sources = json.loads(finding.corroborated_sources_json)
            if isinstance(parsed_sources, list):
                corroborated_sources = [str(s) for s in parsed_sources]
        except json.JSONDecodeError:
            corroborated_sources = []

    return ReportFinding(
        id=finding.id,
        title=finding.title,
        description=finding.description,
        severity=finding.severity,
        status=finding.status,
        confidence_score=finding.confidence_score,
        category=finding.category,
        matched_at=finding.matched_at,
        external_id=finding.external_id,
        scan_source=finding.scan.source,
        scan_started_at=(finding.scan.started_at.isoformat() if finding.scan.started_at else ""),
        score_explanation=score_explanation,
        evidences=evidences,
        status_history=history,
        recommendation=recommendation,
        references=references,
        cwe_ids=cwe_ids,
        cwe_links=cwe_links,
        rule_id=finding.rule_id or (rule.id if rule else None),
        risk_score=assessment.risk_score,
        epss_score=best_epss,
        epss_percentile=best_pct,
        epss_date=epss_date,
        in_kev=in_kev,
        cve_ids=cve_ids,
        corroborated_sources=corroborated_sources,
        risk_band=assessment.risk_band,
        risk_model_version=assessment.risk_model_version,
        risk_factors=assessment.risk_factors,
        sla_status=assessment.sla.status if assessment.sla else None,
        sla_due_at=assessment.sla.due_at.date().isoformat() if assessment.sla else None,
        corroboration_status=finding.corroboration_status,
        review_priority=finding.review_priority,
    )


SUPPORTED_REPORT_FORMATS = ("html", "markdown", "pdf", "sarif")


def render_report(report: Report, fmt: str) -> str | bytes:
    """Sélecteur unique de rendu de rapport selon le format demandé."""
    normalized = (fmt or "html").strip().lower()
    if normalized == "html":
        from tscan_core.reporting.render_html import render_html

        return render_html(report)
    if normalized == "markdown":
        from tscan_core.reporting.render_markdown import render_markdown

        return render_markdown(report)
    if normalized == "pdf":
        from tscan_core.reporting.render_pdf import render_pdf

        return render_pdf(report)
    if normalized == "sarif":
        from tscan_core.reporting.sarif import render_sarif

        return render_sarif(report)
    raise ValueError(
        f"Format de rapport inconnu : {fmt!r} (attendu : {', '.join(SUPPORTED_REPORT_FORMATS)})."
    )