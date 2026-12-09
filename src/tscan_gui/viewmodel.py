"""Logique de présentation de l'interface desktop (S10).

Ce module concentre tout le code « métier » de l'écran : requêtes vers le cœur
Tscan (lecture des résultats, cibles, filtrage) et transformation en structures
simples (dicts) prêtes à être affichées par les widgets Qt.

Le choix clé : ce module ne dépend d'aucun objet Qt. Il est donc testable sans
affichage (pytest), ce qui permet de couvrir la logique des parcours UC1 à UC5
sans dépendre d'un écran — conformément à la philosophie « cœur testé » du
projet. Les widgets de `widgets.py` ne font qu'appeler ces fonctions et
traduire le résultat en éléments d'interface.

Les opérations longues (import, scan) ne font PAS partie de ce module : elles
sont exécutées de façon asynchrone par `workers.py` pour satisfaire la
RNF-03 (interface réactive), et ce module ne contient que des lectures rapides
ou des transformations pures.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field

from sqlalchemy.orm import Session

from tscan_core.db import DEFAULT_DB_PATH, get_engine, get_session, init_db
from tscan_core.history import compute_diff, compute_fp_stats
from tscan_core.knowledge_base import apply_whitelist
from tscan_core.models import Finding, FindingStatus, Scan

# Séverités ordonnées de la plus critique à la plus faible (partagé avec le
# rapport). Permet de trier la liste des résultats.
SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]

# Statuts affichables, dans un ordre lisible pour un filtre.
VALID_STATUSES: tuple[str, ...] = tuple(status.value for status in FindingStatus)

# Libellés français pour l'affichage dans la GUI (partagé avec le rapport).
STATUS_LABEL: dict[str, str] = {
    FindingStatus.UNVALIDATED.value: "Non validé",
    FindingStatus.CONFIRMED.value: "Confirmé",
    FindingStatus.PROBABLE.value: "Probable",
    FindingStatus.POTENTIAL_FALSE_POSITIVE.value: "Potentiel faux positif",
    FindingStatus.FALSE_POSITIVE.value: "Faux positif",
}

# Libellés français des gravités, alignés sur ceux du rapport
# (`tscan_core.reporting.SEVERITY_LABEL`) : la GUI et les rapports emploient
# les mêmes mots (« Élevée » et non « high »), les valeurs brutes restant en
# base et dans les filtres (`FilterState.severity` porte la valeur brute).
SEVERITY_LABEL: dict[str, str] = {
    "critical": "Critique",
    "high": "Élevée",
    "medium": "Moyenne",
    "low": "Faible",
    "info": "Information",
}


def status_label(value: str) -> str:
    """Retourne le libellé français d'un statut pour l'affichage GUI."""
    return STATUS_LABEL.get(value, value)


def severity_label(value: str) -> str:
    """Retourne le libellé français d'une gravité pour l'affichage GUI."""
    return SEVERITY_LABEL.get(value, value)


def severity_rank(value: str) -> int:
    """Rang de tri d'une gravité (0 = la plus critique).

    Sert aux colonnes triables de la table : sans rang numérique, un tri sur
    le libellé remonterait « Information » avant « Critique ».
    """
    try:
        return SEVERITY_ORDER.index(value.lower())
    except ValueError:
        return len(SEVERITY_ORDER)


def status_rank(value: str) -> int:
    """Rang de tri d'un statut (0 = premier de `VALID_STATUSES`)."""
    try:
        return VALID_STATUSES.index(value)
    except ValueError:
        return len(VALID_STATUSES)


@dataclass
class FindingRow:
    """Une ligne de la table principale de résultats."""
    id: int
    severity: str
    status: str
    category: str
    title: str
    target: str
    matched_at: str | None
    score: float | None = None
    # Nombre d'instances de la même vulnérabilité (même cible + titre +
    # catégorie). Toujours ≥ 1 : une ligne regroupe toutes les instances.
    instance_count: int = 1
    corroboration_status: str | None = None
    review_priority: str | None = None


@dataclass
class FindingDetail:
    """Détail complet d'un résultat, pour le panneau de droite."""
    id: int
    title: str
    description: str | None
    severity: str
    status: str
    score: float | None
    category: str
    target: str
    source: str
    matched_at: str | None
    external_id: str | None
    score_explanation: list[str] = field(default_factory=list)
    evidences: list[str] = field(default_factory=list)
    history: list[str] = field(default_factory=list)
    corroboration_status: str | None = None
    review_priority: str | None = None


def open_default_db() -> Session:
    """Ouvre une session sur la base locale de Tscan, en l'initialisant au
    besoin. L'appelant est responsable de fermer la session."""
    engine = get_engine(DEFAULT_DB_PATH)
    init_db(engine)
    return get_session(engine)


def list_targets(session: Session) -> list[str]:
    """Retourne la liste triée des cibles présentes en base."""
    from tscan_core.models import Scan

    targets = {scan.target for scan in session.query(Scan).all()}
    return sorted(targets)

def list_findings(
    session: Session,
    *,
    target: str | None = None,
    status: str | None = None,
    severity: str | None = None,
    query_text: str | None = None,
    priority_review_only: bool = False,
) -> list[FindingRow]:
    """Liste les résultats en base avec filtres optionnels (cible, statut,
    gravité, texte), triés de la gravité la plus critique à la plus faible.

    Une seule ligne est produite par vulnérabilité (même cible + titre +
    catégorie), regroupant toutes ses instances : `instance_count` comptabilise
    les occurrences, `matched_at` conserve celle de la première.

    Ne fait que des lectures rapides : convient à un appel synchrone depuis le
    fil de l'interface (RNF-03).
    """
    q = session.query(Finding)
    if target is not None:
        q = q.join(Finding.scan).filter_by(target=target)
    if status is not None:
        q = q.filter_by(status=FindingStatus(status))
    if severity is not None:
        q = q.filter_by(severity=severity)
    if priority_review_only:
        q = q.filter(Finding.review_priority == "high")

    # Même périmètre d'affichage que la CLI et les rapports : la whitelist est
    # non destructive, elle masque uniquement le bruit déclaré et ne supprime
    # rien de la base.
    findings = apply_whitelist(q.all())

    if query_text:
        lowered = query_text.strip().lower()
        findings = [
            f
            for f in findings
            if lowered in (f.title or "").lower()
            or lowered in (f.category or "").lower()
            or lowered in (f.matched_at or "").lower()
        ]

    def _rank(f: Finding) -> int:
        try:
            return SEVERITY_ORDER.index(f.severity.lower())
        except ValueError:
            return len(SEVERITY_ORDER)

    findings.sort(key=lambda f: (_rank(f), f.id))

    # Regroupement par vulnérabilité : une seule ligne par (cible, titre,
    # catégorie), avec le nombre d'instances de la même vulnérabilité. Les
    # findings étant triés par gravité puis id, le premier occurrence de chaque
    # groupe sert de ligne représentative ; les lignes restent ainsi ordonnées
    # par gravité décroissante.
    groups: dict[tuple[str, str, str], list[Finding]] = {}
    for f in findings:
        key = (f.scan.target if f.scan else "", f.title, f.category)
        groups.setdefault(key, []).append(f)

    rows: list[FindingRow] = []
    for members in groups.values():
        first = members[0]
        rows.append(
            FindingRow(
                id=first.id,
                severity=first.severity,
                status=first.status.value,
                category=first.category,
                title=first.title,
                target=first.scan.target if first.scan else "",
                matched_at=first.matched_at,
                score=first.confidence_score,
                instance_count=len(members),
                corroboration_status=first.corroboration_status,
                review_priority=first.review_priority,
            )
        )
    return rows


def get_finding_detail(session: Session, finding_id: int) -> FindingDetail | None:
    """Construit le détail d'un résultat à partir de ses preuves, de son
    explication de score et de son historique de statut (RF-11, ES-06)."""
    finding = session.get(Finding, finding_id)
    if finding is None:
        return None

    score_explanation: list[str] = []
    if finding.score_explanation:
        try:
            score_explanation = json.loads(finding.score_explanation)
        except json.JSONDecodeError:
            score_explanation = [finding.score_explanation]

    evidences = [(ev.content_text or "") for ev in finding.evidences if ev.content_text]

    history: list[str] = []
    for entry in finding.status_history:
        old = status_label(entry.old_status.value) if entry.old_status else "(aucun)"
        new = status_label(entry.new_status.value)
        by = entry.changed_by
        reason = f" — {entry.reason}" if entry.reason else ""
        history.append(f"{old} → {new} par {by}{reason}")

    return FindingDetail(
        id=finding.id,
        title=finding.title,
        description=finding.description,
        severity=finding.severity,
        status=finding.status.value,
        score=finding.confidence_score,
        category=finding.category,
        target=finding.scan.target if finding.scan else "",
        source=finding.scan.source if finding.scan else "",
        matched_at=finding.matched_at,
        external_id=finding.external_id,
        score_explanation=score_explanation,
        evidences=evidences,
        history=history,
        corroboration_status=finding.corroboration_status,
        review_priority=finding.review_priority,
    )


def list_scans_for_gui(session: Session) -> list[dict]:
    """Retourne les scans triés du plus récent au plus ancien pour la vue Diff (LOT-03)."""
    scans = session.query(Scan).order_by(Scan.id.desc()).all()
    return [
        {
            "id": s.id,
            "target": s.target,
            "source": s.source,
            "started_at": s.started_at.isoformat(timespec="seconds") if s.started_at else "",
            "label": (
                f"#{s.id} — {s.target} ({s.source}, "
                f"{s.started_at.strftime('%Y-%m-%d %H:%M') if s.started_at else 'n/a'})"
            ),
        }
        for s in scans
    ]


def compare_scans_for_gui(session: Session, scan_a_id: int, scan_b_id: int):
    """Compare deux scans en lecture seule pour la GUI (LOT-03)."""
    scan_a = session.get(Scan, scan_a_id)
    scan_b = session.get(Scan, scan_b_id)
    if scan_a is None or scan_b is None:
        raise ValueError("Scan sélectionné introuvable.")
    return compute_diff(scan_a, scan_b)


def get_fp_stats_for_gui(session: Session, by: str = "rule"):
    """Agrège les statistiques de faux positifs en lecture seule pour la GUI (LOT-05)."""
    return compute_fp_stats(session, by=by, include_wilson=True)


def list_sites_summary(session: Session) -> list[dict]:
    """Regroupe les scans et compteurs de constats par cible pour l'arbre « Sites »."""
    scans = session.query(Scan).order_by(Scan.id.desc()).all()
    by_target: dict[str, dict] = {}
    for scan in scans:
        entry = by_target.setdefault(
            scan.target,
            {"target": scan.target, "total_findings": 0, "scans": []},
        )
        count = len(scan.findings)
        entry["total_findings"] += count
        entry["scans"].append(
            {
                "id": scan.id,
                "source": scan.source,
                "scan_type": scan.scan_type.value,
                "finding_count": count,
                "started_at": (
                    scan.started_at.strftime("%Y-%m-%d %H:%M") if scan.started_at else ""
                ),
            }
        )
    return list(by_target.values())


def summarize_findings_counts(rows: list[FindingRow]) -> dict[str, dict[str, int]]:
    """Calcule les compteurs par gravité et par statut pour la barre d'état."""
    sev_counts = {sev: 0 for sev in SEVERITY_ORDER}
    status_counts = {st: 0 for st in VALID_STATUSES}
    for row in rows:
        sev_key = (row.severity or "info").lower()
        if sev_key in sev_counts:
            sev_counts[sev_key] += 1
        st_key = (row.status or "").lower()
        if st_key in status_counts:
            status_counts[st_key] += 1
    return {"severity": sev_counts, "status": status_counts}

