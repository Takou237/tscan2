"""Tests pour LOT-13 : corrélation incluant le scan actif, idempotence et non-régression."""

from __future__ import annotations

import json

from tscan_core.correlation import run_correlation
from tscan_core.correlation.service import MAX_AUTOMATIC_SCORE
from tscan_core.db import get_engine, get_session, init_db
from tscan_core.models import Finding, FindingStatus, Scan, ScanType
from tscan_core.reporting import generate_report
from tscan_core.reporting.render_markdown import render_markdown
from tscan_core.status import correct_status_manually


def test_correlation_merges_zap_and_active_scan_idempotently() -> None:
    eng = get_engine(":memory:")
    init_db(eng)

    with get_session(eng) as session:
        zap_scan = Scan(
            scan_type=ScanType.IMPORT,
            source="zap",
            target="https://demo.local/",
            authorized=False,
        )
        active_scan = Scan(
            scan_type=ScanType.ACTIVE_SCAN,
            source="tscan_engine",
            target="https://demo.local/",
            authorized=True,
        )
        session.add_all([zap_scan, active_scan])
        session.flush()

        f_zap = Finding(
            scan_id=zap_scan.id,
            title="Cross Site Scripting (Reflected)",
            category="xss",
            severity="high",
            status=FindingStatus.UNVALIDATED,
            matched_at="https://demo.local/search?q=1",
        )
        f_engine = Finding(
            scan_id=active_scan.id,
            rule_id="RULE-XSS-001",
            title="XSS réfléchi détecté",
            category="xss",
            severity="high",
            status=FindingStatus.PROBABLE,
            confidence_score=0.80,
            matched_at="https://demo.local/search?q=tscan",
        )
        session.add_all([f_zap, f_engine])
        session.commit()

        # 1re exécution : les deux constats reçoivent les 2 sources ; bonus plafonné à 0.85.
        run_correlation(session, target="https://demo.local/")
        session.refresh(f_zap)
        session.refresh(f_engine)

        assert json.loads(f_zap.corroborated_sources_json or "[]") == ["tscan_engine", "zap"]
        assert json.loads(f_engine.corroborated_sources_json or "[]") == ["tscan_engine", "zap"]
        assert f_engine.confidence_score == MAX_AUTOMATIC_SCORE
        assert f_engine.status == FindingStatus.PROBABLE
        assert f_zap.status == FindingStatus.PROBABLE

        # 2e exécution : idempotence stricte (score, statut, nombre de constats inchangés).
        score_before = f_engine.confidence_score
        expl_before = f_engine.score_explanation
        run_correlation(session, target="https://demo.local/")
        session.refresh(f_engine)
        assert f_engine.confidence_score == score_before
        assert f_engine.score_explanation == expl_before
        assert session.query(Finding).count() == 2

        # Vérifie l'exposition dans le rapport.
        report = generate_report(session, target="https://demo.local/")
        md = render_markdown(report)
        assert "Sources corroborantes : tscan_engine, zap" in md


def test_correlation_preserves_analyst_verdicts_and_merges_by_fingerprint() -> None:
    eng = get_engine(":memory:")
    init_db(eng)

    with get_session(eng) as session:
        s_import = Scan(
            scan_type=ScanType.IMPORT,
            source="nuclei",
            target="https://demo.local/",
            authorized=False,
        )
        s_active = Scan(
            scan_type=ScanType.ACTIVE_SCAN,
            source="tscan_engine",
            target="https://demo.local/",
            authorized=True,
        )
        session.add_all([s_import, s_active])
        session.flush()

        f_confirmed = Finding(
            scan_id=s_active.id,
            rule_id="RULE-SQLI-001",
            title="SQLi confirmée",
            category="sqli",
            severity="critical",
            status=FindingStatus.PROBABLE,
            confidence_score=0.80,
            matched_at="https://demo.local/item",
            fingerprint="fp-sqli-1",
        )
        f_fp = Finding(
            scan_id=s_import.id,
            title="Faux positif manuel",
            category="xss",
            severity="medium",
            status=FindingStatus.PROBABLE,
            matched_at="https://demo.local/static",
        )
        f_nuc = Finding(
            scan_id=s_import.id,
            title="SQL injection",
            category="sqli",
            severity="critical",
            status=FindingStatus.UNVALIDATED,
            matched_at="https://demo.local/other-alias",
            fingerprint="fp-active-2",
        )
        f_act = Finding(
            scan_id=s_active.id,
            rule_id="RULE-SQLI-001",
            title="Injection SQL probable",
            category="sqli",
            severity="critical",
            status=FindingStatus.PROBABLE,
            confidence_score=0.70,
            matched_at="https://demo.local/item2",
            fingerprint="fp-active-2",
        )
        session.add_all([f_confirmed, f_fp, f_nuc, f_act])
        session.flush()

        correct_status_manually(session, f_confirmed, FindingStatus.CONFIRMED, "analyst", reason="Validé")
        correct_status_manually(session, f_fp, FindingStatus.FALSE_POSITIVE, "analyst", reason="FP")
        session.commit()

        run_correlation(session, target="https://demo.local/")
        session.refresh(f_confirmed)
        session.refresh(f_fp)
        session.refresh(f_act)

        assert f_confirmed.status == FindingStatus.CONFIRMED
        assert f_confirmed.confidence_score == 0.95
        assert f_fp.status == FindingStatus.FALSE_POSITIVE
        assert f_fp.confidence_score == 0.0
        # Fusion par empreinte fp-active-2 :
        assert json.loads(f_act.corroborated_sources_json or "[]") == ["tscan_engine", "nuclei"]
        assert f_act.confidence_score == 0.80
