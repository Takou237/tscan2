"""Tests de LOT-04 — EPSS et KEV dans l'évaluation du risque."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest
from typer.testing import CliRunner

from tscan_cli.main import app
from tscan_core.db import get_engine, get_session, init_db
from tscan_core.knowledge_base import (
    EpssClientError,
    UpdateManagerError,
    cache,
    compute_risk_score,
    fetch_epss_scores,
    update_epss_for_cves,
)
from tscan_core.knowledge_base.epss_client import MAX_EPSS_BYTES
from tscan_core.models import CachedCve, EpssEntry, Finding, FindingStatus, KevEntry, Scan, ScanType
from tscan_core.reporting import generate_report
from tscan_core.reporting.render_html import render_html
from tscan_core.reporting.render_markdown import render_markdown


def _mock_client(handler) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler))


def test_fetch_epss_scores_success_and_validation_errors() -> None:
    def _ok(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "status": "OK",
                "data": [
                    {
                        "cve": "CVE-2021-44228",
                        "epss": "0.9756",
                        "percentile": "0.9999",
                        "date": "2026-12-01",
                    }
                ],
            },
        )

    with _mock_client(_ok) as client:
        records = fetch_epss_scores(client, ["cve-2021-44228", "INVALID-ID"])
    assert len(records) == 1
    assert records[0].cve_id == "CVE-2021-44228"
    assert records[0].epss_score == pytest.approx(0.9756)
    assert records[0].percentile == pytest.approx(0.9999)
    assert records[0].score_date == "2026-12-01"

    # Réponse malformée
    with _mock_client(lambda r: httpx.Response(200, text="not-json")) as client:
        with pytest.raises(EpssClientError, match="JSON invalide"):
            fetch_epss_scores(client, ["CVE-2021-44228"])

    # Dépassement de taille
    big_body = b"x" * (MAX_EPSS_BYTES + 1)
    with _mock_client(lambda r: httpx.Response(200, content=big_body)) as client:
        with pytest.raises(EpssClientError, match="ES-11"):
            fetch_epss_scores(client, ["CVE-2021-44228"])

    # Score hors bornes [0, 1]
    bad_range = {
        "data": [{"cve": "CVE-2021-44228", "epss": "1.5", "percentile": "0.5"}]
    }
    with _mock_client(lambda r: httpx.Response(200, json=bad_range)) as client:
        with pytest.raises(EpssClientError, match="hors bornes"):
            fetch_epss_scores(client, ["CVE-2021-44228"])

    # Erreur HTTP
    with _mock_client(lambda r: httpx.Response(503, text="down")) as client:
        with pytest.raises(EpssClientError):
            fetch_epss_scores(client, ["CVE-2021-44228"])


def test_epss_cache_sentinel_and_ttl(tmp_path: Path) -> None:
    eng = get_engine(tmp_path / "t.db")
    init_db(eng)
    calls = 0

    def _handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        # Ne renvoie qu'une des deux CVE ; l'autre doit recevoir une sentinelle
        return httpx.Response(
            200,
            json={
                "data": [
                    {
                        "cve": "CVE-2021-44228",
                        "epss": "0.95",
                        "percentile": "0.99",
                        "date": "2026-12-01",
                    }
                ]
            },
        )

    with get_session(eng) as session, _mock_client(_handler) as client:
        updated = update_epss_for_cves(
            session, ["CVE-2021-44228", "CVE-2099-99999"], http_client=client
        )
        assert updated == 1
        assert calls == 1

        # Sentinelle créée pour CVE-2099-99999
        sentinel = cache.get_epss_entry(session, "CVE-2099-99999")
        assert sentinel is not None
        assert sentinel.epss_score is None

        # Deuxième appel dans le TTL : aucun appel réseau supplémentaire
        updated_again = update_epss_for_cves(
            session, ["CVE-2021-44228", "CVE-2099-99999"], http_client=client
        )
        assert updated_again == 0
        assert calls == 1

        # Expiration simulée : re-interrogation
        sentinel.fetched_at = datetime.now(UTC) - timedelta(hours=48)
        session.commit()
        update_epss_for_cves(session, ["CVE-2099-99999"], http_client=client)
        assert calls == 2

    # Traduction d'erreur en UpdateManagerError
    with get_session(eng) as session, _mock_client(lambda r: httpx.Response(500)) as client:
        with pytest.raises(UpdateManagerError):
            update_epss_for_cves(session, ["CVE-2023-0001"], http_client=client, force=True)


def test_risk_score_determinism_and_report_offline(tmp_path: Path, monkeypatch) -> None:
    s1 = compute_risk_score(severity="high", cvss_score=8.5, epss_score=0.90, in_kev=True)
    s2 = compute_risk_score(severity="high", cvss_score=8.5, epss_score=0.90, in_kev=True)
    assert s1 == s2
    assert s1 >= 80.0
    assert compute_risk_score(severity="medium", epss_score=0.0, in_kev=False) < s1

    db_path = tmp_path / "t.db"
    eng = get_engine(db_path)
    init_db(eng)
    with get_session(eng) as session:
        scan = Scan(
            scan_type=ScanType.IMPORT,
            source="nuclei",
            target="https://app.local/",
            authorized=False,
        )
        session.add(scan)
        session.flush()
        f_kev = Finding(
            scan_id=scan.id,
            title="Log4Shell RCE (CVE-2021-44228)",
            category="rce",
            severity="critical",
            status=FindingStatus.PROBABLE,
            confidence_score=0.80,
            external_id="CVE-2021-44228",
            matched_at="https://app.local/",
        )
        f_plain = Finding(
            scan_id=scan.id,
            title="En-tête manquant",
            category="headers",
            severity="critical",
            status=FindingStatus.PROBABLE,
            confidence_score=0.85,
            matched_at="https://app.local/",
        )
        session.add_all([f_kev, f_plain])
        session.add(
            CachedCve(
                query="log4j 2.14.1",
                cve_id="CVE-2021-44228",
                cvss_score=10.0,
                cvss_severity="CRITICAL",
                description="Apache Log4j2 RCE",
            )
        )
        session.add(
            KevEntry(
                cve_id="CVE-2021-44228",
                vulnerability_name="Apache Log4j2 RCE",
                vendor_project="Apache",
            )
        )
        session.add(
            EpssEntry(
                cve_id="CVE-2021-44228",
                epss_score=0.976,
                percentile=0.999,
                score_date="2026-12-01",
            )
        )
        session.commit()

        # Vérifie qu'aucun appel réseau n'est déclenché lors du rapport
        def _forbid_network(*args, **kwargs):
            raise AssertionError("Aucun appel réseau autorisé pendant le rapport (I2/I8) !")

        monkeypatch.setattr(httpx.Client, "get", _forbid_network)

        report = generate_report(session)
        # Le score de confiance de détection reste inchangé par EPSS/KEV
        assert session.get(Finding, f_kev.id).confidence_score == pytest.approx(0.80)

        target_findings = report.targets[0].findings
        assert target_findings[0].id == f_kev.id
        assert target_findings[0].in_kev is True
        assert target_findings[0].epss_score == pytest.approx(0.976)
        assert target_findings[0].risk_score > target_findings[1].risk_score

        md = render_markdown(report)
        assert "[CISA KEV]" in md
        assert "EPSS : 0.976" in md
        html = render_html(report)
        assert "[CISA KEV]" in html
        assert "EPSS 0.976" in html

    # Test CLI lookup-cve --offline avec KEV + EPSS en cache
    monkeypatch.setattr("tscan_cli.main.get_engine", lambda: get_engine(db_path))
    runner = CliRunner()
    res = runner.invoke(app, ["lookup-cve", "log4j 2.14.1", "--offline"])
    assert res.exit_code == 0, res.output
    assert "CVE-2021-44228" in res.output
    assert "[KEV]" in res.output
    assert "EPSS 0.976" in res.output
