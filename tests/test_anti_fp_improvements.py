"""Tests des 6 améliorations anti-faux-positifs (SPA, sentinelle, SQLi, RF-23, tech_gating, fp_memory)."""

from __future__ import annotations

import json
from types import SimpleNamespace

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from tscan_core.correlation.fp_memory import apply_fp_memory, normalize_target_key
from tscan_core.history.diff import FINGERPRINT_VERSION, compute_finding_fingerprint
from tscan_core.models import Base, Finding, FindingStatus, Scan, ScanType
from tscan_core.recon.client import RootResponse
from tscan_core.scan.checks import _is_generic_response, is_path_exposed, is_spa_shell
from tscan_core.scan.config import ScanConfig
from tscan_core.scan.confirmation import reverify_active_findings
from tscan_core.scan.detections import sentinel, sqli
from tscan_core.scan.tech_gating import apply_technology_gating
from tscan_core.status import correct_status_manually


def _resp(url: str, body: str, status: int = 200) -> RootResponse:
    return RootResponse(
        request_url=url,
        final_url=url,
        status_code=status,
        headers={"content-type": "text/html"},
        body=body,
        body_truncated=False,
    )


def _memory_session():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine)()


# 1. Sentinelle sur SPA
def test_spa_shell_is_not_classified_as_soft404():
    spa_html = (
        '<!doctype html><html><head><title>My SPA</title>'
        '<script type="module" src="/assets/index-1234.js"></script></head>'
        '<body><div id="root"></div></body></html>'
    )
    assert is_spa_shell(spa_html) is True
    calib = _resp("https://spa.local/tscan-calib-abc123", spa_html)
    probe = _resp("https://spa.local/admin", spa_html)
    assert _is_generic_response(probe, calib, "abc123") is False
    assert is_path_exposed(probe, calib, "abc123") is True


# 2. Cache sentinelle isolé par scan (observations)
def test_sentinel_cache_is_isolated_per_observations_dict(monkeypatch):
    sentinel.reset_calibration()
    calls: list[str] = []

    def fake_fetch(client, url, **kwargs):
        calls.append(url)
        return _resp(url, f"<html>404 {url}</html>", status=404)

    monkeypatch.setattr(sentinel, "fetch_url", fake_fetch)
    cfg1 = ScanConfig(target="https://site-a.local", authorized=True)
    cfg2 = ScanConfig(target="https://site-b.local", authorized=True)
    obs1: dict = {}
    obs2: dict = {}

    sentinel.get_calibration(cfg1, object(), obs1)
    sentinel.get_calibration(cfg2, object(), obs2)
    assert len(calls) == 2
    assert obs1["sentinelle_meta"]["url"].startswith("https://site-a.local")
    assert obs2["sentinelle_meta"]["url"].startswith("https://site-b.local")

    # Resetting obs1 must not evict obs2
    sentinel.reset_calibration(obs1)
    sentinel.get_calibration(cfg2, object(), obs2)
    assert len(calls) == 2  # obs2 still cached

    sentinel.get_calibration(cfg1, object(), obs1)
    assert len(calls) == 3  # obs1 re-fetched


# 3. SQLi différentiel double-quote et numérique
def test_sqli_detects_double_quote_and_numeric_contexts(monkeypatch):
    def run_for_behavior(responder):
        sentinel.reset_calibration()
        monkeypatch.setattr(
            sentinel,
            "fetch_url",
            lambda client, url, **kw: _resp(url, "Not Found", status=404),
        )
        monkeypatch.setattr(sqli, "probe_fetch", lambda client, url, obs, on_ev=None: responder(url))
        cfg = ScanConfig(target="https://app.local", authorized=True)
        obs: dict = {}
        return sqli.run(cfg, object(), _resp("https://app.local/", "ok"), obs, pages={"/item": "ok"})

    # Double-quote injection
    def double_quote_app(url: str) -> RootResponse:
        if "%22+--" in url or '%22%20--' in url or "%22+--" in url.replace("%20", "+"):
            return _resp(url, "You have an error in your SQL syntax near '\"'", 500)
        return _resp(url, "Item list", 200)

    res_dq = run_for_behavior(double_quote_app)
    assert len(res_dq) == 1
    assert res_dq[0].probe_info["differential"]["context"] == "double_quote"

    # Numeric injection (1' breaks, 1 succeeds)
    def numeric_app(url: str) -> RootResponse:
        if "q=1%27" in url:
            return _resp(url, "sqlite3.OperationalError: unrecognized token", 500)
        return _resp(url, "Item #1", 200)

    res_num = run_for_behavior(numeric_app)
    assert len(res_num) == 1
    assert res_num[0].probe_info["differential"]["context"] == "numeric"


# 4. Re-vérification différentielle SQLi complète (RF-23)
def test_confirmation_recheck_differential_flags_noise_on_baseline_or_corrected(monkeypatch):
    session = _memory_session()
    scan = Scan(scan_type=ScanType.ACTIVE_SCAN, source="tscan_engine", target="https://app.local", authorized=True)
    session.add(scan)
    session.flush()

    probe_info = {
        "request_url": "https://app.local/search?q=%27+--",
        "method": "GET",
        "signal_type": "body_marker",
        "signal_value": "sql syntax",
        "differential": {
            "baseline_url": "https://app.local/search?q=tscan-baseline",
            "corrected_url": "https://app.local/search?q=%27%27",
        },
    }
    finding = Finding(
        scan_id=scan.id,
        rule_id="RULE-SQLI-001",
        title="SQLi",
        category="sqli",
        severity="high",
        matched_at="https://app.local/search",
        status=FindingStatus.PROBABLE,
        confidence_score=0.70,
        probe_json=json.dumps(probe_info),
    )
    session.add(finding)
    session.commit()

    # If corrected_url now ALSO returns the SQL error, confirmation must flag PFP!
    def fake_fetch(client, url, **kwargs):
        if "q=%27+--" in url:
            return _resp(url, "sql syntax error", 500)
        if "q=%27%27" in url:
            return _resp(url, "sql syntax error", 500)
        return _resp(url, "ok", 200)

    monkeypatch.setattr("tscan_core.scan.confirmation.fetch_url", fake_fetch)
    from datetime import UTC, datetime

    cfg = ScanConfig(target="https://app.local", authorized=True)
    summary = reverify_active_findings(session, scan, cfg, object(), {}, datetime.now(UTC))
    assert summary["potential_false_positives"] == 1
    assert finding.status == FindingStatus.POTENTIAL_FALSE_POSITIVE


# 5. tech_gating étendu
def test_tech_gating_covers_node_java_and_python_stacks():
    session = _memory_session()
    scan = Scan(scan_type=ScanType.ACTIVE_SCAN, source="tscan_engine", target="https://node.local", authorized=True)
    session.add(scan)
    session.flush()

    f_php = Finding(
        scan_id=scan.id,
        title="WordPress wp-config.php",
        category="sensitive_files",
        severity="high",
        matched_at="https://node.local/wp-config.php",
        status=FindingStatus.PROBABLE,
    )
    session.add(f_php)
    session.commit()

    techs = [SimpleNamespace(technology_name="Express"), SimpleNamespace(technology_name="Node.js")]
    flagged = apply_technology_gating(session, scan, techs)
    assert flagged == 1
    assert f_php.status == FindingStatus.POTENTIAL_FALSE_POSITIVE


# 6. Normalisation de target dans fp_memory
def test_fp_memory_shares_history_across_target_url_variants():
    assert normalize_target_key("https://Exemple.COM:443/") == "https://exemple.com"
    assert normalize_target_key("https://exemple.com") == "https://exemple.com"

    session = _memory_session()
    s1 = Scan(scan_type=ScanType.ACTIVE_SCAN, source="tscan_engine", target="https://Exemple.com/", authorized=True)
    s2 = Scan(scan_type=ScanType.ACTIVE_SCAN, source="tscan_engine", target="https://exemple.com", authorized=True)
    session.add_all([s1, s2])
    session.flush()

    f1 = Finding(
        scan_id=s1.id,
        rule_id="RULE-TEST-001",
        title="Test FP",
        category="misconfiguration",
        severity="low",
        matched_at="https://exemple.com/info",
        status=FindingStatus.PROBABLE,
    )
    f2 = Finding(
        scan_id=s2.id,
        rule_id="RULE-TEST-001",
        title="Test FP",
        category="misconfiguration",
        severity="low",
        matched_at="https://exemple.com/info",
        status=FindingStatus.PROBABLE,
    )
    session.add_all([f1, f2])
    session.flush()

    for f in (f1, f2):
        f.fingerprint = compute_finding_fingerprint(f)
        f.fingerprint_version = FINGERPRINT_VERSION

    correct_status_manually(session, f1, FindingStatus.FALSE_POSITIVE, changed_by="analyst", reason="FP confirmé")
    session.commit()

    flagged = apply_fp_memory(session, target="https://exemple.com", scan_id=s2.id)
    assert flagged == 1
    assert f2.status == FindingStatus.POTENTIAL_FALSE_POSITIVE


def test_reverify_caches_get_requests_for_same_url(monkeypatch) -> None:
    """Plusieurs constats sur la même URL ne déclenchent qu'une seule requête GET lors de RF-23."""
    import json
    from datetime import datetime, timezone

    from tscan_core.scan.confirmation import reverify_active_findings

    session = _memory_session()
    scan = Scan(scan_type=ScanType.ACTIVE_SCAN, source="tscan_engine", target="https://exemple.test/", authorized=True)
    session.add(scan)
    session.flush()

    probe_json = json.dumps({
        "request_url": "https://exemple.test/page",
        "signal_type": "missing_header",
        "signal_value": "content-security-policy",
    })
    for idx in range(3):
        f = Finding(
            scan_id=scan.id,
            external_id=f"RULE-HDR-{idx}",
            rule_id="RULE-HDR-001",
            title=f"En-tête manquant #{idx}",
            category="security_misconfiguration",
            severity="low",
            status=FindingStatus.PROBABLE,
            confidence_score=0.60,
            matched_at="https://exemple.test/page",
            probe_json=probe_json,
            fingerprint=f"fp-cache-{idx}",
        )
        session.add(f)
    session.commit()

    calls: list[str] = []

    def fake_fetch(_client, url, **_kwargs):
        calls.append(url)
        return _resp(url, "<html>ok</html>")

    monkeypatch.setattr("tscan_core.scan.confirmation.fetch_url", fake_fetch)

    cfg = ScanConfig(target="https://exemple.test/", authorized=True, max_depth=1)
    stats = reverify_active_findings(session, scan, cfg, object(), {}, datetime.now(timezone.utc))
    assert stats["reproduced"] == 3
    assert len(calls) == 1
