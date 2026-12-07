"""Tests des points de reprise de scan et de reprise après interruption (LOT-26)."""

from __future__ import annotations

import json
import time

import httpx
import pytest

from tscan_core.db import get_engine, get_session, init_db
from tscan_core.models import Scan
from tscan_core.scan.checkpoint import load_checkpoint
from tscan_core.scan.config import ScanConfig, ScanConfigError
from tscan_core.scan.interrupt import ScanInterrupt
from tscan_core.scan.orchestrator import run_recon_scan


def _make_mock_client(request_counter: list[str]) -> httpx.Client:
    def handler(request: httpx.Request) -> httpx.Response:
        request_counter.append(str(request.url))
        if request.url.path in ("", "/"):
            return httpx.Response(
                200,
                text="<html><body><a href='/about'>About</a></body></html>",
                headers={"content-type": "text/html"},
            )
        if request.url.path == "/about":
            return httpx.Response(
                200,
                text="<html><body>About page</body></html>",
                headers={"content-type": "text/html"},
            )
        return httpx.Response(404, text="Not found", headers={"content-type": "text/html"})

    return httpx.Client(transport=httpx.MockTransport(handler))


def test_scan_checkpoint_and_resume_after_interrupt(tmp_path) -> None:
    """Un scan interrompu après le crawl reprend sans re-crawler le site."""
    engine = get_engine(tmp_path / "resume.db")
    init_db(engine)

    cfg = ScanConfig(
        target="http://checkpoint.test",
        authorized=True,
        allowed_tests=frozenset({"headers", "clickjacking", "xss"}),
        crawl_max_depth=1,
        crawl_max_pages=5,
    )

    reqs_run1: list[str] = []
    interrupt = ScanInterrupt()
    events_run1: list[str] = []

    def on_event_run1(ev) -> None:
        events_run1.append(ev.stage)
        # Interrompt dès que le crawl est terminé : recon + crawl sont checkpointés,
        # les étapes checks / active_detections / confirm ne doivent pas encore tourner.
        if ev.stage == "crawl" and "Crawl terminé" in ev.message:
            interrupt.stop()

    with get_session(engine) as session:
        client1 = _make_mock_client(reqs_run1)
        try:
            outcome1 = run_recon_scan(
                session,
                cfg,
                http_client=client1,
                on_event=on_event_run1,
                interrupt=interrupt,
            )
        finally:
            client1.close()

        assert outcome1.interrupted is True
        scan_row = session.get(Scan, outcome1.scan_id)
        assert scan_row is not None
        ckpt1 = load_checkpoint(json.loads(scan_row.recon_json))
        assert "recon" in ckpt1.completed_stages
        assert "crawl" in ckpt1.completed_stages
        assert "done" not in ckpt1.completed_stages
        assert ckpt1.interrupted is True
        assert any("checkpoint.test" in u for u in ckpt1.crawled_urls)

        # Reprise sur le même scan_id : le crawl ne doit pas être relancé
        reqs_run2: list[str] = []
        events_run2: list[str] = []
        client2 = _make_mock_client(reqs_run2)
        t0 = time.monotonic()
        try:
            outcome2 = run_recon_scan(
                session,
                cfg,
                http_client=client2,
                on_event=lambda ev: events_run2.append(f"{ev.stage}:{ev.message}"),
                resume_scan_id=outcome1.scan_id,
            )
        finally:
            client2.close()
        elapsed = time.monotonic() - t0

        assert outcome2.scan_id == outcome1.scan_id
        assert outcome2.interrupted is False
        assert any("Reprise : crawl restauré" in m for m in events_run2)
        ckpt2 = load_checkpoint(json.loads(scan_row.recon_json))
        assert "done" in ckpt2.completed_stages
        assert ckpt2.interrupted is False
        # Budget de performance : la reprise sur cible locale simulée reste < 5 s
        assert elapsed < 5.0


def test_resume_scan_rejects_unknown_or_mismatched_target(tmp_path) -> None:
    """La reprise refuse un scan inexistant ou une cible différente."""
    engine = get_engine(tmp_path / "resume_err.db")
    init_db(engine)

    cfg = ScanConfig(
        target="http://one.test",
        authorized=True,
        allowed_tests=frozenset({"headers"}),
    )
    with get_session(engine) as session:
        with pytest.raises(ScanConfigError):
            run_recon_scan(session, cfg, resume_scan_id=9999)

        client = _make_mock_client([])
        try:
            outcome = run_recon_scan(session, cfg, http_client=client)
        finally:
            client.close()

        other_cfg = ScanConfig(
            target="http://other.test",
            authorized=True,
            allowed_tests=frozenset({"headers"}),
        )
        with pytest.raises(ScanConfigError):
            run_recon_scan(session, other_cfg, resume_scan_id=outcome.scan_id)
