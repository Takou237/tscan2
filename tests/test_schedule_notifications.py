"""Tests pour LOT-12 — Planification et notifications."""

from __future__ import annotations

import json
import threading
from datetime import UTC, datetime, timedelta

import httpx

from tscan_core.db import get_engine, get_session, init_db
from tscan_core.models import NotificationDelivery
from tscan_core.notifications import (
    create_notification_rule,
    enqueue_event_notifications,
    flush_notification_queue,
)
from tscan_core.scan.scheduler import (
    create_schedule,
    run_daemon,
    run_due_schedules,
)


def test_lot12_webhook_slack_teams_and_dedup() -> None:
    eng = get_engine(":memory:")
    init_db(eng)
    sent_payloads: list[dict] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        sent_payloads.append(json.loads(request.content.decode("utf-8")))
        return httpx.Response(200, text="ok")

    transport = httpx.MockTransport(_handler)
    with get_session(eng) as session:
        create_notification_rule(
            session,
            name="slack-high",
            event="new_findings",
            channel_type="slack",
            config={"url": "https://hooks.slack.test/services/123"},
            min_severity="high",
        )
        findings = [
            {"fingerprint": "fp-1", "title": "XSS", "severity": "high"},
            {"fingerprint": "fp-2", "title": "Info", "severity": "info"},
        ]
        # Premier envoi : seul high passe ; le second appel déduplique fp-1.
        assert enqueue_event_notifications(session, event="new_findings", target="http://a.test/", findings=findings) == 1
        assert enqueue_event_notifications(session, event="new_findings", target="http://a.test/", findings=findings) == 0

        res = flush_notification_queue(session, transport=transport)
        assert res == {"sent": 1, "failed": 0, "deferred": 0}
        assert len(sent_payloads) == 1
        assert "text" in sent_payloads[0]


def test_lot12_smtp_simulated_and_backoff_retry(monkeypatch) -> None:
    eng = get_engine(":memory:")
    init_db(eng)
    monkeypatch.setenv("TSCAN_SMTP_PASS", "s3cr3t")

    sent_messages: list = []

    class _FakeSmtp:
        should_fail = True

        def __init__(self, host, port, timeout=10.0) -> None:
            self.host = host
            self.port = port

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def starttls(self) -> None:
            pass

        def login(self, user, password) -> None:
            assert password == "s3cr3t"

        def send_message(self, msg) -> None:
            if _FakeSmtp.should_fail:
                raise OSError("SMTP temporary failure")
            sent_messages.append(msg)

    with get_session(eng) as session:
        create_notification_rule(
            session,
            name="mail",
            event="new_findings",
            channel_type="smtp",
            config={
                "host": "smtp.local",
                "port": 587,
                "sender": "tscan@local",
                "recipient": "soc@local",
                "username": "tscan",
                "password_ref": "env:TSCAN_SMTP_PASS",
            },
            min_severity="medium",
        )
        enqueue_event_notifications(
            session,
            event="new_findings",
            target="http://a.test/",
            findings=[{"fingerprint": "fp-smtp", "title": "SQLi", "severity": "critical"}],
        )
        t0 = datetime(2026, 12, 3, 12, 0, tzinfo=UTC)
        r1 = flush_notification_queue(session, now=t0, base_backoff_seconds=30, smtp_factory=_FakeSmtp)
        assert r1 == {"sent": 0, "failed": 0, "deferred": 1}

        # Avant la fin du backoff (30s) -> différé sans nouvel essai.
        r2 = flush_notification_queue(session, now=t0 + timedelta(seconds=10), smtp_factory=_FakeSmtp)
        assert r2 == {"sent": 0, "failed": 0, "deferred": 1}

        # Après backoff -> succès.
        _FakeSmtp.should_fail = False
        r3 = flush_notification_queue(session, now=t0 + timedelta(seconds=45), smtp_factory=_FakeSmtp)
        assert r3 == {"sent": 1, "failed": 0, "deferred": 0}
        assert len(sent_messages) == 1


def test_lot12_offline_queue_and_scheduled_scan_diff(lab_server) -> None:
    eng = get_engine(":memory:")
    init_db(eng)
    delivered: list[dict] = []

    def _ok_webhook(request: httpx.Request) -> httpx.Response:
        delivered.append(json.loads(request.content.decode("utf-8")))
        return httpx.Response(200, text="ok")

    transport = httpx.MockTransport(_ok_webhook)
    with get_session(eng) as session:
        create_notification_rule(
            session,
            name="wh",
            event="new_findings",
            channel_type="webhook",
            config={"url": "https://hooks.local/notify"},
            min_severity="info",
        )
        t0 = datetime(2026, 12, 3, 10, 0, tzinfo=UTC)
        create_schedule(
            session,
            target=lab_server.base_url + "/",
            frequency="hourly",
            allowed_tests=["headers", "header-notset", "security-headers"],
            next_run_at=t0,
        )

        # Premier scan en mode hors-ligne : les notifications restent en file.
        res1 = run_due_schedules(session, now=t0, offline=True, transport=transport)
        assert len(res1) == 1
        assert res1[0]["status"] == "completed"
        assert res1[0]["new_findings"] > 0
        assert len(delivered) == 0
        assert session.query(NotificationDelivery).filter_by(status="pending").count() > 0

        # Flush ultérieur quand le réseau revient.
        flushed = flush_notification_queue(session, transport=transport)
        assert flushed["sent"] > 0
        assert len(delivered) == flushed["sent"]

        # Deuxième exécution à t0 + 2h : aucune nouveauté -> 0 nouvelle alerte envoyée.
        delivered.clear()
        res2 = run_due_schedules(session, now=t0 + timedelta(hours=2), transport=transport)
        assert len(res2) == 1
        assert res2[0]["new_findings"] == 0
        assert len(delivered) == 0


def test_lot12_daemon_clean_stop() -> None:
    eng = get_engine(":memory:")
    init_db(eng)
    stop = threading.Event()
    cycles = run_daemon(lambda: get_session(eng), poll_interval=0.01, max_iterations=1, stop_event=stop, offline=True)
    assert cycles == 1
