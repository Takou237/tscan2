"""Planification de scans récurrents avec verrou par cible (LOT-12)."""

from __future__ import annotations

import json
import threading
import time
from datetime import UTC, datetime, timedelta

from sqlalchemy.orm import Session

from tscan_core.history.diff import compute_target_diff
from tscan_core.models import Finding, Schedule
from tscan_core.notifications.service import enqueue_event_notifications, flush_notification_queue
from tscan_core.scan.config import ScanConfig
from tscan_core.scan.orchestrator import run_recon_scan

FREQUENCY_MINUTES: dict[str, int] = {
    "hourly": 60,
    "daily": 1440,
    "weekly": 10080,
}

_TARGET_LOCKS: dict[str, threading.Lock] = {}
_LOCKS_GUARD = threading.Lock()


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _as_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)


def _lock_for_target(target: str) -> threading.Lock:
    key = target.strip().lower()
    with _LOCKS_GUARD:
        lock = _TARGET_LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _TARGET_LOCKS[key] = lock
        return lock


def create_schedule(
    session: Session,
    *,
    target: str,
    frequency: str = "daily",
    interval_minutes: int | None = None,
    engagement_id: int | None = None,
    auth_profile_id: int | None = None,
    allowed_tests: list[str] | None = None,
    enabled: bool = True,
    next_run_at: datetime | None = None,
) -> Schedule:
    """Crée une planification de scan."""
    freq = (frequency or "daily").strip().lower()
    minutes = interval_minutes or FREQUENCY_MINUTES.get(freq)
    if minutes is None or minutes <= 0:
        raise ValueError(f"Fréquence invalide : {frequency!r}")
    sched = Schedule(
        target=target,
        engagement_id=engagement_id,
        auth_profile_id=auth_profile_id,
        frequency=freq,
        interval_minutes=minutes,
        test_types_json=json.dumps(allowed_tests) if allowed_tests else None,
        enabled=enabled,
        next_run_at=_as_utc(next_run_at) or _utcnow(),
    )
    session.add(sched)
    session.commit()
    return sched


def list_schedules(session: Session) -> list[Schedule]:
    return session.query(Schedule).order_by(Schedule.id).all()


def remove_schedule(session: Session, schedule_id: int) -> bool:
    sched = session.get(Schedule, schedule_id)
    if sched is None:
        return False
    session.delete(sched)
    session.commit()
    return True


def run_due_schedules(
    session: Session,
    *,
    now: datetime | None = None,
    offline: bool = False,
    http_client=None,
    transport=None,
    smtp_factory=None,
) -> list[dict]:
    """Exécute les planifications échues avec verrou par cible et diff LOT-03."""
    current = _as_utc(now) or _utcnow()
    schedules = session.query(Schedule).filter_by(enabled=True).order_by(Schedule.id).all()
    results: list[dict] = []

    for sched in schedules:
        due = _as_utc(sched.next_run_at) or current
        if due > current:
            continue

        lock = _lock_for_target(sched.target)
        if not lock.acquire(blocking=False):
            results.append({"schedule_id": sched.id, "target": sched.target, "status": "locked"})
            continue

        try:
            allowed_tests = None
            if sched.test_types_json:
                loaded = json.loads(sched.test_types_json)
                if isinstance(loaded, list) and loaded:
                    allowed_tests = frozenset(str(t) for t in loaded)

            cfg_kwargs: dict = {
                "target": sched.target,
                "authorized": True,
                "engagement_id": sched.engagement_id,
                "auth_profile_id": sched.auth_profile_id,
            }
            if allowed_tests is not None:
                cfg_kwargs["allowed_tests"] = allowed_tests

            config = ScanConfig(**cfg_kwargs)
            outcome = run_recon_scan(
                session,
                config,
                http_client=http_client,
                request_delay=0.0,
            )
            sched.last_run_at = current
            sched.next_run_at = current + timedelta(minutes=sched.interval_minutes)
            session.commit()

            # Calcul des nouveautés via diff LOT-03 si >= 2 scans existent pour cette cible.
            new_findings_payload: list[dict] = []
            try:
                diff = compute_target_diff(session, sched.target, last=2)
                for entry in diff.entries:
                    if entry.change in ("new", "reopened") and entry.after is not None:
                        new_findings_payload.append(
                            {
                                "fingerprint": entry.fingerprint,
                                "title": entry.after.title,
                                "severity": entry.after.severity,
                                "category": entry.after.category,
                                "matched_at": entry.after.matched_at,
                            }
                        )
            except ValueError:
                # Premier scan de la cible : tous les constats du scan sont nouveaux.
                scan_findings = session.query(Finding).filter_by(scan_id=outcome.scan_id).all()
                for f in scan_findings:
                    new_findings_payload.append(
                        {
                            "id": f.id,
                            "fingerprint": f.fingerprint,
                            "title": f.title,
                            "severity": f.severity,
                            "category": f.category,
                            "matched_at": f.matched_at,
                        }
                    )

            if new_findings_payload:
                enqueue_event_notifications(
                    session,
                    event="new_findings",
                    target=sched.target,
                    findings=new_findings_payload,
                )
            enqueue_event_notifications(
                session,
                event="scan_finished",
                target=sched.target,
                summary=f"Scan #{outcome.scan_id} terminé sur {sched.target} ({len(new_findings_payload)} nouveauté(s)).",
            )
            delivery_stats = flush_notification_queue(
                session,
                now=current,
                offline=offline,
                transport=transport,
                smtp_factory=smtp_factory,
            )
            results.append(
                {
                    "schedule_id": sched.id,
                    "target": sched.target,
                    "scan_id": outcome.scan_id,
                    "new_findings": len(new_findings_payload),
                    "notifications": delivery_stats,
                    "status": "completed",
                }
            )
        finally:
            lock.release()

    return results


def run_daemon(
    session_factory,
    *,
    poll_interval: float = 60.0,
    max_iterations: int | None = None,
    stop_event: threading.Event | None = None,
    offline: bool = False,
) -> int:
    """Boucle légère de planification pouvant être arrêtée proprement."""
    iterations = 0
    while True:
        if stop_event is not None and stop_event.is_set():
            break
        with session_factory() as session:
            run_due_schedules(session, offline=offline)
        iterations += 1
        if max_iterations is not None and iterations >= max_iterations:
            break
        if stop_event is not None:
            if stop_event.wait(timeout=poll_interval):
                break
        else:
            time.sleep(poll_interval)
    return iterations
