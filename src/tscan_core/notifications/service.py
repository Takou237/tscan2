"""File locale, déduplication et réessais exponentiels pour LOT-12."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

from sqlalchemy.orm import Session

from tscan_core.models import NotificationDelivery, NotificationRule
from tscan_core.notifications.channels import ChannelError, build_channel

SUPPORTED_EVENTS = ("scan_finished", "new_findings", "sla_breached")
SUPPORTED_CHANNELS = ("webhook", "slack", "teams", "smtp")
_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _as_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)


def create_notification_rule(
    session: Session,
    *,
    name: str,
    event: str,
    channel_type: str,
    config: dict,
    min_severity: str = "low",
    enabled: bool = True,
) -> NotificationRule:
    """Enregistre une règle de notification sans secret en clair."""
    if event not in SUPPORTED_EVENTS:
        raise ValueError(f"Événement inconnu : {event!r}")
    if channel_type not in SUPPORTED_CHANNELS:
        raise ValueError(f"Canal inconnu : {channel_type!r}")
    if "password" in config:
        raise ValueError("Utiliser 'password_ref' (env:/keyring:), jamais 'password' en clair.")
    rule = NotificationRule(
        name=name,
        event=event,
        min_severity=min_severity.lower(),
        channel_type=channel_type.lower(),
        config_json=json.dumps(config, ensure_ascii=False),
        enabled=enabled,
    )
    session.add(rule)
    session.commit()
    return rule


def list_notification_rules(session: Session) -> list[NotificationRule]:
    return session.query(NotificationRule).order_by(NotificationRule.id).all()


def remove_notification_rule(session: Session, rule_id: int) -> bool:
    rule = session.get(NotificationRule, rule_id)
    if rule is None:
        return False
    session.query(NotificationDelivery).filter_by(rule_id=rule_id).delete()
    session.delete(rule)
    session.commit()
    return True


def _severity_ok(severity: str, min_severity: str) -> bool:
    return _SEVERITY_RANK.get(severity.lower(), 0) >= _SEVERITY_RANK.get(min_severity.lower(), 0)


def enqueue_event_notifications(
    session: Session,
    *,
    event: str,
    target: str,
    findings: list[dict] | None = None,
    summary: str = "",
) -> int:
    """Met en file les notifications correspondantes avec déduplication par empreinte."""
    rules = (
        session.query(NotificationRule)
        .filter_by(event=event, enabled=True)
        .all()
    )
    if not rules:
        return 0

    enqueued = 0
    items = findings or []
    for rule in rules:
        if event in ("new_findings", "sla_breached"):
            matching = [f for f in items if _severity_ok(str(f.get("severity", "info")), rule.min_severity)]
            if not matching:
                continue
            for item in matching:
                fp = str(item.get("fingerprint") or item.get("id") or item.get("title") or "unknown")
                dedup_key = f"{rule.id}:{event}:{fp}"
                exists = (
                    session.query(NotificationDelivery)
                    .filter_by(dedup_key=dedup_key)
                    .first()
                )
                if exists is not None:
                    continue
                payload = {
                    "event": event,
                    "target": target,
                    "finding": item,
                    "summary": summary or f"[Tscan] {event} sur {target}: {item.get('title', fp)}",
                }
                session.add(
                    NotificationDelivery(
                        rule_id=rule.id,
                        event_type=event,
                        dedup_key=dedup_key,
                        payload_json=json.dumps(payload, ensure_ascii=False),
                        status="pending",
                    )
                )
                enqueued += 1
        else:
            dedup_key = f"{rule.id}:{event}:{target}:{summary}"
            exists = session.query(NotificationDelivery).filter_by(dedup_key=dedup_key).first()
            if exists is not None:
                continue
            payload = {
                "event": event,
                "target": target,
                "summary": summary or f"[Tscan] {event} sur {target}",
            }
            session.add(
                NotificationDelivery(
                    rule_id=rule.id,
                    event_type=event,
                    dedup_key=dedup_key,
                    payload_json=json.dumps(payload, ensure_ascii=False),
                    status="pending",
                )
            )
            enqueued += 1
    session.commit()
    return enqueued


def flush_notification_queue(
    session: Session,
    *,
    now: datetime | None = None,
    max_attempts: int = 5,
    base_backoff_seconds: int = 30,
    offline: bool = False,
    transport=None,
    smtp_factory=None,
) -> dict[str, int]:
    """Tente l'envoi des notifications en attente avec repli exponentiel."""
    if offline:
        pending_count = session.query(NotificationDelivery).filter_by(status="pending").count()
        return {"sent": 0, "failed": 0, "deferred": pending_count}

    current = _as_utc(now) or _utcnow()
    pending = session.query(NotificationDelivery).filter_by(status="pending").all()
    sent = 0
    failed = 0
    deferred = 0

    for delivery in pending:
        retry_at = _as_utc(delivery.next_retry_at)
        if retry_at is not None and retry_at > current:
            deferred += 1
            continue
        rule = session.get(NotificationRule, delivery.rule_id)
        if rule is None or not rule.enabled:
            delivery.status = "failed"
            delivery.last_error = "Règle supprimée ou désactivée."
            failed += 1
            continue
        try:
            cfg = json.loads(rule.config_json or "{}")
            channel = build_channel(
                rule.channel_type, cfg, transport=transport, smtp_factory=smtp_factory
            )
            payload = json.loads(delivery.payload_json)
            channel.send(payload)
            delivery.status = "sent"
            delivery.sent_at = current
            delivery.last_error = None
            sent += 1
        except (ChannelError, KeyError, json.JSONDecodeError, ValueError) as exc:
            delivery.attempts += 1
            delivery.last_error = str(exc)
            if delivery.attempts >= max_attempts:
                delivery.status = "failed"
                failed += 1
            else:
                delay = base_backoff_seconds * (2 ** (delivery.attempts - 1))
                delivery.next_retry_at = current + timedelta(seconds=delay)
                deferred += 1

    session.commit()
    return {"sent": sent, "failed": failed, "deferred": deferred}
