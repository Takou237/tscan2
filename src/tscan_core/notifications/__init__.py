"""Notifications et file locale avec déduplication et réessais (LOT-12)."""

from __future__ import annotations

from tscan_core.notifications.channels import (
    ChannelError,
    NotificationChannel,
    SlackWebhookChannel,
    SmtpChannel,
    TeamsWebhookChannel,
    WebhookChannel,
    build_channel,
)
from tscan_core.notifications.service import (
    SUPPORTED_CHANNELS,
    SUPPORTED_EVENTS,
    create_notification_rule,
    enqueue_event_notifications,
    flush_notification_queue,
    list_notification_rules,
    remove_notification_rule,
)

__all__ = [
    "ChannelError",
    "NotificationChannel",
    "SUPPORTED_CHANNELS",
    "SUPPORTED_EVENTS",
    "SlackWebhookChannel",
    "SmtpChannel",
    "TeamsWebhookChannel",
    "WebhookChannel",
    "build_channel",
    "create_notification_rule",
    "enqueue_event_notifications",
    "flush_notification_queue",
    "list_notification_rules",
    "remove_notification_rule",
]
