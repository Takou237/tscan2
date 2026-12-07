"""Canaux de notification (webhook, Slack, Teams, SMTP) pour LOT-12."""

from __future__ import annotations

import smtplib
from email.message import EmailMessage
from typing import Protocol

import httpx

from tscan_core.scan.auth import resolve_secret_ref


class ChannelError(Exception):
    """Erreur d'envoi ou de configuration d'un canal de notification."""


class NotificationChannel(Protocol):
    """Interface commune de livraison d'un événement."""

    def send(self, payload: dict) -> None: ...


def _resolve_field(value: str | None) -> str:
    if not value:
        return ""
    if value.startswith(("env:", "keyring:")):
        return resolve_secret_ref(value)
    return value


class WebhookChannel:
    """Webhook HTTP JSON générique."""

    def __init__(self, url: str, *, transport=None, timeout: float = 10.0) -> None:
        self.url = url
        self.transport = transport
        self.timeout = timeout

    def _build_body(self, payload: dict) -> dict:
        return payload

    def send(self, payload: dict) -> None:
        target_url = _resolve_field(self.url)
        if not target_url.startswith(("http://", "https://")):
            raise ChannelError(f"URL webhook invalide : {target_url!r}")
        kwargs: dict = {"timeout": self.timeout}
        if self.transport is not None:
            kwargs["transport"] = self.transport
        try:
            with httpx.Client(**kwargs) as client:
                resp = client.post(target_url, json=self._build_body(payload))
                if resp.status_code >= 400:
                    raise ChannelError(f"Webhook HTTP {resp.status_code}")
        except httpx.HTTPError as exc:
            raise ChannelError(f"Échec webhook : {exc}") from exc


class SlackWebhookChannel(WebhookChannel):
    """Webhook entrant Slack (champ ``text``)."""

    def _build_body(self, payload: dict) -> dict:
        summary = payload.get("summary") or f"Tscan [{payload.get('event')}]"
        return {"text": summary, "tscan": payload}


class TeamsWebhookChannel(WebhookChannel):
    """Webhook entrant Microsoft Teams."""

    def _build_body(self, payload: dict) -> dict:
        summary = payload.get("summary") or f"Tscan [{payload.get('event')}]"
        return {
            "@type": "MessageCard",
            "summary": summary,
            "text": summary,
            "tscan": payload,
        }


class SmtpChannel:
    """Notification par courriel SMTP."""

    def __init__(
        self,
        *,
        host: str,
        port: int = 587,
        sender: str,
        recipient: str,
        username: str | None = None,
        password_ref: str | None = None,
        use_tls: bool = True,
        smtp_factory=smtplib.SMTP,
    ) -> None:
        self.host = host
        self.port = port
        self.sender = sender
        self.recipient = recipient
        self.username = username
        self.password_ref = password_ref
        self.use_tls = use_tls
        self.smtp_factory = smtp_factory

    def send(self, payload: dict) -> None:
        msg = EmailMessage()
        msg["Subject"] = payload.get("summary") or f"[Tscan] {payload.get('event')}"
        msg["From"] = self.sender
        msg["To"] = self.recipient
        msg.set_content(str(payload.get("summary") or payload))
        try:
            with self.smtp_factory(self.host, self.port, timeout=10.0) as smtp:
                if self.use_tls and hasattr(smtp, "starttls"):
                    smtp.starttls()
                if self.username and self.password_ref:
                    smtp.login(self.username, _resolve_field(self.password_ref))
                smtp.send_message(msg)
        except OSError as exc:
            raise ChannelError(f"Échec SMTP : {exc}") from exc


def build_channel(channel_type: str, config: dict, *, transport=None, smtp_factory=None) -> NotificationChannel:
    """Instancie un canal à partir de son type et de sa configuration."""
    kind = (channel_type or "").strip().lower()
    if kind == "webhook":
        return WebhookChannel(config["url"], transport=transport)
    if kind == "slack":
        return SlackWebhookChannel(config["url"], transport=transport)
    if kind == "teams":
        return TeamsWebhookChannel(config["url"], transport=transport)
    if kind == "smtp":
        return SmtpChannel(
            host=config["host"],
            port=int(config.get("port", 587)),
            sender=config["sender"],
            recipient=config["recipient"],
            username=config.get("username"),
            password_ref=config.get("password_ref"),
            use_tls=bool(config.get("use_tls", True)),
            smtp_factory=smtp_factory or smtplib.SMTP,
        )
    raise ChannelError(f"Type de canal inconnu : {channel_type!r}")
