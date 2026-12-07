"""Génération de journaux HTTP au format HAR 1.2 avec masquage des secrets (LOT-06).

Aucun secret (`Authorization`, `Cookie`, `Set-Cookie`, jetons/mots de passe en
paramètres d'URL) n'est conservé dans les fichiers exportés.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta, timezone
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from tscan_core.models import EvidenceType, Finding
from tscan_core.scan.request_log import RequestRecord

REDACTED = "[REDACTED]"

SENSITIVE_HEADERS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "x-auth-token",
        "x-csrf-token",
    }
)

SENSITIVE_PARAMS = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "pass",
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "secret",
        "client_secret",
        "api_key",
        "apikey",
        "key",
        "session",
        "sessionid",
        "sid",
        "auth",
        "jwt",
    }
)

_WAT = timezone(timedelta(hours=1))


@dataclass(frozen=True)
class HarEntryInput:
    """Données normalisées d'une requête HTTP pour sérialisation HAR 1.2."""

    method: str
    url: str
    started_at: str
    status_code: int = 0
    status_text: str = ""
    time_ms: float = 0.0
    request_headers: dict[str, str] = field(default_factory=dict)
    response_headers: dict[str, str] = field(default_factory=dict)
    response_body_preview: str = ""


def _is_sensitive_param(name: str) -> bool:
    low = (name or "").strip().lower()
    if low in SENSITIVE_PARAMS:
        return True
    return any(tok in low for tok in ("password", "passwd", "secret", "token", "api_key", "apikey"))


def sanitize_headers(headers: Mapping[str, str] | None) -> list[dict[str, str]]:
    """Convertit un dictionnaire d'en-têtes en liste HAR en masquant les secrets."""
    if not headers:
        return []
    out: list[dict[str, str]] = []
    for name, value in headers.items():
        clean_val = REDACTED if str(name).strip().lower() in SENSITIVE_HEADERS else str(value)
        out.append({"name": str(name), "value": clean_val})
    return out


def sanitize_url(url: str) -> tuple[str, list[dict[str, str]]]:
    """Masque les paramètres d'URL sensibles et retourne `(url_propre, queryString_har)`."""
    if not url:
        return "", []
    parsed = urlparse(url)
    if not parsed.query:
        return url, []

    raw_pairs = parse_qsl(parsed.query, keep_blank_values=True)
    clean_pairs: list[tuple[str, str]] = []
    query_items: list[dict[str, str]] = []
    for key, val in raw_pairs:
        masked = REDACTED if _is_sensitive_param(key) else val
        clean_pairs.append((key, masked))
        query_items.append({"name": key, "value": masked})

    rebuilt_query = urlencode(clean_pairs, doseq=True)
    clean_url = urlunparse(
        (parsed.scheme, parsed.netloc, parsed.path, parsed.params, rebuilt_query, parsed.fragment)
    )
    return clean_url, query_items


def wat_to_iso(ts: str | None) -> str:
    """Convertit un horodatage WAT (`Wed Sep 02 14:10:44 WAT 2026`) ou ISO en ISO-8601."""
    if not ts:
        return datetime.now(UTC).isoformat()
    raw = ts.strip()
    if raw.endswith("WAT " + raw[-4:]):
        # Format "%a %b %d %H:%M:%S WAT %Y"
        try:
            naive = datetime.strptime(raw.replace(" WAT ", " "), "%a %b %d %H:%M:%S %Y")
            return naive.replace(tzinfo=_WAT).isoformat()
        except ValueError:
            pass
    try:
        parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=UTC)
        return parsed.isoformat()
    except ValueError:
        return datetime.now(UTC).isoformat()


def build_har(
    entries: Iterable[HarEntryInput],
    *,
    creator_name: str = "Tscan",
    creator_version: str = "0.1.0",
) -> dict:
    """Construit un objet HAR 1.2 conforme et sans secrets."""
    har_entries: list[dict] = []
    for item in entries:
        clean_url, query_items = sanitize_url(item.url)
        req_headers = sanitize_headers(item.request_headers)
        resp_headers = sanitize_headers(item.response_headers)
        body_text = item.response_body_preview or ""
        body_bytes = len(body_text.encode("utf-8", errors="replace"))
        elapsed = max(0.0, float(item.time_ms or 0.0))

        har_entries.append(
            {
                "startedDateTime": wat_to_iso(item.started_at),
                "time": elapsed,
                "request": {
                    "method": (item.method or "GET").upper(),
                    "url": clean_url,
                    "httpVersion": "HTTP/1.1",
                    "cookies": [],
                    "headers": req_headers,
                    "queryString": query_items,
                    "headersSize": -1,
                    "bodySize": -1,
                },
                "response": {
                    "status": int(item.status_code or 0),
                    "statusText": item.status_text or "",
                    "httpVersion": "HTTP/1.1",
                    "cookies": [],
                    "headers": resp_headers,
                    "content": {
                        "size": body_bytes,
                        "mimeType": "text/html",
                        "text": body_text,
                    },
                    "redirectURL": "",
                    "headersSize": -1,
                    "bodySize": body_bytes,
                },
                "cache": {},
                "timings": {
                    "send": 0,
                    "wait": elapsed,
                    "receive": 0,
                },
            }
        )

    return {
        "log": {
            "version": "1.2",
            "creator": {
                "name": creator_name,
                "version": creator_version,
            },
            "entries": har_entries,
        }
    }


def records_to_har_inputs(
    records: Iterable[RequestRecord],
    *,
    url_prefix: str | None = None,
) -> list[HarEntryInput]:
    """Convertit des `RequestRecord` (journal mémoire) en entrées HAR."""
    out: list[HarEntryInput] = []
    for rec in records:
        if url_prefix and not (rec.url or "").startswith(url_prefix):
            continue
        out.append(
            HarEntryInput(
                method=rec.method,
                url=rec.url,
                started_at=rec.sent_at,
                status_code=rec.status_code or 0,
                status_text=rec.reason or "",
                time_ms=float(getattr(rec, "rtt_ms", None) or 0.0),
                request_headers=dict(getattr(rec, "request_headers", None) or {}),
                response_headers=dict(getattr(rec, "response_headers", None) or {}),
            )
        )
    return out


def finding_to_har_inputs(finding: Finding) -> list[HarEntryInput]:
    """Extrait des entrées HAR à partir d'un `Finding` persisté (`probe_json`, `matched_at`)."""
    entries: list[HarEntryInput] = []
    seen_urls: set[tuple[str, str]] = set()
    created_iso = (
        finding.created_at.isoformat() if finding.created_at else datetime.now(UTC).isoformat()
    )

    if finding.probe_json:
        try:
            probe = json.loads(finding.probe_json)
        except (ValueError, TypeError):
            probe = None
        if isinstance(probe, dict) and probe.get("request_url"):
            req_url = str(probe["request_url"])
            method = str(probe.get("method") or "GET").upper()
            req_headers = (
                dict(probe["request_headers"])
                if isinstance(probe.get("request_headers"), dict)
                else {}
            )
            seen_urls.add((method, req_url))
            entries.append(
                HarEntryInput(
                    method=method,
                    url=req_url,
                    started_at=created_iso,
                    status_code=int(probe.get("status_code") or 0),
                    request_headers=req_headers,
                )
            )

    if finding.matched_at and finding.matched_at.startswith(("http://", "https://")):
        key = ("GET", finding.matched_at)
        if key not in seen_urls:
            preview = ""
            for ev in finding.evidences or []:
                if ev.evidence_type == EvidenceType.REQUEST_RESPONSE and ev.content_text:
                    preview = ev.content_text[:2000]
                    break
            entries.append(
                HarEntryInput(
                    method="GET",
                    url=finding.matched_at,
                    started_at=created_iso,
                    response_body_preview=preview,
                )
            )

    return entries
