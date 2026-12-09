"""Sondes actives non-GET (POST / PUT / DELETE) pour le mode potentiellement destructif.

Ce module n'est exécuté **que** lorsque ``config.safe_mode is False`` et
``config.unsafe_confirmed is True`` (ES-03). Chaque requête non-GET :
- est validée par ``ScopePolicy`` avant envoi et après redirection (ES-02) ;
- respecte ``ScanInterrupt`` et ``max_duration_seconds`` via ``check_deadline`` ;
- est journalisée dans ``RequestHistory`` avec sa méthode HTTP réelle.
"""

from __future__ import annotations

import logging
import re
import time
from datetime import UTC, datetime
from urllib.parse import urljoin, urlparse

import httpx
from bs4 import BeautifulSoup

from tscan_core.recon.client import RootResponse
from tscan_core.scan.config import ScanConfig
from tscan_core.scan.detections import DetectionResult, check_deadline
from tscan_core.scan.detections.xss import is_executable_html_response
from tscan_core.scan.progress import notify
from tscan_core.scan.request_log import RequestRecord, format_wat

_LOGGER = logging.getLogger(__name__)

_MAX_FORMS = 8
_MAX_METHOD_PROBES = 3
_XSS_TOKEN = "tscanpostxss"
_XSS_PAYLOAD = f'"><i data-tscan-xss="{_XSS_TOKEN}">'
_SQLI_PAYLOAD = "' OR '1'='1"

_SQL_ERROR_RE = re.compile(
    r"(sql syntax|mysql_fetch|mysqli_|pg_query|sqlite3?\.OperationalError|"
    r"unclosed quotation mark|odbc sql server driver|ora-\d{5}|syntax error at or near)",
    re.IGNORECASE,
)

_CSRF_TOKEN_NAMES = frozenset(
    {
        "csrf",
        "_csrf",
        "csrf_token",
        "csrfmiddlewaretoken",
        "authenticity_token",
        "__requestverificationtoken",
        "xsrf",
        "_token",
    }
)


def _send_unsafe_request(
    http_client: httpx.Client,
    method: str,
    url: str,
    *,
    data: dict[str, str] | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 8.0,
) -> RootResponse | None:
    """Envoie une requête HTTP non-GET sous contrôle strict du périmètre et journalisée."""
    scope_policy = getattr(http_client, "_tscan_scope_policy", None)
    if scope_policy is not None:
        allowed, reason = scope_policy.check_url(url)
        if not allowed:
            from tscan_core.scan.scope import ScopeViolationError

            raise ScopeViolationError(f"Requête {method} bloquée hors périmètre : {reason}")

    delay = float(getattr(http_client, "_tscan_request_delay", 0.0) or 0.0)
    last_ts = float(getattr(http_client, "_tscan_last_request_time", 0.0) or 0.0)
    if delay > 0 and last_ts > 0:
        remaining = delay - (time.time() - last_ts)
        if remaining > 0:
            time.sleep(remaining)

    request_log = getattr(http_client, "_tscan_request_log", None)
    request_id = request_log.next_id() if request_log is not None else None
    sent_at = datetime.now(UTC)
    http_client._tscan_last_request_time = time.time()  # type: ignore[attr-defined]

    try:
        response = http_client.request(
            method.upper(),
            url,
            data=data,
            headers=headers,
            timeout=timeout,
        )
    except httpx.HTTPError as exc:
        _LOGGER.debug("Requête %s %s échouée: %s", method, url, exc)
        return None

    if scope_policy is not None:
        final_url = str(response.url)
        allowed_final, reason_final = scope_policy.check_url(final_url)
        if not allowed_final:
            from tscan_core.scan.scope import ScopeViolationError

            raise ScopeViolationError(
                f"Redirection {method} bloquée hors périmètre ({final_url}) : {reason_final}"
            )

    received_at = datetime.now(UTC)
    if request_log is not None:
        from tscan_core.scan.auth import mask_headers_for_log

        resp_headers_log = mask_headers_for_log(
            {k.lower(): v for k, v in response.headers.items()}
        )
        req_headers_log = mask_headers_for_log(dict(headers or {}))
        request_log.add(
            RequestRecord(
                id=request_id or 0,
                sent_at=format_wat(sent_at),
                received_at=format_wat(received_at),
                method=method.upper(),
                url=url,
                status_code=response.status_code,
                reason=getattr(response, "reason_phrase", "") or "",
                rtt_ms=(received_at - sent_at).total_seconds() * 1000.0,
                request_headers=req_headers_log,
                response_headers=resp_headers_log,
            )
        )

    return RootResponse(
        status_code=response.status_code,
        headers={k.lower(): v for k, v in response.headers.items()},
        body=response.text,
        final_url=str(response.url),
        body_truncated=False,
    )


def _extract_post_forms(base_url: str, html: str) -> list[tuple[str, dict[str, str], bool]]:
    """Extrait les formulaires POST : (action_url, champs_defaut, a_un_jeton_csrf)."""
    soup = BeautifulSoup(html or "", "html.parser")
    forms: list[tuple[str, dict[str, str], bool]] = []
    for form in soup.find_all("form"):
        method = (form.get("method") or "get").strip().lower()
        if method != "post":
            continue
        action = (form.get("action") or "").strip()
        action_url = urljoin(base_url, action) if action else base_url
        fields: dict[str, str] = {}
        has_csrf = False
        for inp in form.find_all(["input", "textarea", "select"]):
            name = (inp.get("name") or "").strip()
            if not name:
                continue
            itype = (inp.get("type") or "text").strip().lower()
            if itype in {"submit", "button", "reset", "image", "file"}:
                continue
            if name.lower() in _CSRF_TOKEN_NAMES or "csrf" in name.lower() or "xsrf" in name.lower():
                has_csrf = True
            fields[name] = (inp.get("value") or "tscan").strip() or "tscan"
        if fields:
            forms.append((action_url, fields, has_csrf))
        if len(forms) >= _MAX_FORMS:
            break
    return forms


def _same_origin(url_a: str, url_b: str) -> bool:
    pa, pb = urlparse(url_a), urlparse(url_b)
    return pa.scheme == pb.scheme and pa.hostname == pb.hostname and pa.port == pb.port


def run(
    config: ScanConfig,
    client: httpx.Client,
    root: RootResponse,
    observations: dict,
    started_at: datetime,
    pages: dict | None = None,
    on_event=None,
) -> list[DetectionResult]:
    """Exécute les sondes actives non-GET uniquement si ``safe_mode=False``."""
    if config.safe_mode or not config.unsafe_confirmed:
        return []

    results: list[DetectionResult] = []
    seen_forms: set[tuple[str, tuple[str, ...]]] = set()
    page_items: list[tuple[str, RootResponse]] = [(root.final_url or config.target, root)]
    if pages:
        for url, page in pages.items():
            if url != (root.final_url or config.target):
                page_items.append((url, page))

    allowed = config.allowed_tests
    forms_tested = 0
    methods_tested = 0

    for page_url, page in page_items:
        if page.status_code >= 400 or not page.body:
            continue
        for action_url, fields, has_csrf in _extract_post_forms(page_url, page.body):
            check_deadline(config, started_at)
            if not _same_origin(config.target, action_url):
                continue
            key = (action_url, tuple(sorted(fields)))
            if key in seen_forms:
                continue
            seen_forms.add(key)
            forms_tested += 1

            notify(on_event, "detect", f"POST actif (unsafe) -> {action_url}", None)
            baseline = _send_unsafe_request(client, "POST", action_url, data=dict(fields))
            if baseline is None:
                continue

            # 1. CSRF actif sur formulaire POST sans jeton accepté par le serveur
            if "csrf" in allowed and not has_csrf and baseline.status_code in {200, 201, 202, 204, 302}:
                results.append(
                    DetectionResult(
                        rule_id="RULE-CSRF-001",
                        category="csrf",
                        severity="medium",
                        title=f"Formulaire POST accepté sans jeton anti-CSRF (mode actif) — {action_url}",
                        description=(
                            "Une soumission POST sans jeton anti-CSRF ni en-tête Origin/Referer "
                            f"a été acceptée (HTTP {baseline.status_code})."
                        ),
                        matched_at=action_url,
                        evidence_text=f"POST {action_url} -> HTTP {baseline.status_code} (champs={sorted(fields)})",
                    )
                )

            # 2. XSS réfléchi/stocké via POST
            if "xss" in allowed:
                xss_data = {k: _XSS_PAYLOAD for k in fields}
                xss_resp = _send_unsafe_request(client, "POST", action_url, data=xss_data)
                if (
                    xss_resp is not None
                    and is_executable_html_response(xss_resp)[0]
                    and _XSS_PAYLOAD in xss_resp.body
                ):
                    results.append(
                        DetectionResult(
                            rule_id="RULE-XSS-001",
                            category="xss",
                            severity="high",
                            title=f"XSS sur soumission POST — {action_url}",
                            description=(
                                "La charge HTML envoyée en POST est reflétée sans échappement "
                                "dans une réponse exécutable (text/html)."
                            ),
                            matched_at=action_url,
                            evidence_text=f"POST {action_url} avec {_XSS_PAYLOAD!r} reflété non échappé.",
                        )
                    )

            # 3. SQLi error-based via POST
            if "sqli" in allowed and not _SQL_ERROR_RE.search(baseline.body):
                sqli_data = {k: _SQLI_PAYLOAD for k in fields}
                sqli_resp = _send_unsafe_request(client, "POST", action_url, data=sqli_data)
                if sqli_resp is not None:
                    match = _SQL_ERROR_RE.search(sqli_resp.body)
                    if match:
                        results.append(
                            DetectionResult(
                                rule_id="RULE-SQLI-001",
                                category="sqli",
                                severity="high",
                                title=f"Injection SQL (POST error-based) — {action_url}",
                                description=(
                                    "Une signature d'erreur SQL est apparue suite à l'envoi d'une "
                                    "charge SQL en POST (absente de la réponse de référence)."
                                ),
                                matched_at=action_url,
                                evidence_text=f"POST {action_url} : signature détectée {match.group(0)!r}.",
                            )
                        )

            if forms_tested >= _MAX_FORMS:
                break
        if forms_tested >= _MAX_FORMS:
            break

    # 4. Méthodes HTTP modifiant l'état (PUT / DELETE) sur chemin sonde dédié
    if "bac" in allowed:
        probe_url = f"{config.target.rstrip('/')}/tscan-unsafe-method-probe"
        for method in ("PUT", "DELETE"):
            check_deadline(config, started_at)
            notify(on_event, "detect", f"{method} actif (unsafe) -> {probe_url}", None)
            resp = _send_unsafe_request(
                client,
                method,
                probe_url,
                data={"probe": "tscan"} if method == "PUT" else None,
            )
            methods_tested += 1
            if resp is not None and resp.status_code in {200, 201, 202, 204}:
                results.append(
                    DetectionResult(
                        rule_id="RULE-BAC-001",
                        category="bac",
                        severity="medium",
                        title=f"Méthode HTTP {method} autorisée sans restriction — {probe_url}",
                        description=(
                            f"Le serveur a accepté une requête {method} (HTTP {resp.status_code}) "
                            "sur un chemin arbitraire."
                        ),
                        matched_at=probe_url,
                        evidence_text=f"{method} {probe_url} -> HTTP {resp.status_code}",
                    )
                )
            if methods_tested >= _MAX_METHOD_PROBES:
                break

    observations.setdefault("unsafe_mode", {})["forms_tested"] = forms_tested
    observations["unsafe_mode"]["methods_tested"] = methods_tested
    return results
