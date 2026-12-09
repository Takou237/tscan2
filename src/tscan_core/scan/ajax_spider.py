"""AJAX Spider optionnel basé sur Playwright (rendu JavaScript / SPA).

Complète le crawler HTML statique (`tscan_core.recon.crawler`) en exécutant le
JavaScript des applications modernes (React, Vue, Angular, Next.js) dans un
navigateur Chromium headless pour découvrir les routes DOM et requêtes XHR/fetch.

Respecte strictement les invariants de sécurité :
- mode GET-only non destructif (ES-03) ;
- périmètre `ScopePolicy` / même origine ;
- bornes de pages, profondeur, durée (ES-02) et interruption `ScanInterrupt` ;
- repli gracieux si Playwright ou Chromium n'est pas installé (ES-04 / hors-ligne).
"""

from __future__ import annotations

import logging
from collections import deque
from dataclasses import dataclass, field
from datetime import UTC, datetime
from urllib.parse import urljoin, urlparse, urlunparse

from tscan_core.recon.client import RootResponse
from tscan_core.recon.crawler import _IGNORE_URL_PATTERNS, _SKIP_EXTENSIONS
from tscan_core.scan.progress import notify

_MAX_BODY_CHARS = 512_000
_USER_AGENT = "Tscan-AjaxSpider/0.3 (+https://tscan.local)"
_LOGGER = logging.getLogger(__name__)


@dataclass
class AjaxSpiderOutcome:
    """Résultat du parcours AJAX Spider."""

    pages: dict[str, RootResponse] = field(default_factory=dict)
    discovered_urls: list[str] = field(default_factory=list)
    xhr_urls: list[str] = field(default_factory=list)
    available: bool = True
    skipped_reason: str | None = None


def _load_playwright():
    """Importe `sync_playwright` à la demande (None si absent)."""
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return None
    return sync_playwright


def _canonical_url(base_url: str, raw_url: str) -> str | None:
    raw = (raw_url or "").strip()
    if not raw or _IGNORE_URL_PATTERNS.match(raw):
        return None
    joined = urljoin(base_url, raw)
    parsed = urlparse(joined)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return None
    path = parsed.path or "/"
    lower_path = path.lower()
    if any(lower_path.endswith(ext) for ext in _SKIP_EXTENSIONS):
        return None
    return urlunparse((parsed.scheme, parsed.netloc, path, "", parsed.query, ""))


def _is_in_scope(url: str, root_parsed, scope_policy) -> bool:
    if scope_policy is not None:
        allowed, _reason = scope_policy.check_url(url)
        return bool(allowed)
    parsed = urlparse(url)
    root_port = root_parsed.port or (443 if root_parsed.scheme == "https" else 80)
    cand_port = parsed.port or (443 if parsed.scheme == "https" else 80)
    return (
        parsed.scheme == root_parsed.scheme
        and (parsed.hostname or "").lower() == (root_parsed.hostname or "").lower()
        and cand_port == root_port
    )


def _extract_dom_links(page) -> list[str]:
    """Extrait les liens, actions de formulaires et iframes du DOM rendu."""
    try:
        links = page.evaluate(
            """() => {
                const out = [];
                document.querySelectorAll('a[href], link[href]').forEach(el => {
                    const v = el.getAttribute('href');
                    if (v) out.push(v);
                });
                document.querySelectorAll('form[action]').forEach(el => {
                    const v = el.getAttribute('action');
                    if (v) out.push(v);
                });
                document.querySelectorAll('iframe[src]').forEach(el => {
                    const v = el.getAttribute('src');
                    if (v) out.push(v);
                });
                return out;
            }"""
        )
        return [str(x) for x in (links or []) if x]
    except Exception:  # noqa: BLE001
        return []


def run_ajax_spider(
    target: str,
    *,
    max_pages: int = 20,
    max_depth: int = 2,
    max_duration_seconds: float | None = 60.0,
    timeout_ms: int = 10000,
    verify_tls: bool = True,
    scope_policy=None,
    on_event=None,
    on_request=None,
    interrupt=None,
    started_at: datetime | None = None,
) -> AjaxSpiderOutcome:
    """Explore la cible via Chromium headless (Playwright) en mode GET-only."""
    sync_pw = _load_playwright()
    if sync_pw is None:
        msg = "AJAX Spider ignoré : Playwright n'est pas installé."
        notify(on_event, "ajax_spider", msg)
        return AjaxSpiderOutcome(available=False, skipped_reason=msg)

    root_parsed = urlparse(target)
    start_ts = started_at or datetime.now(UTC)
    pages: dict[str, RootResponse] = {}
    discovered: list[str] = []
    xhr_urls: list[str] = []
    seen_xhr: set[str] = set()
    visited: set[str] = set()
    queue: deque[tuple[str, int]] = deque([(target, 0)])

    notify(on_event, "ajax_spider", f"Démarrage AJAX Spider (max {max_pages} pages) sur {target}")

    try:
        with sync_pw() as pw:
            browser = pw.chromium.launch(headless=True)
            context = browser.new_context(
                ignore_https_errors=not verify_tls,
                user_agent=_USER_AGENT,
            )
            page = context.new_page()

            def _on_pw_request(req) -> None:
                try:
                    req_url = str(req.url)
                    method = str(req.method).upper()
                    rtype = str(getattr(req, "resource_type", "")).lower()
                except Exception:  # noqa: BLE001
                    return
                if method != "GET":
                    return
                canon = _canonical_url(target, req_url)
                if canon and _is_in_scope(canon, root_parsed, scope_policy):
                    if rtype in {"xhr", "fetch"} and canon not in seen_xhr:
                        seen_xhr.add(canon)
                        xhr_urls.append(canon)
                    if canon not in visited and len(visited) + len(queue) < max_pages * 3:
                        queue.append((canon, 1))

            page.on("request", _on_pw_request)

            try:
                while queue and len(pages) < max_pages:
                    if interrupt is not None and interrupt.is_set():
                        notify(on_event, "ajax_spider", "AJAX Spider interrompu par l'utilisateur.")
                        break
                    if max_duration_seconds is not None:
                        elapsed = (datetime.now(UTC) - start_ts).total_seconds()
                        if elapsed >= max_duration_seconds:
                            notify(on_event, "ajax_spider", "AJAX Spider arrêté (budget temps atteint).")
                            break

                    url, depth = queue.popleft()
                    if url in visited or depth > max_depth:
                        continue
                    if not _is_in_scope(url, root_parsed, scope_policy):
                        continue
                    visited.add(url)

                    sent_at = datetime.now(UTC)
                    resp = None
                    try:
                        resp = page.goto(url, wait_until="networkidle", timeout=timeout_ms)
                    except Exception:  # noqa: BLE001
                        try:
                            resp = page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)
                        except Exception:  # noqa: BLE001
                            resp = None

                    if resp is None:
                        continue

                    status_code = int(getattr(resp, "status", 200) or 200)
                    headers = dict(getattr(resp, "headers", {}) or {})
                    body = page.content() or ""
                    truncated = len(body) > _MAX_BODY_CHARS
                    if truncated:
                        body = body[:_MAX_BODY_CHARS]
                    final_url = str(getattr(page, "url", url) or url)

                    if on_request is not None:
                        try:
                            on_request(
                                method="GET",
                                url=final_url,
                                status_code=status_code,
                                reason="OK" if status_code < 400 else "HTTP",
                                elapsed_ms=(datetime.now(UTC) - sent_at).total_seconds() * 1000.0,
                                body_bytes=len(body.encode("utf-8", errors="ignore")),
                                sent_at=sent_at,
                            )
                        except Exception as exc:  # noqa: BLE001
                            _LOGGER.debug("on_request callback ignoré: %s", exc)

                    pages[final_url] = RootResponse(
                        status_code=status_code,
                        headers=headers,
                        body=body,
                        final_url=final_url,
                        body_truncated=truncated,
                    )
                    discovered.append(final_url)
                    notify(
                        on_event,
                        "ajax_spider",
                        f"AJAX [{len(pages)}/{max_pages}] {status_code} {final_url}",
                    )

                    if depth < max_depth:
                        for raw_link in _extract_dom_links(page):
                            canon = _canonical_url(final_url, raw_link)
                            if (
                                canon
                                and canon not in visited
                                and _is_in_scope(canon, root_parsed, scope_policy)
                            ):
                                queue.append((canon, depth + 1))
            finally:
                context.close()
                browser.close()
    except Exception as exc:  # noqa: BLE001
        msg = f"AJAX Spider indisponible ({type(exc).__name__}: {exc})."
        notify(on_event, "ajax_spider", msg)
        return AjaxSpiderOutcome(
            pages=pages,
            discovered_urls=discovered,
            xhr_urls=xhr_urls,
            available=False,
            skipped_reason=msg,
        )

    return AjaxSpiderOutcome(
        pages=pages,
        discovered_urls=discovered,
        xhr_urls=xhr_urls,
        available=True,
    )
