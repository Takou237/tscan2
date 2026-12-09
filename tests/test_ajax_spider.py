"""Tests unitaires de la configuration et du moteur AJAX Spider (Étape A1)."""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from tscan_core.scan import ajax_spider
from tscan_core.scan.config import ScanConfig, ScanConfigError
from tscan_core.scan.interrupt import ScanInterrupt
from tscan_core.scan.scope import ScopePolicy


def test_scan_config_ajax_fields_and_validation() -> None:
    cfg = ScanConfig(
        target="https://exemple.test/",
        authorized=True,
        ajax_spider=True,
        ajax_max_pages=15,
        ajax_timeout_ms=8000,
    )
    payload = json.loads(cfg.to_json())
    assert payload["ajax_spider"] is True
    assert payload["ajax_max_pages"] == 15
    assert payload["ajax_timeout_ms"] == 8000

    with pytest.raises(ScanConfigError):
        ScanConfig(target="https://exemple.test/", authorized=True, ajax_max_pages=0)
    with pytest.raises(ScanConfigError):
        ScanConfig(target="https://exemple.test/", authorized=True, ajax_timeout_ms=100)


def test_ajax_spider_graceful_fallback_when_playwright_missing(monkeypatch) -> None:
    monkeypatch.setattr(ajax_spider, "_load_playwright", lambda: None)
    events: list = []
    outcome = ajax_spider.run_ajax_spider(
        "https://exemple.test/",
        on_event=events.append,
    )
    assert outcome.available is False
    assert outcome.pages == {}
    assert outcome.skipped_reason is not None
    assert any(e.stage == "ajax_spider" for e in events)


class _FakePage:
    def __init__(self, routes: dict[str, tuple[str, list[str], list[tuple[str, str]]]]) -> None:
        self._routes = routes
        self._handlers: dict[str, list] = {}
        self.url = ""
        self._current_html = ""

    def on(self, event: str, cb) -> None:
        self._handlers.setdefault(event, []).append(cb)

    def goto(self, url: str, wait_until: str = "networkidle", timeout: int = 10000):
        self.url = url
        html, _links, xhrs = self._routes.get(url, ("<html><body>404</body></html>", [], []))
        self._current_html = html
        for method, xhr_url in xhrs:
            req = SimpleNamespace(url=xhr_url, method=method, resource_type="xhr")
            for cb in self._handlers.get("request", []):
                cb(req)
        return SimpleNamespace(status=200, headers={"content-type": "text/html"})

    def content(self) -> str:
        return self._current_html

    def evaluate(self, _script: str):
        return self._routes.get(self.url, ("", [], []))[1]


class _FakeContext:
    def __init__(self, page: _FakePage) -> None:
        self._page = page

    def new_page(self) -> _FakePage:
        return self._page

    def close(self) -> None:
        pass


class _FakeBrowser:
    def __init__(self, page: _FakePage) -> None:
        self._page = page

    def new_context(self, **_kwargs) -> _FakeContext:
        return _FakeContext(self._page)

    def close(self) -> None:
        pass


class _FakePlaywrightCM:
    def __init__(self, page: _FakePage) -> None:
        self._page = page

    def __enter__(self):
        return SimpleNamespace(
            chromium=SimpleNamespace(launch=lambda **_kw: _FakeBrowser(self._page))
        )

    def __exit__(self, *_args):
        pass


def test_ajax_spider_discovers_dom_and_xhr_within_scope(monkeypatch) -> None:
    routes = {
        "https://exemple.test/": (
            "<html><body><div id='app'>SPA</div></body></html>",
            ["/dashboard", "https://externe.evil/steal"],
            [("GET", "https://exemple.test/api/profile"), ("POST", "https://exemple.test/api/ignore")],
        ),
        "https://exemple.test/dashboard": (
            "<html><body><h1>Dashboard</h1></body></html>",
            ["/settings"],
            [],
        ),
        "https://exemple.test/api/profile": (
            '{"user": "alice"}',
            [],
            [],
        ),
        "https://exemple.test/settings": (
            "<html><body>Settings</body></html>",
            [],
            [],
        ),
    }
    fake_page = _FakePage(routes)
    monkeypatch.setattr(ajax_spider, "_load_playwright", lambda: (lambda: _FakePlaywrightCM(fake_page)))

    scope = ScopePolicy(allow_rules=[("host", "exemple.test", 443)])
    reqs: list[dict] = []
    outcome = ajax_spider.run_ajax_spider(
        "https://exemple.test/",
        max_pages=10,
        max_depth=2,
        scope_policy=scope,
        on_request=lambda **kw: reqs.append(kw),
    )

    assert outcome.available is True
    assert "https://exemple.test/" in outcome.pages
    assert "https://exemple.test/dashboard" in outcome.pages
    assert "https://exemple.test/api/profile" in outcome.pages
    assert "https://externe.evil/steal" not in outcome.pages
    assert "https://exemple.test/api/profile" in outcome.xhr_urls
    assert "https://exemple.test/api/ignore" not in outcome.xhr_urls
    assert len(reqs) >= 3


def test_ajax_spider_respects_interrupt(monkeypatch) -> None:
    routes = {
        "https://exemple.test/": ("<html>root</html>", ["/p2"], []),
        "https://exemple.test/p2": ("<html>p2</html>", [], []),
    }
    fake_page = _FakePage(routes)
    monkeypatch.setattr(ajax_spider, "_load_playwright", lambda: (lambda: _FakePlaywrightCM(fake_page)))

    interrupt = ScanInterrupt()
    interrupt.stop()
    outcome = ajax_spider.run_ajax_spider(
        "https://exemple.test/",
        interrupt=interrupt,
    )
    assert outcome.available is True
    assert outcome.pages == {}
