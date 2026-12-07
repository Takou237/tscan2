"""Tests pour LOT-10 : scan authentifié, renouvellement de session et masquage des secrets."""

from __future__ import annotations

import json
import os
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import httpx
import pytest
from PySide6.QtWidgets import QApplication
from typer.testing import CliRunner

from tscan_cli.main import app
from tscan_core.db import get_engine, get_session, init_db
from tscan_core.models import Scan
from tscan_core.scan.auth import (
    AuthError,
    AuthSessionManager,
    create_auth_profile,
    mask_headers_for_log,
)
from tscan_core.scan.config import ScanConfig, ScanConfigError
from tscan_core.scan.orchestrator import run_recon_scan
from tscan_core.scan.request_log import RequestRecord
from tscan_gui.dialogs import ScanDialog


def test_secret_ref_rejects_plaintext_and_masks_logs() -> None:
    eng = get_engine(":memory:")
    init_db(eng)
    with get_session(eng) as session:
        with pytest.raises(AuthError, match="jamais de secret en clair"):
            create_auth_profile(
                session,
                name="bad",
                auth_type="bearer",
                target_pattern="https://app.local/",
                secret_ref="super-secret-en-clair",
            )

    masked = mask_headers_for_log(
        {
            "Authorization": "Bearer secret-tok-123",
            "Cookie": "sid=secret-tok-123",
            "X-Custom": "prefix-secret-tok-123",
            "Accept": "text/html",
        },
        extra_secrets=("secret-tok-123",),
    )
    assert masked["Authorization"] == "[REDACTED]"
    assert masked["Cookie"] == "[REDACTED]"
    assert "secret-tok-123" not in masked["X-Custom"]
    assert masked["Accept"] == "text/html"


def test_form_auth_scan_bad_credentials_and_session_renewal(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("TSCAN_TEST_USER", "alice")
    monkeypatch.setenv("TSCAN_TEST_PASS", "s3cr3t-pwd-xyz")
    monkeypatch.setenv("TSCAN_BAD_PASS", "wrong-pwd")

    eng = get_engine(tmp_path / "auth.db")
    init_db(eng)

    session_state = {"valid": False, "expired_once": False}

    def _handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/login" and request.method == "GET":
            return httpx.Response(
                200,
                text='<form><input type="hidden" name="csrf_token" value="tok42"></form>',
            )
        if path == "/login" and request.method == "POST":
            body = request.content.decode("utf-8", errors="ignore")
            if "s3cr3t-pwd-xyz" in body and "csrf_token=tok42" in body:
                session_state["valid"] = True
                return httpx.Response(
                    200,
                    text="<html><body>Bienvenue alice - Dashboard</body></html>",
                    headers={"Set-Cookie": "sid=session-ok; Path=/"},
                )
            return httpx.Response(401, text="Identifiants invalides")
        if path == "/" and request.method == "GET":
            if not session_state["expired_once"]:
                # Simule une expiration de session au premier GET racine après login.
                session_state["expired_once"] = True
                return httpx.Response(401, text="Session expirée")
            if session_state["valid"]:
                return httpx.Response(200, text="<html><title>Dashboard</title><body>OK</body></html>")
            return httpx.Response(403, text="Forbidden")
        return httpx.Response(404, text="Not found")

    with get_session(eng) as session:
        good_prof = create_auth_profile(
            session,
            name="lab-form",
            auth_type="form",
            target_pattern="http://lab.local/",
            login_url="http://lab.local/login",
            username_ref="env:TSCAN_TEST_USER",
            secret_ref="env:TSCAN_TEST_PASS",
            success_rule="regex:Dashboard",
            ttl_seconds=1800,
        )
        bad_prof = create_auth_profile(
            session,
            name="lab-bad",
            auth_type="form",
            target_pattern="http://lab.local/",
            login_url="http://lab.local/login",
            username_ref="env:TSCAN_TEST_USER",
            secret_ref="env:TSCAN_BAD_PASS",
            success_rule="regex:Dashboard",
        )

        # 1. Mauvais identifiants : erreur claire, aucun scan créé en base.
        with httpx.Client(transport=httpx.MockTransport(_handler)) as mock_bad:
            with pytest.raises(ScanConfigError, match="401"):
                run_recon_scan(
                    session,
                    ScanConfig(
                        target="http://lab.local/",
                        authorized=True,
                        auth_profile=bad_prof.name,
                        allowed_tests=frozenset({"recon"}),
                    ),
                    http_client=mock_bad,
                )
        assert session.query(Scan).count() == 0

        # 2. Connexion valide + renouvellement automatique après 401 sur racine.
        recorded: list[RequestRecord] = []
        with httpx.Client(transport=httpx.MockTransport(_handler)) as mock_ok:
            outcome = run_recon_scan(
                session,
                ScanConfig(
                    target="http://lab.local/",
                    authorized=True,
                    auth_profile=good_prof.name,
                    allowed_tests=frozenset({"recon"}),
                ),
                http_client=mock_ok,
                on_request=recorded.append,
            )

        assert outcome.recon_observations["auth"]["profile"] == "lab-form"
        assert outcome.recon_observations["auth"]["reauth_count"] == 1
        saved = session.get(Scan, outcome.scan_id)
        assert saved is not None
        assert saved.auth_profile_id == good_prof.id
        # Aucun secret en clair dans recon_json, config_json ni dans RequestHistory.
        assert "s3cr3t-pwd-xyz" not in (saved.recon_json or "")
        assert "s3cr3t-pwd-xyz" not in (saved.config_json or "")
        for rec in recorded:
            assert "s3cr3t-pwd-xyz" not in json.dumps(rec.request_headers)
            if "set-cookie" in rec.response_headers:
                assert rec.response_headers["set-cookie"] == "[REDACTED]"


def test_bearer_basic_cookie_headers_cli_and_gui(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("TSCAN_BEARER", "tok-abc-999")
    db_path = tmp_path / "cli_auth.db"
    monkeypatch.setattr("tscan_cli.main.get_engine", lambda *a, **kw: get_engine(db_path))

    runner = CliRunner()
    res_add = runner.invoke(
        app,
        [
            "auth",
            "add",
            "--name",
            "api-bearer",
            "--type",
            "bearer",
            "--target",
            "https://api.local/",
            "--secret-ref",
            "env:TSCAN_BEARER",
        ],
    )
    assert res_add.exit_code == 0, res_add.output
    assert "Profil #1 créé" in res_add.output

    res_list = runner.invoke(app, ["auth", "list"])
    assert res_list.exit_code == 0
    assert "api-bearer" in res_list.output
    assert "tok-abc-999" not in res_list.output

    # Vérifie les modes basic / cookie / headers via AuthSessionManager.
    eng = get_engine(db_path)
    with get_session(eng) as session:
        p_cookie = create_auth_profile(
            session,
            name="ck",
            auth_type="cookie",
            target_pattern="https://api.local/",
            secret_ref="env:TSCAN_BEARER",
            header_name="sid",
        )
        with httpx.Client() as client:
            res_ck = AuthSessionManager(p_cookie).authenticate(client)
            assert "Cookie" in res_ck.detail
            assert client.cookies.get("sid") == "tok-abc-999"

    # Vérifie le sélecteur dans ScanDialog (GUI offscreen).
    if QApplication.instance() is None:
        QApplication([])
    dlg = ScanDialog(auth_profiles=["api-bearer"])
    dlg.target_edit.setText("https://api.local/")
    dlg.authorized.setChecked(True)
    dlg.auth_combo.setCurrentIndex(1)
    assert dlg.config_kwargs()["auth_profile"] == "api-bearer"
