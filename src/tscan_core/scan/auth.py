"""Gestion de l'authentification pour scans authentifiés (LOT-10).

Prend en charge les profils ``form``, ``basic``, ``bearer``, ``cookie`` et
``headers``. Les secrets ne sont jamais stockés en clair en base : seules des
références ``env:VAR`` ou ``keyring:service/utilisateur`` sont acceptées.

Limites documentées : l'authentification multifacteur (MFA) et les défis
anti-bot / CAPTCHA ne sont pas pris en charge et ne sont jamais contournés.
"""

from __future__ import annotations

import base64
import os
import re
import time
from collections.abc import Iterable
from dataclasses import dataclass
from urllib.parse import urlparse

import httpx
from bs4 import BeautifulSoup
from sqlalchemy.orm import Session

from tscan_core.models import AuthProfile
from tscan_core.recon.client import RootResponse

SUPPORTED_AUTH_TYPES = frozenset({"form", "basic", "bearer", "cookie", "headers"})

SENSITIVE_HEADER_NAMES = frozenset(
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

_CSRF_NAME_HINT = re.compile(r"csrf|xsrf|_token|authenticity", re.IGNORECASE)


class AuthError(Exception):
    """Levée lorsque la configuration ou l'exécution d'authentification échoue."""


def validate_secret_ref_format(ref: str) -> str:
    """Vérifie qu'une référence de secret n'est pas un mot de passe en clair."""
    cleaned = (ref or "").strip()
    if cleaned.startswith("env:") and len(cleaned) > 4:
        return cleaned
    if cleaned.startswith("keyring:") and "/" in cleaned[8:]:
        return cleaned
    raise AuthError(
        "Référence de secret invalide : utilisez `env:NOM_VARIABLE` ou "
        "`keyring:service/utilisateur` (jamais de secret en clair)."
    )


def resolve_secret_ref(ref: str) -> str:
    """Résout une référence ``env:VAR`` ou ``keyring:service/user``."""
    cleaned = validate_secret_ref_format(ref)
    if cleaned.startswith("env:"):
        var_name = cleaned[4:].strip()
        val = os.environ.get(var_name)
        if not val:
            raise AuthError(f"Variable d'environnement {var_name!r} absente ou vide.")
        return val

    service_user = cleaned[8:]
    service, username = service_user.split("/", 1)
    try:
        import keyring  # type: ignore[import-not-found]
    except ImportError as exc:  # pragma: no cover - dépendance optionnelle
        raise AuthError("Le module `keyring` est requis pour les références `keyring:`.") from exc

    val = keyring.get_password(service, username)
    if not val:
        raise AuthError(f"Secret introuvable dans le trousseau pour {service}/{username}.")
    return val


def resolve_optional_ref(ref: str | None) -> str:
    """Résout un identifiant utilisateur (``env:VAR`` ou valeur littérale non secrète)."""
    if not ref:
        return ""
    if ref.startswith("env:") or ref.startswith("keyring:"):
        return resolve_secret_ref(ref)
    return ref


def mask_headers_for_log(
    headers: dict[str, str] | None,
    extra_secrets: Iterable[str] = (),
) -> dict[str, str]:
    """Masque systématiquement les en-têtes sensibles et secrets connus (LOT-10)."""
    if not headers:
        return {}
    secrets = [s for s in extra_secrets if s]
    masked: dict[str, str] = {}
    for key, val in headers.items():
        if key.lower() in SENSITIVE_HEADER_NAMES:
            masked[key] = "[REDACTED]"
            continue
        out_val = val
        for secret in secrets:
            if secret in out_val:
                out_val = out_val.replace(secret, "[REDACTED]")
        masked[key] = out_val
    return masked


def _check_success_rule(rule: str | None, response: httpx.Response, login_url: str | None) -> tuple[bool, str]:
    """Évalue la règle de succès après soumission de l'authentification."""
    if response.status_code >= 400:
        return False, f"Statut HTTP {response.status_code} lors de l'authentification."

    final_url = str(response.url)
    body = response.text or ""
    if not rule:
        # Sans règle explicite : si redirigé hors de login_url ou 200 sans formulaire de login évident.
        if login_url and urlparse(final_url).path != urlparse(login_url).path:
            return True, "redirection hors page de connexion"
        return True, f"HTTP {response.status_code}"

    if ":" not in rule:
        if rule in body:
            return True, f"motif {rule!r} présent"
        return False, f"motif {rule!r} absent de la réponse"

    kind, arg = rule.split(":", 1)
    kind = kind.strip().lower()
    arg = arg.strip()

    if kind == "status":
        expected = int(arg)
        ok = response.status_code == expected
        return ok, f"statut={response.status_code} (attendu {expected})"
    if kind == "redirect":
        ok = arg in final_url
        return ok, f"url finale={final_url!r} (attendu contenant {arg!r})"
    if kind == "regex":
        ok = re.search(arg, body) is not None
        return ok, f"regex {arg!r} {'trouvée' if ok else 'absente'}"
    if kind == "not_regex":
        ok = re.search(arg, body) is None
        return ok, f"not_regex {arg!r} {'absente' if ok else 'encore présente'}"
    if kind == "selector":
        soup = BeautifulSoup(body, "html.parser")
        ok = bool(soup.select(arg))
        return ok, f"sélecteur {arg!r} {'trouvé' if ok else 'absent'}"

    raise AuthError(f"Règle de succès inconnue : {rule!r}")


@dataclass
class AuthResult:
    """Résultat d'une opération d'authentification (sans aucun secret)."""

    profile_name: str
    auth_type: str
    detail: str
    reauth_count: int = 0


class AuthSessionManager:
    """Gère l'amorçage et le renouvellement de session pour un `AuthProfile`."""

    def __init__(self, profile: AuthProfile) -> None:
        self.profile = profile
        self.authenticated_at: float | None = None
        self.reauth_count: int = 0
        self._resolved_secrets: list[str] = []

    def authenticate(self, client: httpx.Client) -> AuthResult:
        """Applique le profil d'authentification sur `client` (lève `AuthError` si échec)."""
        atype = self.profile.auth_type.lower()
        if atype not in SUPPORTED_AUTH_TYPES:
            raise AuthError(f"Type d'authentification non supporté : {atype!r}")

        secret = resolve_secret_ref(self.profile.secret_ref)
        username = resolve_optional_ref(self.profile.username_ref)
        self._resolved_secrets = [s for s in (secret,) if s]

        detail = ""
        if atype == "basic":
            token = base64.b64encode(f"{username}:{secret}".encode("utf-8")).decode("ascii")
            client.headers["Authorization"] = f"Basic {token}"
            detail = "En-tête Authorization Basic configuré"
        elif atype == "bearer":
            client.headers["Authorization"] = f"Bearer {secret}"
            detail = "En-tête Authorization Bearer configuré"
        elif atype == "cookie":
            cookie_name = (self.profile.header_name or "session").strip()
            client.cookies.set(cookie_name, secret)
            detail = f"Cookie {cookie_name!r} configuré"
        elif atype == "headers":
            header_name = (self.profile.header_name or "X-Auth-Token").strip()
            client.headers[header_name] = secret
            detail = f"En-tête {header_name!r} configuré"
        elif atype == "form":
            detail = self._authenticate_form(client, username, secret)

        # Pour les modes statiques avec login_url + success_rule, vérifier la session.
        if atype != "form" and self.profile.login_url:
            try:
                resp = client.get(self.profile.login_url)
            except httpx.HTTPError as exc:
                raise AuthError(f"Échec de vérification de session sur {self.profile.login_url} : {exc}") from exc
            ok, msg = _check_success_rule(self.profile.success_rule, resp, self.profile.login_url)
            if not ok:
                raise AuthError(f"Vérification de session échouée ({self.profile.name}) : {msg}")
            detail = f"{detail} ({msg})"

        self.authenticated_at = time.monotonic()
        return AuthResult(
            profile_name=self.profile.name,
            auth_type=atype,
            detail=detail,
            reauth_count=self.reauth_count,
        )

    def _authenticate_form(self, client: httpx.Client, username: str, secret: str) -> str:
        login_url = self.profile.login_url
        if not login_url:
            raise AuthError("Le mode `form` exige `login_url`.")
        user_field = self.profile.username_field or "username"
        pass_field = self.profile.password_field or "password"

        payload: dict[str, str] = {user_field: username, pass_field: secret}
        try:
            get_resp = client.get(login_url)
            soup = BeautifulSoup(get_resp.text or "", "html.parser")
            for hidden in soup.select("input[type='hidden'][name]"):
                name = str(hidden.get("name") or "")
                if name and _CSRF_NAME_HINT.search(name) and hidden.get("value") is not None:
                    payload.setdefault(name, str(hidden.get("value")))
            post_resp = client.post(login_url, data=payload, follow_redirects=True)
        except httpx.HTTPError as exc:
            raise AuthError(f"Erreur réseau lors de la connexion sur {login_url} : {exc}") from exc

        ok, msg = _check_success_rule(self.profile.success_rule, post_resp, login_url)
        if not ok:
            raise AuthError(f"Échec d'authentification formulaire ({self.profile.name}) : {msg}")
        return f"Connexion formulaire réussie ({msg})"

    def is_expired(self, response: RootResponse | None = None) -> bool:
        """Indique si la session doit être renouvelée (TTL ou réponse 401 / redirection login)."""
        if self.authenticated_at is None:
            return True
        if self.profile.ttl_seconds > 0 and (time.monotonic() - self.authenticated_at) >= self.profile.ttl_seconds:
            return True
        if response is not None:
            if response.status_code == 401:
                return True
            if self.profile.login_url:
                login_path = urlparse(self.profile.login_url).path
                final_path = urlparse(response.final_url).path
                if login_path and final_path == login_path and response.final_url != self.profile.login_url:
                    return True
        return False

    def ensure_authenticated(self, client: httpx.Client, response: RootResponse | None = None) -> bool:
        """Renouvelle la session si expirée ; retourne True si une ré-authentification a eu lieu."""
        if not self.is_expired(response):
            return False
        self.reauth_count += 1
        self.authenticate(client)
        return True


def create_auth_profile(
    session: Session,
    *,
    name: str,
    auth_type: str,
    target_pattern: str,
    secret_ref: str,
    login_url: str | None = None,
    username_field: str | None = None,
    password_field: str | None = None,
    username_ref: str | None = None,
    header_name: str | None = None,
    success_rule: str | None = None,
    ttl_seconds: int = 1800,
) -> AuthProfile:
    """Crée un profil d'authentification en validant l'absence de secret en clair."""
    atype = (auth_type or "").strip().lower()
    if atype not in SUPPORTED_AUTH_TYPES:
        raise AuthError(
            f"Type d'authentification inconnu {auth_type!r} "
            f"(attendus : {', '.join(sorted(SUPPORTED_AUTH_TYPES))})."
        )
    validate_secret_ref_format(secret_ref)
    if atype == "form" and not login_url:
        raise AuthError("Le type `form` nécessite `--login-url`.")
    if session.query(AuthProfile).filter_by(name=name).first() is not None:
        raise AuthError(f"Un profil nommé {name!r} existe déjà.")

    profile = AuthProfile(
        name=name.strip(),
        auth_type=atype,
        target_pattern=target_pattern.strip(),
        login_url=login_url.strip() if login_url else None,
        username_field=username_field,
        password_field=password_field,
        username_ref=username_ref,
        secret_ref=secret_ref.strip(),
        header_name=header_name,
        success_rule=success_rule,
        ttl_seconds=max(1, int(ttl_seconds)),
    )
    session.add(profile)
    session.commit()
    return profile


def get_auth_profile(session: Session, name_or_id: str | int) -> AuthProfile | None:
    """Récupère un `AuthProfile` par nom ou par identifiant."""
    if isinstance(name_or_id, int):
        return session.get(AuthProfile, name_or_id)
    raw = str(name_or_id).strip()
    if raw.isdigit():
        by_id = session.get(AuthProfile, int(raw))
        if by_id is not None:
            return by_id
    return session.query(AuthProfile).filter_by(name=raw).first()
