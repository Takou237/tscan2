"""Gestion des cibles, engagements et contrôle strict du périmètre (LOT-11, ES-01/ES-02)."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from urllib.parse import urlparse

from sqlalchemy.orm import Session

from tscan_core.models import Engagement, ScopeRule, Target
from tscan_core.recon.client import ReconError
from tscan_core.scan.config import DEFAULT_PORTS, ScanConfigError, validate_target


class ScopeViolationError(ReconError):
    """Levée lorsqu'une requête ou une redirection sort du périmètre autorisé (ES-02)."""


def normalize_host(host: str) -> str:
    """Normalise un nom d'hôte en minuscules + punycode ASCII (IDN)."""
    cleaned = (host or "").strip().rstrip(".").lower()
    if not cleaned:
        return ""
    try:
        return cleaned.encode("idna").decode("ascii")
    except UnicodeError:
        return cleaned


def normalize_target_url(url: str) -> tuple[str, str]:
    """Valide et normalise une URL cible (`url_normalisee`, `host_punycode`)."""
    normalized = validate_target(url)
    parsed = urlparse(normalized)
    host = normalize_host(parsed.hostname or "")
    port = f":{parsed.port}" if parsed.port else ""
    path = parsed.path or "/"
    return f"{parsed.scheme}://{host}{port}{path}", host


def _effective_port(parsed) -> int | None:
    if parsed.port is not None:
        return parsed.port
    return DEFAULT_PORTS.get(parsed.scheme)


@dataclass
class ScopePolicy:
    """Politique de périmètre appliquée avant chaque requête et après chaque redirection."""

    allow_rules: list[tuple[str, str, int | None]] = field(default_factory=list)
    exclude_rules: list[tuple[str, str, int | None]] = field(default_factory=list)
    audit_log: list[dict] = field(default_factory=list)

    @classmethod
    def from_engagement(cls, engagement: Engagement) -> ScopePolicy:
        allow_rules: list[tuple[str, str, int | None]] = []
        exclude_rules: list[tuple[str, str, int | None]] = []
        for rule in engagement.scope_rules or []:
            entry = (rule.pattern_type, rule.pattern, rule.port)
            if rule.rule_type == "exclude":
                exclude_rules.append(entry)
            else:
                allow_rules.append(entry)
        if not allow_rules and engagement.target is not None:
            parsed = urlparse(engagement.target.url)
            allow_rules.append(("host", normalize_host(engagement.target.host), _effective_port(parsed)))
        return cls(allow_rules=allow_rules, exclude_rules=exclude_rules)

    def _matches(self, pattern_type: str, pattern: str, rule_port: int | None, parsed) -> bool:
        req_host = normalize_host(parsed.hostname or "")
        req_port = _effective_port(parsed)
        req_path = parsed.path or "/"

        if rule_port is not None and req_port != rule_port:
            return False

        if pattern_type == "host":
            return req_host == normalize_host(pattern)
        if pattern_type == "subdomain":
            base = normalize_host(pattern.lstrip("*."))
            return req_host == base or req_host.endswith("." + base)
        if pattern_type == "path_prefix":
            pref = pattern if pattern.startswith("/") else "/" + pattern
            return req_path.startswith(pref)
        if pattern_type == "url_prefix":
            norm_url, _ = normalize_target_url(pattern)
            req_url = f"{parsed.scheme}://{req_host}{f':{parsed.port}' if parsed.port else ''}{req_path}"
            return req_url.startswith(norm_url.rstrip("/"))
        return False

    def check_url(self, url: str) -> tuple[bool, str]:
        """Vérifie si `url` est dans le périmètre et journalise tout refus."""
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            reason = f"Schéma ou hôte invalide : {url!r}"
            self._record_refusal(url, reason)
            return False, reason

        for ptype, pat, port in self.exclude_rules:
            if self._matches(ptype, pat, port, parsed):
                reason = f"URL exclue par règle {ptype}={pat!r}"
                self._record_refusal(url, reason)
                return False, reason

        if not self.allow_rules:
            return True, "ok"

        for ptype, pat, port in self.allow_rules:
            if self._matches(ptype, pat, port, parsed):
                return True, "ok"

        reason = f"URL hors périmètre autorisé : {url!r}"
        self._record_refusal(url, reason)
        return False, reason

    def _record_refusal(self, url: str, reason: str) -> None:
        self.audit_log.append(
            {
                "url": url,
                "reason": reason,
                "timestamp": datetime.now(UTC).isoformat(timespec="seconds"),
            }
        )


def validate_engagement_active(engagement: Engagement, *, now: datetime | None = None) -> None:
    """Vérifie qu'un engagement est dans sa fenêtre de validité (ES-01)."""
    ref = now or datetime.now(UTC)
    if ref.tzinfo is None:
        ref = ref.replace(tzinfo=UTC)
    vf = engagement.valid_from.replace(tzinfo=UTC) if engagement.valid_from.tzinfo is None else engagement.valid_from
    vu = engagement.valid_until.replace(tzinfo=UTC) if engagement.valid_until.tzinfo is None else engagement.valid_until
    if ref < vf:
        raise ScanConfigError(
            f"Engagement #{engagement.id} ({engagement.mandate_ref}) pas encore actif "
            f"(débute le {vf.isoformat()})."
        )
    if ref > vu:
        raise ScanConfigError(
            f"Engagement #{engagement.id} ({engagement.mandate_ref}) expiré depuis le "
            f"{vu.isoformat()} (ES-01)."
        )


def create_target(
    session: Session,
    url: str,
    *,
    tags: str | None = None,
    criticality: str = "medium",
    owner: str | None = None,
) -> Target:
    """Enregistre une cible normalisée en base (ou lève ValueError si déjà présente)."""
    norm_url, host = normalize_target_url(url)
    existing = session.query(Target).filter_by(url=norm_url).first()
    if existing is not None:
        raise ValueError(f"Cible déjà enregistrée : {norm_url} (#{existing.id}).")
    target = Target(
        url=norm_url,
        host=host,
        tags=tags,
        criticality=criticality.lower(),
        owner=owner,
    )
    session.add(target)
    session.commit()
    return target


def create_engagement(
    session: Session,
    *,
    mandate_ref: str,
    client_name: str,
    authorized_by: str,
    valid_from: datetime,
    valid_until: datetime,
    target_id: int | None = None,
    max_rps: float | None = None,
    notes: str | None = None,
    rules: list[tuple[str, str, str, int | None]] | None = None,
) -> Engagement:
    """Crée un engagement et ses règles de périmètre (`(rule_type, pattern_type, pattern, port)`)."""
    if valid_until <= valid_from:
        raise ValueError("`valid_until` doit être postérieur à `valid_from`.")
    if target_id is not None and session.get(Target, target_id) is None:
        raise ValueError(f"Cible #{target_id} introuvable.")

    engagement = Engagement(
        target_id=target_id,
        mandate_ref=mandate_ref,
        client_name=client_name,
        authorized_by=authorized_by,
        valid_from=valid_from,
        valid_until=valid_until,
        max_rps=max_rps,
        notes=notes,
    )
    session.add(engagement)
    session.flush()

    for rule_type, pattern_type, pattern, port in rules or []:
        session.add(
            ScopeRule(
                engagement_id=engagement.id,
                rule_type=rule_type,
                pattern_type=pattern_type,
                pattern=pattern,
                port=port,
            )
        )
    session.commit()
    return engagement
