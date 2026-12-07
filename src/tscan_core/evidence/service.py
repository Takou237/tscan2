"""Service d'export et de purge des preuves enrichies (HAR 1.2 + captures optionnelles, LOT-06)."""

from __future__ import annotations

import hashlib
import json
import shutil
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import urlparse

from sqlalchemy.orm import Session

from tscan_core.app_paths import data_root
from tscan_core.evidence.har import (
    build_har,
    finding_to_har_inputs,
    records_to_har_inputs,
)
from tscan_core.models import Evidence, EvidenceType, Finding
from tscan_core.scan.request_log import RequestHistory

DEFAULT_RETENTION_DAYS = 90

CAPTURE_POLICY_NOTICE = (
    "Politique de preuves (LOT-06) : captures d'écran strictement opt-in (Playwright "
    "optionnel [capture]), requêtes bornées à l'hôte cible autorisé, en-têtes "
    "d'authentification/cookies et paramètres sensibles masqués ([REDACTED]) dans "
    "les exports HAR 1.2, rétention par défaut de 90 jours."
)


@dataclass(frozen=True)
class CaptureResult:
    """Résultat d'une tentative de capture d'écran (dégradation gracieuse sans Playwright)."""

    captured: bool
    path: Path | None
    reason: str


@dataclass(frozen=True)
class EvidenceExportResult:
    """Résultat de l'export de preuves pour un constat."""

    finding_id: int
    directory: Path
    har_path: Path
    manifest_path: Path
    screenshot_path: Path | None
    entry_count: int
    notes: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class PruneResult:
    """Bilan d'une purge des preuves expirées."""

    deleted_files: int
    deleted_dirs: int
    removed_db_rows: int
    cutoff_iso: str


def default_evidence_root() -> Path:
    """Répertoire racine par défaut pour les preuves enrichies (`data_root()/evidence`)."""
    return data_root() / "evidence"


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def capture_screenshot(
    url: str,
    output_path: Path,
    *,
    timeout_ms: int = 10_000,
    allowed_hosts: set[str] | None = None,
) -> CaptureResult:
    """Capture une page cible via Playwright si installé, sinon se dégrade proprement.

    Aucune ressource tierce hors `allowed_hosts` n'est chargée (I2 / ES-02).
    """
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return CaptureResult(captured=False, path=None, reason="URL non HTTP(S) ignorée pour capture.")

    target_host = (parsed.hostname or "").lower()
    hosts = {h.lower() for h in allowed_hosts} if allowed_hosts else {target_host}
    if target_host not in hosts:
        return CaptureResult(
            captured=False,
            path=None,
            reason=f"Hôte {target_host!r} hors périmètre autorisé pour la capture.",
        )

    try:
        from playwright.sync_api import sync_playwright  # type: ignore[import-not-found]
    except ImportError:
        return CaptureResult(
            captured=False,
            path=None,
            reason="Playwright non installé (dépendance optionnelle [capture]) — capture ignorée.",
        )

    output_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            try:
                page = browser.new_page()

                def _route_guard(route) -> None:
                    req_host = (urlparse(route.request.url).hostname or "").lower()
                    if req_host in hosts:
                        route.continue_()
                    else:
                        route.abort()

                page.route("**/*", _route_guard)
                page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)
                page.screenshot(path=str(output_path), full_page=True)
            finally:
                browser.close()
        return CaptureResult(captured=True, path=output_path, reason="Capture enregistrée.")
    except Exception as exc:  # noqa: BLE001 - capture optionnelle, jamais bloquante
        return CaptureResult(
            captured=False,
            path=None,
            reason=f"Capture impossible : {exc}",
        )


def _upsert_file_evidence(
    session: Session,
    finding_id: int,
    evidence_type: EvidenceType,
    file_path: Path,
) -> None:
    """Enregistre `Evidence.content_path` sans dupliquer les lignes existantes."""
    path_str = str(file_path)
    existing = (
        session.query(Evidence)
        .filter_by(finding_id=finding_id, evidence_type=evidence_type, content_path=path_str)
        .first()
    )
    if existing is None:
        session.add(
            Evidence(
                finding_id=finding_id,
                evidence_type=evidence_type,
                content_path=path_str,
                content_text=None,
            )
        )


def export_finding_evidence(
    session: Session,
    finding_id: int,
    *,
    request_history: RequestHistory | None = None,
    include_screenshot: bool = False,
    retention_days: int = DEFAULT_RETENTION_DAYS,
    evidence_root: Path | None = None,
) -> EvidenceExportResult:
    """Exporte les preuves d'un constat (`evidence.har`, capture optionnelle, `manifest.json`)."""
    finding = session.get(Finding, finding_id)
    if finding is None:
        raise ValueError(f"Constat #{finding_id} introuvable.")

    root = evidence_root or default_evidence_root()
    target_dir = root / str(finding_id)
    target_dir.mkdir(parents=True, exist_ok=True)

    har_inputs = []
    if request_history is not None:
        har_inputs.extend(records_to_har_inputs(request_history))
    har_inputs.extend(finding_to_har_inputs(finding))

    har_doc = build_har(har_inputs)
    har_path = target_dir / "evidence.har"
    har_path.write_text(json.dumps(har_doc, indent=2, ensure_ascii=False), encoding="utf-8")
    _upsert_file_evidence(session, finding_id, EvidenceType.REQUEST_RESPONSE, har_path)

    now_iso = datetime.now(UTC).isoformat()
    files_meta: list[dict] = [
        {
            "filename": har_path.name,
            "type": "har",
            "sha256": _sha256_file(har_path),
            "size_bytes": har_path.stat().st_size,
            "created_at": now_iso,
        }
    ]
    notes: list[str] = []
    screenshot_path: Path | None = None

    if include_screenshot:
        url = finding.matched_at or (finding.scan.target if finding.scan else "")
        allowed = set()
        for candidate in (finding.matched_at, finding.scan.target if finding.scan else None):
            if candidate:
                h = urlparse(candidate).hostname
                if h:
                    allowed.add(h.lower())
        png_path = target_dir / "screenshot.png"
        cap = capture_screenshot(url, png_path, allowed_hosts=allowed or None)
        if cap.captured and cap.path is not None:
            screenshot_path = cap.path
            _upsert_file_evidence(session, finding_id, EvidenceType.SCREENSHOT, cap.path)
            files_meta.append(
                {
                    "filename": cap.path.name,
                    "type": "screenshot",
                    "sha256": _sha256_file(cap.path),
                    "size_bytes": cap.path.stat().st_size,
                    "created_at": now_iso,
                }
            )
        else:
            notes.append(cap.reason)

    manifest_path = target_dir / "manifest.json"
    manifest = {
        "schema_version": "1.0",
        "finding_id": finding.id,
        "scan_id": finding.scan_id,
        "created_at": now_iso,
        "retention_days": retention_days,
        "capture_policy": CAPTURE_POLICY_NOTICE,
        "files": files_meta,
        "notes": notes,
    }
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
    session.commit()

    return EvidenceExportResult(
        finding_id=finding.id,
        directory=target_dir,
        har_path=har_path,
        manifest_path=manifest_path,
        screenshot_path=screenshot_path,
        entry_count=len(har_doc["log"]["entries"]),
        notes=notes,
    )


def _dir_timestamp(folder: Path) -> datetime:
    manifest_path = folder / "manifest.json"
    if manifest_path.is_file():
        try:
            data = json.loads(manifest_path.read_text(encoding="utf-8"))
            raw = data.get("created_at")
            if isinstance(raw, str):
                dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=UTC)
                return dt
        except (ValueError, OSError):
            pass
    return datetime.fromtimestamp(folder.stat().st_mtime, tz=UTC)


def prune_evidence(
    session: Session,
    *,
    older_than_days: int,
    evidence_root: Path | None = None,
    now: datetime | None = None,
) -> PruneResult:
    """Supprime les dossiers de preuves expirés et nettoie les `Evidence` orphelines."""
    if older_than_days < 0:
        raise ValueError("`older_than_days` doit être >= 0.")

    ref_now = now or datetime.now(UTC)
    if ref_now.tzinfo is None:
        ref_now = ref_now.replace(tzinfo=UTC)
    cutoff = ref_now - timedelta(days=older_than_days)

    root = evidence_root or default_evidence_root()
    deleted_files = 0
    deleted_dirs = 0
    deleted_paths: set[str] = set()

    if root.is_dir():
        for entry in sorted(root.iterdir()):
            if not entry.is_dir():
                continue
            if _dir_timestamp(entry) <= cutoff:
                for child in entry.rglob("*"):
                    if child.is_file():
                        deleted_paths.add(str(child))
                        deleted_files += 1
                shutil.rmtree(entry)
                deleted_dirs += 1

    removed_db_rows = 0
    if deleted_paths or root.is_dir():
        rows = session.query(Evidence).filter(Evidence.content_path.isnot(None)).all()
        for row in rows:
            cpath = row.content_path or ""
            if cpath in deleted_paths:
                session.delete(row)
                removed_db_rows += 1
            else:
                try:
                    p = Path(cpath)
                    if root.resolve() in p.resolve().parents and not p.exists():
                        session.delete(row)
                        removed_db_rows += 1
                except OSError:
                    pass
        if removed_db_rows:
            session.commit()

    return PruneResult(
        deleted_files=deleted_files,
        deleted_dirs=deleted_dirs,
        removed_db_rows=removed_db_rows,
        cutoff_iso=cutoff.isoformat(),
    )
