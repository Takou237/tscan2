"""Gestion des packs de règles versionnés et signés (LOT-09).

Permet de distribuer des packs de règles YAML indépendamment du code avec :
- un manifeste ``manifest.yaml`` (nom, version, version de schéma, empreintes SHA-256),
- une signature optionnelle Ed25519 vérifiée contre une clé publique configurée,
- la détection des doublons de ``RULE_ID`` et des incompatibilités de schéma,
- aucune exécution de code provenant d'un pack (données déclaratives uniquement, I1).
"""

from __future__ import annotations

import hashlib
import json
import shutil
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from tscan_core.rule_engine.loader import DEFAULT_RULES_DIR, load_rules
from tscan_core.rule_engine.schema import (
    RULE_SCHEMA_VERSION,
    SUPPORTED_SCHEMA_VERSIONS,
    RuleDefinition,
    RulePackEntry,
    RulePackManifest,
)


class PackError(Exception):
    """Erreur de base liée à un pack de règles."""


class PackVerificationError(PackError):
    """Levée lorsqu'un pack échoue à la vérification d'intégrité ou de signature."""


class DuplicateRuleIdError(PackError):
    """Levée lorsque deux règles partagent le même ``RULE_ID``."""


class SchemaVersionError(PackError):
    """Levée lorsque la version de schéma du manifeste n'est pas supportée."""


@dataclass
class PackVerificationResult:
    """Résultat de la vérification d'un pack de règles."""

    manifest: RulePackManifest
    verified_files: int
    signature_checked: bool
    warnings: list[str] = field(default_factory=list)


def compute_file_sha256(path: Path) -> str:
    """Calcule l'empreinte SHA-256 hexadécimale d'un fichier."""
    h = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def canonical_manifest_payload(manifest: RulePackManifest) -> bytes:
    """Sérialisation canonique (hors signature) utilisée pour la signature Ed25519."""
    payload = {
        "name": manifest.name,
        "version": manifest.version,
        "schema_version": manifest.schema_version,
        "rules": [
            {"file": entry.file, "sha256": entry.sha256, **({"id": entry.id} if entry.id else {})}
            for entry in manifest.rules
        ],
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


# --- Vérification Ed25519 (RFC 8032 §5.1.7, sans dépendance externe) ---

_ED25519_Q = 2**255 - 19
_ED25519_L = 2**252 + 27742317777372353535851937790883648493
_ED25519_D = (-121665 * pow(121666, _ED25519_Q - 2, _ED25519_Q)) % _ED25519_Q
_ED25519_I = pow(2, (_ED25519_Q - 1) // 4, _ED25519_Q)


def _ed_recover_x(y: int, sign: int) -> int | None:
    if y >= _ED25519_Q:
        return None
    x2 = ((y * y - 1) * pow(_ED25519_D * y * y + 1, _ED25519_Q - 2, _ED25519_Q)) % _ED25519_Q
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_ED25519_Q + 3) // 8, _ED25519_Q)
    if (x * x - x2) % _ED25519_Q != 0:
        x = (x * _ED25519_I) % _ED25519_Q
    if (x * x - x2) % _ED25519_Q != 0:
        return None
    if (x & 1) != sign:
        x = _ED25519_Q - x
    return x


def _ed_decode_point(data: bytes) -> tuple[int, int, int, int] | None:
    if len(data) != 32:
        return None
    y = int.from_bytes(data, "little") & ((1 << 255) - 1)
    sign = data[31] >> 7
    x = _ed_recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, (x * y) % _ED25519_Q)


def _ed_point_add(
    p: tuple[int, int, int, int], q: tuple[int, int, int, int]
) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = ((y1 - x1) * (y2 - x2)) % _ED25519_Q
    b = ((y1 + x1) * (y2 + x2)) % _ED25519_Q
    c = (2 * _ED25519_D * t1 * t2) % _ED25519_Q
    d = (2 * z1 * z2) % _ED25519_Q
    e = (b - a) % _ED25519_Q
    f = (d - c) % _ED25519_Q
    g = (d + c) % _ED25519_Q
    h = (b + a) % _ED25519_Q
    return (
        (e * f) % _ED25519_Q,
        (g * h) % _ED25519_Q,
        (f * g) % _ED25519_Q,
        (e * h) % _ED25519_Q,
    )


def _ed_scalar_mult(p: tuple[int, int, int, int], s: int) -> tuple[int, int, int, int]:
    res = (0, 1, 1, 0)
    addend = p
    while s > 0:
        if s & 1:
            res = _ed_point_add(res, addend)
        addend = _ed_point_add(addend, addend)
        s >>= 1
    return res


def _ed_encode_point(p: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = p
    zi = pow(z, _ED25519_Q - 2, _ED25519_Q)
    xp = (x * zi) % _ED25519_Q
    yp = (y * zi) % _ED25519_Q
    enc = bytearray(yp.to_bytes(32, "little"))
    enc[31] |= (xp & 1) << 7
    return bytes(enc)


def _ed_base_point() -> tuple[int, int, int, int]:
    by = (4 * pow(5, _ED25519_Q - 2, _ED25519_Q)) % _ED25519_Q
    bx = _ed_recover_x(by, 0)
    assert bx is not None
    return (bx, by, 1, (bx * by) % _ED25519_Q)


def verify_ed25519(public_key_hex: str, message: bytes, signature_hex: str) -> bool:
    """Vérifie une signature Ed25519 (clé publique 32 octets et signature 64 octets en hex)."""
    try:
        pub_bytes = bytes.fromhex(public_key_hex.strip())
        sig_bytes = bytes.fromhex(signature_hex.strip())
    except ValueError:
        return False
    if len(pub_bytes) != 32 or len(sig_bytes) != 64:
        return False

    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        key = Ed25519PublicKey.from_public_bytes(pub_bytes)
        try:
            key.verify(sig_bytes, message)
            return True
        except InvalidSignature:
            return False
    except ImportError:
        pass

    a_pt = _ed_decode_point(pub_bytes)
    r_bytes = sig_bytes[:32]
    r_pt = _ed_decode_point(r_bytes)
    s = int.from_bytes(sig_bytes[32:], "little")
    if a_pt is None or r_pt is None or s >= _ED25519_L:
        return False

    h = int.from_bytes(hashlib.sha512(r_bytes + pub_bytes + message).digest(), "little") % _ED25519_L
    lhs = _ed_scalar_mult(_ed_base_point(), s)
    rhs = _ed_point_add(r_pt, _ed_scalar_mult(a_pt, h))
    return _ed_encode_point(lhs) == _ed_encode_point(rhs)


def load_pack_manifest(pack_dir: Path | str) -> RulePackManifest:
    """Charge et valide la structure de ``<pack_dir>/manifest.yaml``."""
    manifest_path = Path(pack_dir) / "manifest.yaml"
    if not manifest_path.is_file():
        raise PackVerificationError(f"Manifeste introuvable : {manifest_path}")
    try:
        data = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise PackVerificationError(f"Manifeste YAML invalide ({manifest_path}) : {exc}") from exc

    if not isinstance(data, dict):
        raise PackVerificationError(f"Manifeste mal formé dans {manifest_path}")

    try:
        schema_version = str(data["schema_version"])
        name = str(data["name"])
        version = str(data["version"])
        raw_rules = data.get("rules")
    except KeyError as exc:
        raise PackVerificationError(f"Champ manquant dans {manifest_path} : {exc}") from exc

    if schema_version not in SUPPORTED_SCHEMA_VERSIONS:
        raise SchemaVersionError(
            f"Version de schéma non supportée : {schema_version!r} "
            f"(supportées : {', '.join(sorted(SUPPORTED_SCHEMA_VERSIONS))})."
        )
    if not isinstance(raw_rules, list):
        raise PackVerificationError(f"Le champ 'rules' doit être une liste dans {manifest_path}")

    entries: list[RulePackEntry] = []
    for item in raw_rules:
        if not isinstance(item, dict) or "file" not in item or "sha256" not in item:
            raise PackVerificationError(f"Entrée de règle invalide dans {manifest_path} : {item!r}")
        entries.append(
            RulePackEntry(
                file=str(item["file"]),
                sha256=str(item["sha256"]).lower(),
                id=str(item["id"]) if item.get("id") is not None else None,
            )
        )

    sig = data.get("signature")
    return RulePackManifest(
        name=name,
        version=version,
        schema_version=schema_version,
        rules=entries,
        signature=str(sig) if sig else None,
    )


def verify_pack(
    pack_dir: Path | str,
    *,
    public_key_hex: str | None = None,
) -> PackVerificationResult:
    """Vérifie intégrité (SHA-256), schéma, doublons et signature optionnelle d'un pack."""
    pack_path = Path(pack_dir)
    manifest = load_pack_manifest(pack_path)
    warnings: list[str] = []

    if public_key_hex:
        if not manifest.signature:
            raise PackVerificationError(
                f"Le pack {manifest.name!r} n'est pas signé alors qu'une clé publique est configurée."
            )
        payload = canonical_manifest_payload(manifest)
        if not verify_ed25519(public_key_hex, payload, manifest.signature):
            raise PackVerificationError(
                f"Signature Ed25519 invalide pour le pack {manifest.name!r} (pack altéré ou mauvaise clé)."
            )
        signature_checked = True
    else:
        signature_checked = False
        warnings.append(
            "Aucune clé publique configurée : vérification de signature ignorée (empreintes vérifiées)."
        )

    seen_files: set[str] = set()
    for entry in manifest.rules:
        if entry.file in seen_files:
            raise PackVerificationError(f"Fichier déclaré en double dans le manifeste : {entry.file}")
        seen_files.add(entry.file)
        rule_file = (pack_path / entry.file).resolve()
        if not rule_file.is_relative_to(pack_path.resolve()):
            raise PackVerificationError(f"Chemin de règle hors du pack : {entry.file}")
        if not rule_file.is_file():
            raise PackVerificationError(f"Fichier de règle manquant : {entry.file}")
        actual = compute_file_sha256(rule_file)
        if actual != entry.sha256:
            raise PackVerificationError(
                f"Empreinte SHA-256 invalide pour {entry.file} "
                f"(attendu {entry.sha256}, obtenu {actual})."
            )

    loaded = load_rules(pack_path)
    loaded_files = {Path(r.source_file).name for r in loaded}
    missing_from_manifest = loaded_files - seen_files
    if missing_from_manifest:
        raise PackVerificationError(
            f"Fichiers YAML non déclarés dans le manifeste : {sorted(missing_from_manifest)}"
        )

    seen_ids: set[str] = set()
    for rule in loaded:
        if rule.id in seen_ids:
            raise DuplicateRuleIdError(f"Identifiant RULE_ID en doublon dans le pack : {rule.id}")
        seen_ids.add(rule.id)

    return PackVerificationResult(
        manifest=manifest,
        verified_files=len(manifest.rules),
        signature_checked=signature_checked,
        warnings=warnings,
    )


def install_pack(
    source_dir: Path | str,
    dest_root: Path | str,
    *,
    public_key_hex: str | None = None,
) -> PackVerificationResult:
    """Vérifie puis installe un pack de règles dans ``<dest_root>/<manifest.name>``."""
    src = Path(source_dir)
    verification = verify_pack(src, public_key_hex=public_key_hex)

    target_dir = Path(dest_root) / verification.manifest.name
    if target_dir.exists():
        shutil.rmtree(target_dir)
    target_dir.mkdir(parents=True, exist_ok=True)

    shutil.copy2(src / "manifest.yaml", target_dir / "manifest.yaml")
    for entry in verification.manifest.rules:
        shutil.copy2(src / entry.file, target_dir / entry.file)

    return verification


def load_rule_packs(
    pack_dirs: list[Path | str] | None = None,
    *,
    public_key_hex: str | None = None,
) -> list[RuleDefinition]:
    """Charge plusieurs packs de règles en vérifiant les doublons de ``RULE_ID``."""
    dirs = [Path(d) for d in (pack_dirs or [DEFAULT_RULES_DIR])]
    all_rules: list[RuleDefinition] = []
    seen_ids: dict[str, str] = {}

    for pack_dir in dirs:
        if (pack_dir / "manifest.yaml").is_file():
            verify_pack(pack_dir, public_key_hex=public_key_hex)
        for rule in load_rules(pack_dir):
            if rule.id in seen_ids:
                raise DuplicateRuleIdError(
                    f"Doublon RULE_ID {rule.id!r} entre {seen_ids[rule.id]} et {rule.source_file}."
                )
            seen_ids[rule.id] = rule.source_file
            all_rules.append(rule)

    return all_rules


def generate_pack_manifest(
    pack_dir: Path | str,
    *,
    name: str = "tscan-core",
    version: str = "0.1.0",
) -> dict:
    """Génère le dictionnaire d'un ``manifest.yaml`` pour un dossier de règles."""
    pack_path = Path(pack_dir)
    rules = load_rules(pack_path)
    entries = []
    for rule in sorted(rules, key=lambda r: Path(r.source_file).name):
        file_path = Path(rule.source_file)
        entries.append(
            {
                "id": rule.id,
                "file": file_path.name,
                "sha256": compute_file_sha256(file_path),
            }
        )
    return {
        "name": name,
        "version": version,
        "schema_version": RULE_SCHEMA_VERSION,
        "rules": entries,
    }
