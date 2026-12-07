"""Tests des packs de règles versionnés et signés (LOT-09)."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

import tscan_cli.main as cli
from tscan_core.rule_engine import (
    DuplicateRuleIdError,
    PackVerificationError,
    SchemaVersionError,
    canonical_manifest_payload,
    compute_file_sha256,
    generate_pack_manifest,
    install_pack,
    load_pack_manifest,
    load_rule_packs,
    load_rules,
    verify_ed25519,
    verify_pack,
)
from tscan_core.rule_engine.packs import (
    _ED25519_L,
    _ed_base_point,
    _ed_encode_point,
    _ed_scalar_mult,
)

runner = CliRunner()


def _ed25519_keypair_and_sign(seed: bytes, message: bytes) -> tuple[str, str]:
    """Génère (pub_hex, sig_hex) Ed25519 RFC 8032 pour les tests."""
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    pub_bytes = _ed_encode_point(_ed_scalar_mult(_ed_base_point(), a))

    prefix = h[32:]
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _ED25519_L
    r_bytes = _ed_encode_point(_ed_scalar_mult(_ed_base_point(), r))
    k = (
        int.from_bytes(hashlib.sha512(r_bytes + pub_bytes + message).digest(), "little")
        % _ED25519_L
    )
    s = (r + k * a) % _ED25519_L
    sig_bytes = r_bytes + s.to_bytes(32, "little")
    return pub_bytes.hex(), sig_bytes.hex()


def _write_sample_rule(path: Path, rule_id: str, name: str = "Règle test") -> None:
    data = {
        "id": rule_id,
        "name": name,
        "category": "misconfig",
        "severity": "medium",
        "version": "1.0.0",
        "description": "Description test.",
        "detection": {"keywords": ["test"]},
        "validation": {"method": "passive", "description": "Passive."},
        "evidence_expected": ["Header"],
        "recommendation": "Corriger.",
        "references": ["https://owasp.org/"],
        "confidence": {"base_score": 0.5, "multi_source_bonus": 0.2},
    }
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")


def test_core_pack_manifest_and_legacy_load_rules() -> None:
    rules = load_rules()
    assert len(rules) == 55
    res = verify_pack(Path("rules"))
    assert res.verified_files == 55
    assert not res.signature_checked
    assert res.warnings


def test_ed25519_rfc8032_vector() -> None:
    # RFC 8032 §7.1 Test 1 (message vide)
    pub_hex = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    sig_hex = (
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    )
    assert verify_ed25519(pub_hex, b"", sig_hex)
    assert not verify_ed25519(pub_hex, b"alt", sig_hex)


def test_signed_pack_valid_and_tampered(tmp_path: Path) -> None:
    pack_dir = tmp_path / "pack1"
    pack_dir.mkdir()
    _write_sample_rule(pack_dir / "r1.yaml", "RULE-EXT-001")
    manifest = generate_pack_manifest(pack_dir, name="ext-pack", version="1.2.0")
    (pack_dir / "manifest.yaml").write_text(yaml.safe_dump(manifest, sort_keys=False), encoding="utf-8")

    loaded_manifest = load_pack_manifest(pack_dir)
    payload = canonical_manifest_payload(loaded_manifest)
    pub_hex, sig_hex = _ed25519_keypair_and_sign(b"\x01" * 32, payload)
    manifest["signature"] = sig_hex
    (pack_dir / "manifest.yaml").write_text(yaml.safe_dump(manifest, sort_keys=False), encoding="utf-8")

    res = verify_pack(pack_dir, public_key_hex=pub_hex)
    assert res.signature_checked
    assert res.verified_files == 1

    # Altération d'une règle après signature -> rejeté.
    _write_sample_rule(pack_dir / "r1.yaml", "RULE-EXT-001", name="Altérée")
    with pytest.raises(PackVerificationError):
        verify_pack(pack_dir, public_key_hex=pub_hex)


def test_pack_incomplete_duplicate_and_bad_schema(tmp_path: Path) -> None:
    pack = tmp_path / "bad_pack"
    pack.mkdir()
    _write_sample_rule(pack / "a.yaml", "RULE-DUP-001")
    _write_sample_rule(pack / "b.yaml", "RULE-DUP-001")
    manifest = {
        "name": "dup",
        "version": "1.0.0",
        "schema_version": "1.0",
        "rules": [
            {"id": "RULE-DUP-001", "file": "a.yaml", "sha256": compute_file_sha256(pack / "a.yaml")},
            {"id": "RULE-DUP-001", "file": "b.yaml", "sha256": compute_file_sha256(pack / "b.yaml")},
        ],
    }
    (pack / "manifest.yaml").write_text(yaml.safe_dump(manifest, sort_keys=False), encoding="utf-8")
    with pytest.raises(DuplicateRuleIdError):
        verify_pack(pack)

    # Schéma incompatible.
    manifest["schema_version"] = "99.0"
    (pack / "manifest.yaml").write_text(yaml.safe_dump(manifest, sort_keys=False), encoding="utf-8")
    with pytest.raises(SchemaVersionError):
        verify_pack(pack)

    # Fichier manquant (pack incomplet).
    (pack / "b.yaml").unlink()
    manifest["schema_version"] = "1.0"
    (pack / "manifest.yaml").write_text(yaml.safe_dump(manifest, sort_keys=False), encoding="utf-8")
    with pytest.raises(PackVerificationError):
        verify_pack(pack)


def test_load_multiple_packs_and_cli_install(tmp_path: Path) -> None:
    p1 = tmp_path / "p1"
    p2 = tmp_path / "p2"
    dest = tmp_path / "installed"
    p1.mkdir()
    p2.mkdir()
    _write_sample_rule(p1 / "r1.yaml", "RULE-P1-001")
    _write_sample_rule(p2 / "r2.yaml", "RULE-P2-001")
    for name, folder in (("p1", p1), ("p2", p2)):
        m = generate_pack_manifest(folder, name=name, version="1.0.0")
        (folder / "manifest.yaml").write_text(yaml.safe_dump(m, sort_keys=False), encoding="utf-8")

    combined = load_rule_packs([p1, p2])
    assert {r.id for r in combined} == {"RULE-P1-001", "RULE-P2-001"}

    res = install_pack(p1, dest)
    assert res.manifest.name == "p1"
    assert (dest / "p1" / "r1.yaml").is_file()

    cli_list = runner.invoke(cli.app, ["rules", "list", "--pack-dir", str(p1)])
    assert cli_list.exit_code == 0, cli_list.stdout
    assert "RULE-P1-001" in cli_list.stdout

    cli_verify = runner.invoke(cli.app, ["rules", "verify", "--pack-dir", str(p1)])
    assert cli_verify.exit_code == 0, cli_verify.stdout
    assert "valide" in cli_verify.stdout

    cli_inst = runner.invoke(
        cli.app, ["rules", "install", "--from", str(p2), "--to", str(dest)]
    )
    assert cli_inst.exit_code == 0, cli_inst.stdout
    assert (dest / "p2" / "r2.yaml").is_file()
