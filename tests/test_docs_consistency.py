"""Tests de cohérence documentaire, versions et ADR (LOT-27)."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_docs_consistency_script_passes() -> None:
    proc = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "check_docs_consistency.py")],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"Échec cohérence doc:\n{proc.stdout}\n{proc.stderr}"


def test_adr_directory_and_template_present() -> None:
    adr_dir = ROOT / "docs" / "adr"
    assert (adr_dir / "README.md").is_file()
    assert (adr_dir / "0000-template.md").is_file()
    adrs = [p for p in adr_dir.glob("[0-9]*.md") if p.name != "0000-template.md"]
    assert len(adrs) >= 3
