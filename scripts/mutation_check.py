"""Tests de mutation ciblés sur le cœur métier tscan_core (LOT-25).

Copie `src/` dans un dossier temporaire isolé (sans jamais modifier le code
source réel) et applique des mutants critiques sur :
- `tscan_core/status.py`
- `tscan_core/correlation/scoring.py`
- `tscan_core/risk/model.py`
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


@dataclass(frozen=True)
class Mutant:
    name: str
    rel_path: str
    target: str
    replacement: str
    test_file: str


MUTANTS: tuple[Mutant, ...] = (
    Mutant(
        name="status.confirmed_score_095_to_050",
        rel_path="tscan_core/status.py",
        target="FindingStatus.CONFIRMED: 0.95,",
        replacement="FindingStatus.CONFIRMED: 0.50,",
        test_file="tests/test_status_history.py",
    ),
    Mutant(
        name="status.fp_score_000_to_050",
        rel_path="tscan_core/status.py",
        target="FindingStatus.FALSE_POSITIVE: 0.0,",
        replacement="FindingStatus.FALSE_POSITIVE: 0.50,",
        test_file="tests/test_status_history.py",
    ),
    Mutant(
        name="scoring.rule_id_resolution_bypass",
        rel_path="tscan_core/correlation/scoring.py",
        target="if rules_by_id and finding.rule_id in rules_by_id:",
        replacement="if False and rules_by_id and finding.rule_id in rules_by_id:",
        test_file="tests/test_correlation.py",
    ),
    Mutant(
        name="risk.critical_threshold_80_to_99",
        rel_path="tscan_core/risk/model.py",
        target="if score >= 80.0:",
        replacement="if score >= 99.0:",
        test_file="tests/test_risk_v2.py",
    ),
    Mutant(
        name="risk.sla_breached_lt_to_gt",
        rel_path="tscan_core/risk/model.py",
        target="elif remaining < 0:",
        replacement="elif remaining > 99999:",
        test_file="tests/test_risk_v2.py",
    ),
)


def run_mutation_suite(root: Path = ROOT) -> tuple[int, int, list[str]]:
    killed = 0
    survived: list[str] = []

    with tempfile.TemporaryDirectory(prefix="tscan_mut_") as tmp_dir:
        tmp_src = Path(tmp_dir) / "src"
        shutil.copytree(root / "src", tmp_src)

        for mutant in MUTANTS:
            target_file = tmp_src / mutant.rel_path
            original = target_file.read_text(encoding="utf-8")
            assert mutant.target in original, f"Cible introuvable pour mutant {mutant.name}"
            target_file.write_text(
                original.replace(mutant.target, mutant.replacement, 1),
                encoding="utf-8",
            )
            env = os.environ.copy()
            env["PYTHONPATH"] = str(tmp_src)
            env["QT_QPA_PLATFORM"] = "offscreen"
            try:
                proc = subprocess.run(
                    [sys.executable, "-m", "pytest", mutant.test_file, "-q", "-x"],
                    cwd=str(root),
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
            finally:
                target_file.write_text(original, encoding="utf-8")

            if proc.returncode != 0:
                killed += 1
            else:
                survived.append(mutant.name)

    return killed, len(MUTANTS), survived


def main() -> int:
    killed, total, survived = run_mutation_suite(ROOT)
    print(f"Mutation testing tscan_core : {killed}/{total} mutants tués.")
    if survived:
        print(f"[ERREUR] Mutants survivants : {survived}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
