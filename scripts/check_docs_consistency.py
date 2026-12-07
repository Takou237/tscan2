"""Vérification automatique de cohérence documentaire et compteurs (LOT-27)."""

from __future__ import annotations

import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
_COUNTERS_RE = re.compile(
    r"(<!-- TSCAN:COUNTERS:START -->\s*)(.*?)(\s*<!-- TSCAN:COUNTERS:END -->)",
    re.DOTALL,
)
_MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)]+)\)")


def collect_counters(root: Path = ROOT) -> dict[str, int]:
    """Calcule les compteurs réels depuis l'arborescence du code."""
    rules = [
        p
        for p in (root / "rules").glob("*.yaml")
        if p.name != "manifest.yaml"
    ]
    detections = [
        p
        for p in (root / "src" / "tscan_core" / "scan" / "detections").glob("*.py")
        if p.name != "__init__.py"
    ]
    test_files = list((root / "tests").glob("test_*.py"))
    adrs = [
        p
        for p in (root / "docs" / "adr").glob("[0-9]*.md")
        if p.name != "0000-template.md"
    ]
    return {
        "rules": len(rules),
        "detections": len(detections),
        "test_files": len(test_files),
        "adrs": len(adrs),
    }


def read_project_version(root: Path = ROOT) -> str:
    data = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    return str(data["project"]["version"])


def expected_counters_line(version: str, counters: dict[str, int]) -> str:
    return (
        f"✅ **Version {version} — Phases A (0.2.0) et B (0.3.0) livrées** : "
        f"**{counters['rules']}** règles YAML (`rules/`), "
        f"**{counters['detections']}** modules de détection (`src/tscan_core/scan/detections/`), "
        f"**{counters['test_files']}** fichiers de tests (`tests/test_*.py`), "
        f"**{counters['adrs']}** ADR (`docs/adr/`)."
    )


def check_versions(root: Path = ROOT) -> list[str]:
    errors: list[str] = []
    version = read_project_version(root)

    vi_path = root / "version_info.txt"
    if vi_path.exists():
        vi_text = vi_path.read_text(encoding="utf-8")
        for field in ("FileVersion", "ProductVersion"):
            if f'StringStruct("{field}", "{version}")' not in vi_text:
                errors.append(f"version_info.txt : {field} != {version!r}")

    iss_path = root / "installer" / "tscan.iss"
    if iss_path.exists():
        iss_text = iss_path.read_text(encoding="utf-8")
        if f'#define MyAppVersion "{version}"' not in iss_text:
            errors.append(f"installer/tscan.iss : MyAppVersion != {version!r}")

    return errors


def check_links(root: Path = ROOT) -> list[str]:
    errors: list[str] = []
    md_files = [root / "README.md", root / "rules" / "README.md"]
    md_files.extend(sorted((root / "docs" / "adr").glob("*.md")))

    for md_file in md_files:
        if not md_file.exists():
            continue
        text = md_file.read_text(encoding="utf-8")
        for match in _MD_LINK_RE.finditer(text):
            target = match.group(1).strip()
            if target.startswith(("http://", "https://", "mailto:", "#", "file://")):
                continue
            clean = target.split("#", 1)[0]
            if not clean:
                continue
            resolved = (md_file.parent / clean).resolve()
            if not resolved.exists():
                rel = md_file.relative_to(root)
                errors.append(f"{rel} : lien cassé vers {target!r}")
    return errors


def check_readme_counters(root: Path = ROOT, *, update: bool = False) -> list[str]:
    readme_path = root / "README.md"
    text = readme_path.read_text(encoding="utf-8")
    match = _COUNTERS_RE.search(text)
    if match is None:
        return ["README.md : bloc TSCAN:COUNTERS manquant"]

    version = read_project_version(root)
    counters = collect_counters(root)
    expected = expected_counters_line(version, counters)
    current = match.group(2).strip()
    if current == expected:
        return []

    if update:
        updated = _COUNTERS_RE.sub(rf"\1{expected}\3", text, count=1)
        readme_path.write_text(updated, encoding="utf-8")
        return []

    return [f"README.md : compteurs obsolètes ({current!r} != {expected!r})"]


def run_all_checks(root: Path = ROOT, *, update: bool = False) -> list[str]:
    errors: list[str] = []
    errors.extend(check_versions(root))
    errors.extend(check_links(root))
    errors.extend(check_readme_counters(root, update=update))
    return errors


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    update = "--update" in args
    errors = run_all_checks(ROOT, update=update)
    if errors:
        for err in errors:
            print(f"[ERREUR] {err}", file=sys.stderr)
        return 1
    counters = collect_counters(ROOT)
    version = read_project_version(ROOT)
    print(f"Cohérence documentaire OK (v{version}, {counters}).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
