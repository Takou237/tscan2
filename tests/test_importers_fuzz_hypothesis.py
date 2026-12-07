"""Fuzzing Hypothesis des 8 parseurs d'import et détection auto (LOT-26)."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from tscan_core.db import get_engine, get_session, init_db
from tscan_core.importers.service import SUPPORTED_FORMATS, import_file

_FUZZ_DIR = tempfile.TemporaryDirectory(prefix="tscan_fuzz_", ignore_cleanup_errors=True)
_FUZZ_PATH = Path(_FUZZ_DIR.name)
_FUZZ_ENGINE = get_engine(":memory:")
init_db(_FUZZ_ENGINE)


def _with_temp_session(raw: bytes, fmt: str) -> None:
    payload_file = _FUZZ_PATH / "fuzz_input.dat"
    payload_file.write_bytes(raw)
    with get_session(_FUZZ_ENGINE) as session:
        try:
            import_file(session, fmt, "http://fuzz.test", payload_file)
        except ValueError:
            session.rollback()


@pytest.mark.parametrize("fmt", [*SUPPORTED_FORMATS, "auto"])
@settings(max_examples=25, deadline=None)
@given(raw=st.binary(max_size=1024))
def test_fuzz_importers_arbitrary_bytes(fmt: str, raw: bytes) -> None:
    """Contrat parseur LOT-26 : aucun octet arbitraire ne doit provoquer d'exception non contrôlée."""
    _with_temp_session(raw, fmt)


@pytest.mark.parametrize("fmt", ["nuclei", "zap", "sarif", "defectdojo", "auto"])
@settings(max_examples=25, deadline=None)
@given(
    obj=st.one_of(
        st.lists(st.dictionaries(st.text(max_size=12), st.text(max_size=24), max_size=5), max_size=5),
        st.dictionaries(
            st.sampled_from(["site", "alerts", "runs", "results", "template-id", "info", "extra"]),
            st.one_of(
                st.none(),
                st.integers(),
                st.text(max_size=30),
                st.lists(st.text(max_size=20), max_size=4),
                st.dictionaries(st.text(max_size=10), st.text(max_size=20), max_size=4),
            ),
            max_size=6,
        ),
    )
)
def test_fuzz_json_importers_structural_mutations(fmt: str, obj: object) -> None:
    """Mutations structurelles JSON : types inattendus, champs manquants ou null."""
    raw = json.dumps(obj).encode("utf-8")
    _with_temp_session(raw, fmt)


@pytest.mark.parametrize("fmt", ["nessus", "openvas", "burp", "acunetix", "auto"])
@settings(max_examples=20, deadline=None)
@given(
    root_tag=st.sampled_from(["NessusClientData_v2", "report", "issues", "ScanGroup", "unknown"]),
    child_tag=st.sampled_from(["ReportHost", "ReportItem", "result", "issue", "ReportItem", "node"]),
    attr_val=st.text(max_size=24),
    text_val=st.text(max_size=40),
)
def test_fuzz_xml_importers_structural_mutations(
    fmt: str, root_tag: str, child_tag: str, attr_val: str, text_val: str
) -> None:
    """Mutations structurelles XML : balises inattendues, attributs vides ou caractères spéciaux."""
    from xml.sax.saxutils import escape, quoteattr

    xml_str = (
        f"<{root_tag}><{child_tag} name={quoteattr(attr_val)}>"
        f"{escape(text_val)}</{child_tag}></{root_tag}>"
    )
    _with_temp_session(xml_str.encode("utf-8"), fmt)
