from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from ctf_core.parsers import (
    capa_parser,
    ferox_parser,
    ffuf_parser,
    floss_parser,
    generic_parser,
    hashcat_parser,
    hydra_parser,
    masscan_parser,
    nikto_parser,
    nmap_parser,
    nuclei_parser,
    sploit_parser,
    sqlmap_parser,
    volatility_parser,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
PARSERS_ROOT = REPO_ROOT / "tests" / "golden" / "parsers"
EXPECTATIONS = json.loads((PARSERS_ROOT / "expectations.json").read_text(encoding="utf-8"))

# Sentinel in a golden expectation: assert the actual value is a non-empty str.
# Used for third-party error text (xmltodict/expat) whose exact wording is not a
# stable contract. Everything else is compared exactly (keys/types/counts/values).
NONEMPTY_STR = "<nonempty-str>"
MAX_FIXTURE_BYTES = 64 * 1024
DB_TARGET_ID = 42

# Public-function contract per parser module. Duplication in format_for_database
# is intentional and pinned here, not refactored (Spec 15 scope).
REGISTRY: dict[str, dict[str, Any]] = {
    "capa": {"module": capa_parser, "parse": "parse_capa_json", "summary": "generate_summary", "db": None},
    "ferox": {"module": ferox_parser, "parse": "parse_feroxbuster_jsonl", "summary": "generate_summary", "db": "format_for_database"},
    "ffuf": {"module": ffuf_parser, "parse": "parse_ffuf_json", "summary": "generate_summary", "db": None},
    "floss": {"module": floss_parser, "parse": "parse_floss_json", "summary": "generate_summary", "db": None},
    "generic": {"module": generic_parser, "parse": "parse_generic_output", "summary": "generate_summary", "db": None},
    "hashcat": {"module": hashcat_parser, "parse": "parse_hashcat_output", "summary": "generate_summary", "db": "format_for_database"},
    "hydra": {"module": hydra_parser, "parse": "parse_hydra_output", "summary": "generate_summary", "db": "format_for_database"},
    "masscan": {"module": masscan_parser, "parse": "parse_masscan_xml", "summary": "generate_summary", "db": "format_for_database"},
    "nikto": {"module": nikto_parser, "parse": "parse_nikto_output", "summary": "generate_summary", "db": "format_for_database"},
    "nmap": {"module": nmap_parser, "parse": "parse_nmap_xml", "summary": "generate_summary", "db": "format_for_database", "db_target_id": False},
    "nuclei": {"module": nuclei_parser, "parse": "parse_nuclei_jsonl", "summary": "generate_summary", "db": None},
    "sploit": {"module": sploit_parser, "parse": "parse_searchsploit_json", "summary": "generate_summary", "db": "format_for_database"},
    "sqlmap": {"module": sqlmap_parser, "parse": "parse_sqlmap_output", "summary": "generate_summary", "db": "format_for_database"},
    "volatility": {"module": volatility_parser, "parse": "parse_volatility_output", "summary": "generate_summary", "db": "format_for_database", "kwargs": {"plugin": "pslist"}},
}


def _compare(actual: Any, expected: Any, path: str = "$") -> None:
    """Assert normalized structure: keys, types, counts and pinned values."""
    if expected == NONEMPTY_STR:
        assert isinstance(actual, str) and actual, f"{path}: expected non-empty str, got {actual!r}"
        return
    assert type(actual) is type(expected), f"{path}: type {type(actual).__name__} != {type(expected).__name__}"
    if isinstance(expected, dict):
        assert set(actual) == set(expected), f"{path}: keys {set(actual)} != {set(expected)}"
        for key in expected:
            _compare(actual[key], expected[key], f"{path}.{key}")
    elif isinstance(expected, list):
        assert len(actual) == len(expected), f"{path}: len {len(actual)} != {len(expected)}"
        for index, (a, e) in enumerate(zip(actual, expected)):
            _compare(a, e, f"{path}[{index}]")
    else:
        assert actual == expected, f"{path}: {actual!r} != {expected!r}"


def _parse(tool: str, text: str) -> dict[str, Any]:
    reg = REGISTRY[tool]
    parse_fn = getattr(reg["module"], reg["parse"])
    try:
        return parse_fn(text, **reg.get("kwargs", {}))
    except Exception as exc:  # noqa: BLE001 - a traceback leak is exactly what we pin against
        pytest.fail(f"{tool}: parser raised {type(exc).__name__}: {exc}")


def _cases() -> list[pytest.ParamSpec]:
    params: list[pytest.ParamSpec] = []
    for tool, spec in EXPECTATIONS["tools"].items():
        for case in spec["cases"]:
            params.append(pytest.param(tool, case, id=f"{tool}-{case['name']}"))
    return params


def test_all_14_parsers_covered() -> None:
    tools = set(EXPECTATIONS["tools"])
    assert tools == set(REGISTRY)
    assert len(tools) == 14
    for tool, spec in EXPECTATIONS["tools"].items():
        cases = spec["cases"]
        assert len(cases) >= 3, f"{tool}: need >=3 cases"
        names = {case["name"] for case in cases}
        assert {"minimal", "rich"} <= names, f"{tool}: missing minimal/rich"
        assert any(case["kind"] == "malformed" for case in cases), f"{tool}: missing malformed"


@pytest.mark.parametrize("tool,case", _cases())
def test_parser_golden(tool: str, case: dict[str, Any]) -> None:
    reg = REGISTRY[tool]
    fixture = PARSERS_ROOT / case["fixture"]
    assert fixture.is_file(), f"missing fixture {fixture}"
    assert fixture.stat().st_size < MAX_FIXTURE_BYTES, f"fixture too large: {fixture}"
    text = fixture.read_text(encoding="utf-8")

    parsed = _parse(tool, text)
    _compare(parsed, case["expected"])

    # Determinism: a fresh parse of the same bytes yields the same normalized dict.
    assert _parse(tool, text) == parsed, f"{tool}/{case['name']}: non-deterministic parse"

    # Summary contract: pinned substrings, not full string equality.
    summary_fn = getattr(reg["module"], reg["summary"])
    summary = summary_fn(_parse(tool, text))
    assert isinstance(summary, str), f"{tool}/{case['name']}: summary is not a str"
    for fragment in case.get("summary_contains", []):
        assert fragment in summary, f"{tool}/{case['name']}: summary missing {fragment!r}"

    # Database contract: pin format_for_database actions where the parser exposes it.
    if reg["db"]:
        db_fn = getattr(reg["module"], reg["db"])
        if reg.get("db_target_id", True):
            actions = db_fn(_parse(tool, text), DB_TARGET_ID)
        else:
            actions = db_fn(_parse(tool, text))
        assert actions == case["db_actions"], f"{tool}/{case['name']}: db actions mismatch"
