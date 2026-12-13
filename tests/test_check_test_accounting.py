"""Spec 10 - JUnit accounting script floors."""

from __future__ import annotations

import importlib.util
from pathlib import Path


def _load_module():
    path = Path(__file__).resolve().parents[1] / "scripts" / "check_test_accounting.py"
    spec = importlib.util.spec_from_file_location("check_test_accounting", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _junit(tmp_path, tests, failures=0, errors=0, skipped=0):
    cases = "".join(
        f'<testcase classname="t" name="t{i}">' + ('<skipped message="why"/>' if i < skipped else "") + "</testcase>"
        for i in range(tests)
    )
    xml = (
        f'<testsuites><testsuite name="pytest" tests="{tests}" failures="{failures}" '
        f'errors="{errors}" skipped="{skipped}">{cases}</testsuite></testsuites>'
    )
    path = tmp_path / "results.xml"
    path.write_text(xml, encoding="utf-8")
    return str(path)


def test_accounting_passes_at_floor(tmp_path):
    module = _load_module()
    path = _junit(tmp_path, tests=10, skipped=1)
    assert module.main([path, "--min-tests", "10", "--max-skipped", "2"]) == 0


def test_accounting_fails_below_floor_and_over_skip_ceiling(tmp_path):
    module = _load_module()
    path = _junit(tmp_path, tests=5, skipped=4)
    assert module.main([path, "--min-tests", "10", "--max-skipped", "2"]) == 1


def test_parse_report_counts(tmp_path):
    module = _load_module()
    path = _junit(tmp_path, tests=4, skipped=1)
    report = module.parse_report(path)
    assert report["tests"] == 4
    assert report["skipped"] == 1
    assert report["skipped_cases"] == ["t::t0 (why)"]
