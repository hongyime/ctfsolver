"""Spec 16 - doctor JSON output + remediation codes."""

from __future__ import annotations

import json

from ctf_core import doctor


def _sample_report() -> doctor.DoctorReport:
    return doctor.DoctorReport((
        doctor.CheckResult("Python", doctor.STATUS_PASS, "3.12 ok"),
        doctor.CheckResult("Docker daemon", doctor.STATUS_FAIL, "not running"),
        doctor.CheckResult("Claude auth", doctor.STATUS_WARN, "missing"),
    ))


def test_report_to_dict_schema_and_remediation():
    data = doctor.report_to_dict(_sample_report())
    assert data["schema_version"] == 1
    assert data["ok"] is False
    assert data["exit_code"] == 1
    assert data["summary"] == {"pass": 1, "warn": 1, "fail": 1, "skip": 0}
    by_name = {c["name"]: c for c in data["checks"]}
    assert by_name["Python"]["code"] == "PYTHON"
    assert by_name["Python"]["remediation"] == ""
    assert by_name["Docker daemon"]["code"] == "DOCKER_DAEMON"
    assert "Docker Desktop" in by_name["Docker daemon"]["remediation"]
    assert "claude" in by_name["Claude auth"]["remediation"]


def test_main_json_mode(monkeypatch, capsys):
    monkeypatch.setattr(doctor, "run_doctor", lambda **kw: _sample_report())
    assert doctor.main(["--json"]) == 1
    data = json.loads(capsys.readouterr().out)
    assert data["schema_version"] == 1
    assert len(data["checks"]) == 3


def test_format_report_includes_remediation_for_failures():
    text = doctor.format_report(_sample_report())
    assert "-> fix:" in text
    assert "Docker Desktop" in text


def test_check_code_slug():
    assert doctor.check_code("MCP config templates") == "MCP_CONFIG_TEMPLATES"
    assert doctor.check_code("uv") == "UV"
