"""Spec 07 - evidence provenance: hashes, claims, integrity verification."""

from __future__ import annotations

import json
from pathlib import Path

from ctf_core.evidence import append_evidence_event, verify_evidence_events
from ctf_core.writeups import generate_final_writeup


def _write_artifact(workspace: Path, data: bytes = b"evidence-bytes\n") -> Path:
    path = workspace / "artifacts" / "a.txt"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


def test_verified_event_then_tamper_detected(tmp_path):
    _write_artifact(tmp_path)
    event = append_evidence_event(
        tmp_path,
        "tool_result",
        challenge_id="demo",
        files=["artifacts/a.txt"],
        claim="flag in artifact",
        source_run_id="run-1",
    )
    assert event["validation_state"] == "verified"
    assert event["claim"] == "flag in artifact"
    assert event["source_run_id"] == "run-1"
    assert verify_evidence_events([event], workspace=tmp_path)["ok"] is True

    (tmp_path / "artifacts" / "a.txt").write_bytes(b"tampered\n")
    result = verify_evidence_events([event], workspace=tmp_path)
    assert result["ok"] is False
    assert result["broken"][0]["reason"] == "hash_mismatch"
    assert result["broken"][0]["path"] == "artifacts/a.txt"


def test_missing_and_legacy_hashes_detected(tmp_path):
    _write_artifact(tmp_path)
    event = append_evidence_event(
        tmp_path, "tool_result", challenge_id="demo", files=["artifacts/a.txt"]
    )
    (tmp_path / "artifacts" / "a.txt").unlink()
    result = verify_evidence_events([event], workspace=tmp_path)
    assert result["broken"][0]["reason"] == "missing"

    legacy = {"event_type": "old", "file_hashes": [{"path": "x.txt"}]}
    result = verify_evidence_events([legacy], workspace=tmp_path)
    assert result["broken"][0]["reason"] == "no_hash"


def _make_case(workspace: Path) -> Path:
    case_dir = workspace / "challenges" / "web-demo"
    (case_dir / "files").mkdir(parents=True)
    (case_dir / "metadata.json").write_text(
        json.dumps({"id": 7, "name": "Web Demo", "category": "web", "description": "Find flag."}),
        encoding="utf-8",
    )
    (case_dir / "state.json").write_text(json.dumps({"status": "running", "runs": []}), encoding="utf-8")
    (case_dir / "WRITEUP.md").write_text("# Web Demo\n\n## Solution\n\nUse cookie.\n", encoding="utf-8")
    return case_dir


def test_writeup_includes_evidence_integrity_section(tmp_path):
    _make_case(tmp_path)
    _write_artifact(tmp_path)
    append_evidence_event(
        tmp_path,
        "tool_result",
        challenge_id="web-demo",
        files=["artifacts/a.txt"],
        claim="artifact holds clue",
        source_run_id="run-9",
    )
    (tmp_path / "artifacts" / "a.txt").write_bytes(b"changed\n")

    markdown = generate_final_writeup("web-demo", tmp_path, db_path=tmp_path / "none.db")
    assert "## Evidence Integrity" in markdown
    assert "1 broken reference(s)" in markdown
    assert "BROKEN: artifacts/a.txt (hash_mismatch)" in markdown
