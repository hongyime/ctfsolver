"""Spec 13 - run classification, ledger reconcile, resume (fake Docker)."""

from __future__ import annotations

import json

import pytest

from ctf_harness_app import agents
from ctf_harness_app.workspace import (
    classify_runs,
    load_state,
    reconcile_run_ledger,
    resume_interrupted_run,
)


def _state(runs):
    return {"status": "running", "runs": runs}


def _run(run_id, status, container):
    command = ["docker", "run", "--name", container, "image"] if container else ["docker", "run", "image"]
    return {"id": run_id, "agent": "codex", "action": "start", "status": status, "command": command}


def test_classify_taxonomy():
    state = _state([
        _run("r1", "running", "ctf-live"),
        _run("r2", "running", "ctf-gone"),
        _run("r3", "succeeded", "ctf-done"),
        _run("r4", "stopped", "ctf-orphan"),
    ])
    result = {c["run_id"]: c["classification"] for c in classify_runs(state, {"ctf-live", "ctf-orphan"})}
    assert result == {"r1": "running", "r2": "interrupted", "r3": "complete", "r4": "orphaned"}


def test_classify_unknown_when_docker_down():
    state = _state([_run("r1", "running", "ctf-x")])
    assert classify_runs(state, None)[0]["classification"] == "unknown"


@pytest.fixture
def challenge_dir(tmp_path):
    case = tmp_path / "demo"
    case.mkdir()
    (case / "metadata.json").write_text(
        json.dumps({"id": 7, "name": "Demo", "category": "web", "description": "d"}),
        encoding="utf-8",
    )
    (case / "state.json").write_text(
        json.dumps(_state([_run("r2", "running", "ctf-gone"), _run("r1", "running", "ctf-live")])),
        encoding="utf-8",
    )
    return case


def test_reconcile_emits_terminal_event_only_for_interrupted(challenge_dir):
    result = reconcile_run_ledger(challenge_dir, {"ctf-live"})
    assert [c["run_id"] for c in result["interrupted"]] == ["r2"]
    events = [json.loads(line) for line in (challenge_dir / "run-events.jsonl").read_text(encoding="utf-8").splitlines()]
    assert len(events) == 1
    assert events[0]["event"] == "failed"
    assert events[0]["reason"] == "interrupted"
    assert events[0]["run_id"] == "r2"
    state = load_state(challenge_dir)
    by_id = {r["id"]: r for r in state["runs"]}
    assert by_id["r2"]["status"] == "stopped"
    assert by_id["r1"]["status"] == "running"


def test_reconcile_noop_when_docker_down(challenge_dir, monkeypatch):
    monkeypatch.setattr("ctf_harness_app.workspace.active_container_names", lambda: None)
    result = reconcile_run_ledger(challenge_dir)
    assert result["containers_known"] is False
    assert result["interrupted"] == []
    assert not (challenge_dir / "run-events.jsonl").exists()
    assert load_state(challenge_dir)["runs"][0]["status"] == "running"


def test_resume_delegates_to_run_auto_continue(challenge_dir, monkeypatch):
    calls = {}

    def fake_run_auto(d, action, message="", preferred=None):
        calls["args"] = (d, action, message, preferred)
        return "codex", 0

    monkeypatch.setattr(agents, "run_auto", fake_run_auto)
    agent, rc = resume_interrupted_run(challenge_dir)
    assert (agent, rc) == ("codex", 0)
    assert calls["args"][0] == challenge_dir
    assert calls["args"][1] == "continue"
    assert "Resume after interruption" in calls["args"][2]
