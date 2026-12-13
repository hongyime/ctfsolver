"""Spec 12 - deterministic replay/compare of run-event ledgers."""

from __future__ import annotations

import json

import pytest

from ctf_core.observability.tracing import (
    ExecutionReplayer,
    compare_run_ledgers,
    load_ledger_into_replayer,
    load_run_ledger,
    replay_run_events,
)
from ctf_harness_app.agents import emit_run_event


def _ledger(tmp_path):
    emit_run_event(tmp_path, "run-1", "codex", "start", "started")
    emit_run_event(tmp_path, "run-1", "codex", "start", "command", command="docker run x")
    emit_run_event(tmp_path, "run-1", "codex", "start", "finished", exit_code=0)
    return tmp_path / "run-events.jsonl"


def test_load_and_replay_via_replayer(tmp_path):
    path = _ledger(tmp_path)
    records = load_run_ledger(path)
    assert [r["seq"] for r in records] == [1, 2, 3]
    normalized = replay_run_events(records)
    assert [n["event"] for n in normalized] == ["started", "command", "finished"]

    replayer = ExecutionReplayer(replay_dir=tmp_path / "replays")
    recording = load_ledger_into_replayer(replayer, path, session_id="sess-1")
    assert [e["type"] for e in recording["events"]] == ["started", "command", "finished"]


def test_compare_identical_and_mutated(tmp_path):
    path = _ledger(tmp_path)
    records = load_run_ledger(path)
    assert compare_run_ledgers(records, records)["identical"] is True

    mutated = [dict(r) for r in records]
    mutated[2]["exit_code"] = 1
    result = compare_run_ledgers(records, mutated)
    assert result["identical"] is False
    assert result["first_divergence"] == 2
    assert result["a"]["exit_code"] == 0
    assert result["b"]["exit_code"] == 1


def test_truncated_ledger_names_last_good_seq(tmp_path):
    path = _ledger(tmp_path)
    with path.open("a", encoding="utf-8") as fh:
        fh.write("{broken\n")
    with pytest.raises(ValueError, match="truncated ledger at line 4"):
        load_run_ledger(path)


def test_duplicate_seq_rejected(tmp_path):
    path = tmp_path / "run-events.jsonl"
    row = {"seq": 1, "run_id": "r", "agent": "codex", "action": "start", "event": "started"}
    path.write_text(json.dumps(row) + "\n" + json.dumps(row) + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="duplicate ledger seq 1"):
        load_run_ledger(path)


def test_out_of_order_lines_sorted_by_seq(tmp_path):
    path = tmp_path / "run-events.jsonl"
    rows = [
        {"seq": 3, "run_id": "r", "agent": "codex", "action": "start", "event": "finished", "exit_code": 0},
        {"seq": 1, "run_id": "r", "agent": "codex", "action": "start", "event": "started"},
        {"seq": 2, "run_id": "r", "agent": "codex", "action": "start", "event": "command"},
    ]
    path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    records = load_run_ledger(path)
    assert [r["seq"] for r in records] == [1, 2, 3]
