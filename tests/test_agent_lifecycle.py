"""Spec 03 - agent lifecycle event ledger (fake runner, no Docker)."""

from __future__ import annotations

import json
import time

import pytest

from ctf_harness_app import agents


CANARY = "CANARY7f3a9b2eSUPERSECRET"


class FakePipe:
    def __init__(self, chunks):
        self._chunks = list(chunks)

    def read(self, n=-1):
        if self._chunks:
            return self._chunks.pop(0)
        time.sleep(0.01)
        return b""

    read1 = read


class FakeProcess:
    def __init__(self, chunks, rc=0, hang=False):
        self.stdout = FakePipe(chunks)
        self._rc = rc
        self._hang = hang
        self.killed = False
        self.terminated = False

    def poll(self):
        if self.killed:
            return -9
        if self._hang:
            return None
        return self._rc if not self.stdout._chunks else None

    def wait(self):
        return -9 if self.killed else self._rc

    def kill(self):
        self.killed = True

    def terminate(self):
        self.terminated = True
        self.killed = True


@pytest.fixture
def challenge_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(agents, "load_challenge", lambda d: {"id": "demo"})
    monkeypatch.setattr(agents, "record_run_start", lambda *a, **k: "run-1")
    monkeypatch.setattr(agents, "record_run_finish", lambda *a, **k: None)
    monkeypatch.setattr(agents, "record_run_heartbeat", lambda *a, **k: None)
    monkeypatch.delenv("CTF_HARNESS_AGENT_TIMEOUT_S", raising=False)
    return tmp_path


def _run(challenge_dir, proc, timeout_s=None, command=None):
    cmd = command if command is not None else ["docker", "run", "image", "echo", "hi"]
    return agents.run_streaming_agent(
        challenge_dir,
        "codex",
        "start",
        "solve it",
        cmd,
        "test env",
        "run.log",
        "last.txt",
        runner=lambda c: proc,
        timeout_s=timeout_s,
    )


def _events(challenge_dir):
    path = challenge_dir / agents.RUN_EVENTS_FILENAME
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def test_success_emits_started_command_finished(challenge_dir):
    proc = FakeProcess([b"hello\n"], rc=0)
    assert _run(challenge_dir, proc) == 0
    events = _events(challenge_dir)
    assert [e["event"] for e in events] == ["started", "command", "finished"]
    assert [e["seq"] for e in events] == [1, 2, 3]
    assert {e["run_id"] for e in events} == {"run-1"}
    assert all(e["schema"] == 1 and e["agent"] == "codex" and e["action"] == "start" for e in events)
    assert events[-1]["exit_code"] == 0


def test_failure_emits_failed_terminal(challenge_dir):
    proc = FakeProcess([b"boom\n"], rc=1)
    assert _run(challenge_dir, proc) == 1
    events = _events(challenge_dir)
    assert [e["event"] for e in events][-1] == "failed"
    assert events[-1]["exit_code"] == 1
    assert sum(1 for e in events if e["event"] in {"finished", "failed", "timeout", "cancelled"}) == 1


def test_timeout_kills_and_emits_timeout(challenge_dir):
    proc = FakeProcess([b"partial\n"], rc=0, hang=True)
    assert _run(challenge_dir, proc, timeout_s=0.5) == -9
    assert proc.killed is True
    events = _events(challenge_dir)
    assert events[-1]["event"] == "timeout"
    assert sum(1 for e in events if e["event"] in {"finished", "failed", "timeout", "cancelled"}) == 1


def test_command_event_never_contains_secret_canary(challenge_dir):
    proc = FakeProcess([b"ok\n"], rc=0)
    command = ["docker", "run", "-e", f"ANTHROPIC_API_KEY={CANARY}", "image", "echo", "hi"]
    assert _run(challenge_dir, proc, command=command) == 0
    text = (challenge_dir / agents.RUN_EVENTS_FILENAME).read_text(encoding="utf-8")
    assert CANARY not in text
    assert "ANTHROPIC_API_KEY=<set>" in text


def test_fallback_event_on_infra_failure(challenge_dir, monkeypatch):
    monkeypatch.setattr(agents, "agent_availability", lambda: {"claude": True, "codex": True})
    monkeypatch.setattr(agents, "AGENT_FALLBACK_ORDER", ("claude", "codex"))
    monkeypatch.setattr(
        agents,
        "AGENT_DISPATCH",
        {
            "claude": lambda d, a, m="": 1,
            "codex": lambda d, a, m="": 0,
        },
    )
    monkeypatch.setattr(agents, "_log_indicates_infra_failure", lambda d, a: (True, "auth expired"))
    monkeypatch.delenv("CTF_HARNESS_AGENT_FALLBACK_ORDER", raising=False)
    final_agent, rc, attempts = agents.run_auto_with_fallback(challenge_dir, "start")
    assert (final_agent, rc) == ("codex", 0)
    events = _events(challenge_dir)
    fallbacks = [e for e in events if e["event"] == "fallback"]
    assert len(fallbacks) == 1
    assert fallbacks[0]["from_agent"] == "claude"
    assert "auth expired" in fallbacks[0]["reason"]
    assert fallbacks[0]["run_id"] is None
