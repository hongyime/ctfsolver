"""Spec 11 - benchmark pack schema + deterministic scoring."""

from __future__ import annotations

import importlib.util
import json
from collections import Counter
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[1]
MANIFEST = REPO_ROOT / "examples" / "local_challenges" / "benchmarks.json"


def _load_runner():
    path = REPO_ROOT / "scripts" / "run_benchmark_pack.py"
    spec = importlib.util.spec_from_file_location("run_benchmark_pack", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_pack_schema_ten_fixtures_two_per_category():
    pack = json.loads(MANIFEST.read_text(encoding="utf-8"))
    assert pack["version"] == 2
    benchmarks = pack["benchmarks"]
    assert len(benchmarks) == 10
    ids = [b["id"] for b in benchmarks]
    assert len(ids) == len(set(ids))
    categories = Counter(b["expectations"]["expected_challenge_category"] for b in benchmarks)
    assert categories == {"web": 2, "re": 2, "crypto": 2, "pwn": 2, "forensics": 2}
    for bench in benchmarks:
        exp = bench["expectations"]
        assert exp["minimum_suggested_hits"] >= 1
        assert exp["minimum_triage_hits"] >= 1
        assert bench["measurements"] == ["triage_artifact", "suggest_next_tools"]


def test_run_pack_all_pass_and_deterministic():
    runner = _load_runner()
    first = runner.run_pack(MANIFEST, REPO_ROOT, git_sha="testsha")
    second = runner.run_pack(MANIFEST, REPO_ROOT, git_sha="testsha")
    assert first == second
    assert first["total"] == 10
    assert first["total_pass"] == 10
    assert all(v["pass"] == 2 for v in first["categories"].values())


def test_run_pack_missing_artifact_fails_fixture_not_pack(tmp_path):
    runner = _load_runner()
    pack = json.loads(MANIFEST.read_text(encoding="utf-8"))
    broken = json.loads(json.dumps(pack))
    broken["benchmarks"] = broken["benchmarks"][:2]
    broken["benchmarks"][0]["artifact_path"] = str(tmp_path / "missing.txt")
    manifest_path = tmp_path / "benchmarks.json"
    manifest_path.write_text(json.dumps(broken), encoding="utf-8")

    score = runner.run_pack(manifest_path, REPO_ROOT, git_sha="testsha")
    assert score["total"] == 2
    by_id = {f["id"]: f for f in score["fixtures"]}
    assert by_id[broken["benchmarks"][0]["id"]]["status"] == "fail"
    assert by_id[broken["benchmarks"][1]["id"]]["status"] == "pass"
