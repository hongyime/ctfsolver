"""Deterministic benchmark pack scorer (Spec 11, tool-only baseline).

Runs triage_artifact + suggest_next_tools per fixture against the
expectations embedded in benchmarks.json (pack v2). No Docker, no agents,
no network. Score JSON is byte-stable for a given pack + git SHA
(no timestamps), so repeat runs diff cleanly.

Usage:
    uv run python scripts/run_benchmark_pack.py [--out score.json]
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent.parent
SRC = PROJECT_ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

MAX_ARTIFACT_BYTES = 16 * 1024


def _score_fixture(bench: dict, repo_root: Path) -> dict:
    from ctf_core.artifact_triage import triage_artifact
    from ctf_core.workflows import suggest_next_tools

    checks: list[dict] = []

    def check(name: str, ok: bool, detail: str = "") -> None:
        checks.append({"name": name, "ok": bool(ok), "detail": detail})

    fixture_id = str(bench.get("id", "unknown"))
    category = str(bench.get("expectations", {}).get("expected_challenge_category", "unknown"))
    try:
        challenge_path = Path(repo_root) / str(bench["challenge_path"])
        artifact_path = Path(repo_root) / str(bench["artifact_path"])
        check("challenge_exists", challenge_path.is_file(), str(bench.get("challenge_path", "")))
        check("artifact_exists", artifact_path.is_file(), str(bench.get("artifact_path", "")))
        if not (challenge_path.is_file() and artifact_path.is_file()):
            raise FileNotFoundError("fixture path missing")
        size = artifact_path.stat().st_size
        check("artifact_size_bounded", 0 < size <= MAX_ARTIFACT_BYTES, f"{size} bytes")
        challenge = json.loads(challenge_path.read_text(encoding="utf-8"))
        expected = bench["expectations"]
        check(
            "category_match",
            challenge.get("category") == expected["expected_challenge_category"],
            str(challenge.get("category")),
        )
        triage = triage_artifact(artifact_path)
        check(
            "triage_category_match",
            triage["category_hint"] == expected["expected_triage_category"],
            str(triage["category_hint"]),
        )
        triage_tools = {str(r["tool"]) for r in triage["recommended_next_tools"]}
        triage_hits = len(triage_tools & set(expected["triage_tools_include"]))
        check("triage_hits", triage_hits >= expected["minimum_triage_hits"], f"{triage_hits}")
        recommendations = suggest_next_tools(**bench["suggestion_input"])
        suggested_tools = {str(r["tool"]) for r in recommendations}
        suggested_hits = len(suggested_tools & set(expected["suggested_tools_include"]))
        check("suggested_hits", suggested_hits >= expected["minimum_suggested_hits"], f"{suggested_hits}")
    except Exception as exc:  # per-fixture isolation: pack never crashes whole run
        check("fixture_error", False, f"{type(exc).__name__}: {exc}")
    passed = all(c["ok"] for c in checks)
    return {
        "id": fixture_id,
        "category": category,
        "status": "pass" if passed else "fail",
        "checks": checks,
    }


def run_pack(manifest_path: str | Path, repo_root: str | Path, git_sha: str = "unknown") -> dict:
    manifest = json.loads(Path(manifest_path).read_text(encoding="utf-8"))
    fixtures = [_score_fixture(b, Path(repo_root)) for b in manifest["benchmarks"]]
    fixtures.sort(key=lambda f: f["id"])
    categories: dict[str, dict[str, int]] = {}
    for fixture in fixtures:
        bucket = categories.setdefault(fixture["category"], {"pass": 0, "total": 0})
        bucket["total"] += 1
        if fixture["status"] == "pass":
            bucket["pass"] += 1
    return {
        "pack_version": manifest.get("version"),
        "git_sha": git_sha,
        "toolchain": {"python": sys.version.split()[0]},
        "total_pass": sum(1 for f in fixtures if f["status"] == "pass"),
        "total": len(fixtures),
        "categories": categories,
        "fixtures": fixtures,
    }


def _git_sha() -> str:
    try:
        result = subprocess.run(
            ["git", "rev-parse", "HEAD"], capture_output=True, text=True,
            encoding="utf-8", errors="replace", cwd=PROJECT_ROOT, timeout=30,
        )
        return result.stdout.strip() or "unknown"
    except Exception:
        return "unknown"


def main() -> int:
    parser = argparse.ArgumentParser(description="Score the local benchmark pack (tool-only).")
    parser.add_argument("--manifest", type=Path, default=PROJECT_ROOT / "examples" / "local_challenges" / "benchmarks.json")
    parser.add_argument("--out", type=Path, default=None)
    parser.add_argument("--git-sha", default=None)
    args = parser.parse_args()

    score = run_pack(args.manifest, PROJECT_ROOT, git_sha=args.git_sha or _git_sha())
    rendered = json.dumps(score, indent=2, sort_keys=True) + "\n"
    if args.out:
        args.out.write_text(rendered, encoding="utf-8")
    print(rendered, end="")
    return 0 if score["total_pass"] == score["total"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
