# Local benchmark pack (Spec 11)

10 self-made, redistributable fixtures (2 per category: web, re, crypto, pwn,
forensics) defined in `benchmarks.json` (pack v2, expectations embedded per
fixture). Baseline scoring is tool-only — `triage_artifact` +
`suggest_next_tools` — no Docker images, agents, or network required.

Reproduce the baseline score from a clean clone:

```sh
uv sync --locked --all-groups
uv run python scripts/run_benchmark_pack.py --out benchmark-score.json
```

Exit code is 0 only when all 10 fixtures pass. The score JSON is byte-stable
for a given pack revision + git SHA (no timestamps), so repeat runs diff
cleanly. A missing/corrupt fixture fails that fixture only, never the pack.

```sh
uv run pytest tests/test_benchmark_pack.py tests/test_examples_benchmarks.py
```
