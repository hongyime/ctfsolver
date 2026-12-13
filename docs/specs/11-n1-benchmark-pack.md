# Spec 11 - Reproducible benchmark pack + scored solve rate (N1, 10x Bet)

**Menu**: 11 · **Tag**: 10x Bet · **Exec**: E19 (Wave 4, last) · **Depends on**: 9, 10 · **Blocks**: none
**Effort**: High (curation-dominated) · **Cost**: $0 baseline (tool-only); optional local-LLM scoring later · **Machine fit**: fixtures tiny; local models opt-in/slow on Ultra 5 CPU

## Goal
A versioned, redistributable pack of 10 challenge fixtures with expected outputs and deterministic per-category scores - so "did we get better?" becomes a number anyone can reproduce, without any model API in the baseline.

## Background / evidence
- `examples/local_challenges/`: 5 toy folders (crypto RSA, forensics pcap, pwn note, RE wasm, web login) + `benchmarks.json`; `tests/test_examples_benchmarks.py` 4/4.
- Cairn ledger 10x bet (proj_003): versioned inputs, expected artifacts/flags, toolchain manifest, run id, deterministic scored outputs.
- Trade-offs (stated, accepted by approval): maintainer curation time; licensing care (only redistributable/self-made fixtures); CPU-only LLM evaluation is slow - baseline stays tool-only.

## Scope
In: pack schema v1 (fixture manifest, expected artifacts/flag pattern, category, tool/image requirements), runner script producing a score JSON, README reproduction steps, 10 fixtures (extend the 5 existing + 5 new self-made), CI smoke tier (score-run without Docker = skip-with-reason).
Out: live-event challenges, third-party challenge binaries without clear redistribution rights, model-API scoring in baseline, public leaderboard.

## Files to touch
`examples/local_challenges/benchmarks.json` → versioned pack (schema file alongside), new fixture folders under `examples/local_challenges/`, runner in `scripts/` (mirror mcp_smoke style), new `tests/test_benchmark_pack.py`, pack README.

## Implementation steps
1. Define schema: per fixture {id, category, inputs[], expected_artifacts[], expected_flag_regex?, required_images[], timeout_s}.
2. Migrate the 5 existing examples; write 5 new minimal fixtures covering missing categories (keep each <1 MB).
3. Runner: for each fixture, run the deterministic tool path (triage/parsers/playbook dry-run from Spec 08 where applicable) - no agent CLIs in baseline.
4. Score JSON: per-category pass/total + per-fixture detail + toolchain manifest versions + git SHA; byte-stable key ordering.
5. Tests: schema validation, two consecutive runs identical, missing-image fixture skips with reason (never fails the pack).
6. README: exact reproduce commands + expected score table.

## Acceptance criteria
- **Baseline -> Target**: 5 ad-hoc examples, no score → 10 versioned fixtures, per-category scores reproducible byte-for-byte on repeat runs.
- **Human Eval**: a third party with only the README reproduces the headline score on a clean clone.
- **Agent Eval**: `pytest tests/test_benchmark_pack.py` green; runner executed twice in test produces identical score JSON (excluding timestamps, which are excluded by design).
- **Test Plan**: repro = run pack today (no scorer exists); test type = integration smoke (tool-only, no Docker required for ≥7 fixtures); edge cases: missing image, corrupt fixture input (must score 0 for that fixture, not crash pack), oversized input rejected by size cap.

## Risks / Do Not Build
Risk: fixture licensing/rights - self-made only, note provenance per fixture. Risk: scope creep into agent evaluation - explicitly deferred; add only via a separate approved spec.
**Do Not Build**: model-API-dependent scoring in the baseline, or a leaderboard service.

## Definition of done
- [ ] Schema + 10 fixtures + runner + README; [ ] deterministic double-run test; [ ] score JSON committed as baseline; [ ] CI smoke tier wired (Spec 10 slice).
