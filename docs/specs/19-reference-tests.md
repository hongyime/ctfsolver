# Spec 19 - Reconcile the 60 excluded reference tests (Cleanup)

**Menu**: 19 · **Tag**: Fix/Log · **Exec**: E14 (Wave 3) · **Depends on**: 5, 17 · **Blocks**: 10 (final gate)
**Effort**: Medium (3-5 days, triage-dominated) · **Cost**: $0 · **Machine fit**: unit tier only (<2 GB)

## Goal
Give every one of the 60 preserved `tests/toolkit_reference` tests an explicit disposition - **fix & unexclude**, **rewrite to active layout**, or **archive with reason** - ending the silent `norecursedirs` exclusion. No test disappears without a recorded decision.

## Background / evidence (verified 2026-12-13)
- `pyproject.toml`: `norecursedirs = ["toolkit_reference"]`; 60 test files under `tests/toolkit_reference/` (unit, integration, security, observability, hands_on, toolkit's own phase suites).
- Runnable today only with env set + `src.` import layout: unit subset = **238 passed / 2 failed** (`test_async_scan_f3::test_full_job_lifecycle`, `test_json_output_f6::test_run_nmap_json_format`); 4 modules error at collection without env (Spec 05 fixes the cause).
- `docs/toolkit/AUDIT_REPORT.md` (2026-04-04) lists 26 findings (4 P0, 8 P1...) whose "PENDING FIX" statuses predate the current code - several are already fixed in today's `server.py`/`docker_runner.py` (FastMCP handshake via SDK, pull retries, sudo guard wired). Dispositions must re-verify, not inherit audit statuses.

## Scope
In: per-file disposition table (tests/toolkit_reference/DISPOSITIONS.md or docs/specs appendix) with reason + evidence link; fix import layout + env dependence for unexcluded tests; investigate the 2 known failures to root cause (fix code or rewrite test - decision recorded); remove/narrow `norecursedirs` accordingly.
Out: rewriting preserved tests wholesale, running hands_on/live-target suites in CI, deleting any test file in this spec (archive = move + note, deletion needs Bryan's separate approval).

## Files to touch
`tests/toolkit_reference/**` (dispositioned subsets), `pyproject.toml` (`norecursedirs`/pythonpath), possibly `src/ctf_core/jobs.py` + server scan tools if the 2 failures are real bugs, `DISPOSITIONS.md` (new).

## Implementation steps
1. Inventory: 60 files × {collects?, passes?, imports layout, env needs, live-target needs}. Run each subset with Spec 05 landed; record results in the disposition table.
2. Root-cause the 2 known failures first (`test_async_scan_f3`, `test_json_output_f6`): reproduce → classify bug-vs-stale-test → fix accordingly with regression coverage in the active layout.
3. Bucket A (fix & unexclude): hermetic unit tests → fix imports/env, move or unexclude into CI.
4. Bucket B (rewrite): valuable coverage, wrong layout/shape → rewrite into `tests/test_*.py` active layout (cite original file in docstring).
5. Bucket C (archive): live-target/hands_on/obsolete suites → move under `tests/toolkit_reference/archived/` (still excluded, now explicitly) with reason + date.
6. Update `pyproject.toml`: `norecursedirs` narrowed to archived only (or removed); CI collection-count floor raised per Spec 10.

## Acceptance criteria
- **Baseline -> Target**: 60 silently excluded, 2 fail when run → 100% of files dispositioned with reasons; Bucket A/B tests green in CI; 0 unexplained exclusions; `norecursedirs` matches the table.
- **Human Eval**: reviewer reads the disposition table and agrees with every bucket assignment without opening the tests.
- **Agent Eval**: `pytest --collect-only -q` count increases by exactly the Bucket A/B counts; CI green; grep shows no remaining `from src.ctf_core` imports outside archived/.
- **Test Plan**: repro = today's exclusion + 238/2 unit result; test type = the tests themselves + collection accounting (Spec 10); edge cases: a Bucket A test that only passes with Docker/network (→ re-bucket to marked tier, not force-fit), flaky-under-parallel (run ×3 before unexcluding).

## Risks / Do Not Build
Risk: unexcluding flaky/legacy tests poisons CI trust - when in doubt, Bucket C with a reason beats a forced fix. The 2 known failures get root-cause notes before any code change.
**Do Not Build**: a coverage-percentage chase. Disposition quality (every test decided) over quantity unexcluded.

## Definition of done
- [ ] Disposition table complete (60/60); [ ] 2 known failures root-caused + resolved; [ ] Bucket A/B green in CI; [ ] Bucket C archived with reasons; [ ] `norecursedirs` consistent with table.
