# Spec 10 - CI seam campaign (C4.3)

**Menu**: 10 · **Tag**: 10x Bet · **Exec**: E18 final gate (Wave 4); slices land from Wave 1 · **Depends on**: 1, 5, 6, 14, 15, 19 · **Blocks**: 11
**Effort**: High (1-2 weeks solo, incremental) · **Cost**: $0 on current GitHub Actions tier · **Machine fit**: unit tier <2 GB/2 cores; image tier opt-in 8 GB serial

## Goal
Every maintained test collects and runs in CI deterministically - fast unit tier on every PR, opt-in image/integration tier scheduled - with skip reasons always visible. This is the umbrella that makes Specs 1-9, 14, 15, 19 stick.

## Background / evidence
- `.github/workflows/ci.yml` (Windows): lock, pip check, compileall, `pytest`, advisory doctor, MCP smoke, manifest, secret scan. 31/31 green since 2026-09-23 (19 failures 2026-09-19..23 initial dev).
- `pyproject.toml`: `norecursedirs = ["toolkit_reference"]` excludes 60 preserved tests; runnable locally they are 238 pass / 2 fail (`test_async_scan_f3`, `test_json_output_f6`); 4 modules fail collection without env (Spec 05 fixes).
- Coverage: none configured. Ruff in CI covers one test file only (45 findings exist in src).

## Scope
In: per-spec CI slices (each new test file joins CI immediately); collection/skip accounting step; ruff scope decision (src-wide with baseline or ratchet); unit vs `docker`-marked tier split; determinism check (seeded subset ×20 or ×5 if time-boxed - pin in PR).
Out: 100% coverage targets, live-agent tests in PR CI, self-hosted runners, paid CI tiers.

## Files to touch
`.github/workflows/ci.yml` (+ possibly a nightly workflow for the image tier), `pyproject.toml` (markers, `norecursedirs` end-state per Spec 19), `tests/conftest.py` (hermetic env fixture), root slice test files owned by Specs 1,5,6,14,15.

## Implementation steps (slices, each its own PR)
1. **Slice A (Wave 0/1)**: hermetic conftest (temp HOME/workdir), collection-count assertion step, skip-reason summary in job output.
2. **Slice B**: land Spec 05 DB tests + Spec 02 hermetic workdir + Spec 01 AppTest/launcher tests in CI.
3. **Slice C**: land Spec 14 connector fixtures + Spec 15 parser corpus + Spec 6 guard matrix.
4. **Slice D**: Spec 19 dispositions applied (unexclude fixed tests or quarantine with reasons); `docker` marker tier = `pytest -m docker` excluded by default, nightly workflow opt-in.
5. **Slice E (final gate)**: ruff ratchet decision (fix 45 findings or baseline-ignore file), 20-run determinism evidence attached to PR, coverage only around new seams if tooling already present (else defer explicitly).

## Acceptance criteria
- **Baseline -> Target**: 164 active / 60 excluded, DB+UI+parsers+runtime uncovered → all maintained tests collect; 0 unexpected skips; seeded subset identical across 20 runs; unit tier <10 min.
- **Human Eval**: maintainer diagnoses any CI failure from job output alone and reproduces it with one local command; PR rubric: regression test + edge case + seam named.
- **Agent Eval**: CI asserts collected count ≥ agreed floor, skip count == expected set, and determinism subset hash matches across runs.
- **Test Plan**: repro = current excluded set (`norecursedirs`, `gh run list` history); test types = CI configuration itself; edge cases: no Docker daemon (unit tier unaffected), HOME with conflicting config, `CTF_WORKDIR` unset.

## Risks / Do Not Build
Risk: campaign swallows other tasks - slices are gated on their owning specs, not vice versa. Timebox slice E.
**Do Not Build**: vanity 100% coverage, live network/agent tests per PR, or a second CI system.

## Definition of done
- [ ] Slices A-E merged; [ ] tiers documented in CONTRIBUTING; [ ] determinism evidence linked; [ ] `norecursedirs` end-state matches Spec 19 dispositions.
