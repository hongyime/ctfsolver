# Spec 17 - Merge the two workspace env names into `CTF_WORKDIR` (Cleanup)

**Menu**: 17 · **Tag**: Streamline · **Exec**: E3 (Wave 0, right after Spec 02) · **Depends on**: 2 · **Blocks**: 5 (clean env reading), 10
**Effort**: Low (half day) · **Cost**: $0 · **Machine fit**: negligible

## Goal
`CTF_WORKDIR` is the only documented workspace variable. `CTFTOOLKIT_WORKSPACE` keeps working for one deprecation window with a clear warning, then is removed in a follow-up (not this spec).

## Background / evidence
- Precedence today (`config.py`): CLI > `CTF_WORKDIR` > session config > `CTFTOOLKIT_WORKSPACE` > error. `db.py` reads the legacy name at import (Spec 05 makes it lazy). Repo `.env:43` sets `CTFTOOLKIT_WORKSPACE=workspace`; launchers set both; `.env.example` documents both.
- Spec 02 pins precedence with tests - this spec changes the *names*, not the order.

## Scope
In: grep-driven sweep of every reference (launchers .bat/.sh, `config.py`, `db.py`, `docker_runner.py` WORKSPACE_PATH, `scripts/*.py`, `compose*.yml`, `.env.example`, README, SPEC.md, tests); canonical writes use `CTF_WORKDIR`; legacy read emits one-line deprecation warning (stderr, once per process); `.env.example` marks legacy deprecated.
Out: removing legacy support (follow-up after one release window - calendar date recorded in PR), renaming internal `CTFTOOLKIT_*` DB/download vars (different concern, leave).

## Files to touch
All files from the grep sweep (expected: `start_full.bat/.sh`, `start_backend.bat/.sh`, `setup_mcp.*`, `src/ctf_harness_app/config.py`, `src/ctf_core/db.py`, `src/ctf_core/docker_runner.py`, `scripts/ctfsolver_config.py`, `.env.example`, `README.md`, `SPEC.md`, `docker-compose*.yml`, `compose.app-dev.yaml`, tests). Sweep list is generated in step 1 and pasted into the PR.

## Implementation steps
1. `git grep -n CTFTOOLKIT_WORKSPACE` + `git grep -n CTF_WORKDIR` → sweep inventory in PR description.
2. Centralize: one helper `workspace_env()` in config layer returning (value, source_name); launchers set BOTH vars (canonical value mirrored to legacy) during the window so old processes still work.
3. Deprecation warning when legacy is the effective source and canonical unset; warning suppressed by `CTFSOLVER_SUPPRESS_DEPRECATION=1`? No - keep simple: warn once, stderr only.
4. Update `.env.example` (legacy commented as deprecated), README/SPEC precedence docs.
5. Tests from Spec 02 extended: legacy-only env resolves + warns; both set → canonical wins, no warning; neither → error unchanged.

## Acceptance criteria
- **Baseline -> Target**: two competing names, repo `.env` on legacy → one canonical name documented; legacy still resolves (window); 100% precedence cases green (Spec 02 table + warning case).
- **Human Eval**: fresh shell with only legacy var set → app starts, one clear deprecation line, state in the legacy path.
- **Agent Eval**: `git grep CTFTOOLKIT_WORKSPACE` matches only: the alias read site, deprecation warning, tests, and docs deprecation notes (asserted by a CI grep-check or test).
- **Test Plan**: repro = today's dual-name grep; test type = unit (env precedence) + launcher contract (Spec 01 tests still green); edge cases: both set/conflicting, legacy set to relative `workspace` (in-repo rejection still fires per Spec 02).

## Risks / Do Not Build
Risk: a launcher path missed in sweep breaks startup on one OS - the grep inventory + Spec 01 contract tests are the guard; test both .bat and .sh paths.
**Do Not Build**: another abstraction layer ("workspace provider"). One name, one helper, one window.

## Definition of done
- [ ] Sweep complete (grep assertion green); [ ] deprecation path tested; [ ] removal date/window recorded in JOURNAL; [ ] Spec 05 lands cleanly on the merged helper.
