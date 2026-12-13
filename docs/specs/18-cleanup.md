# Spec 18 - Cleanup: retire session artifacts, unused imports, stale test imports (Cleanup)

**Menu**: 18 · **Tag**: Streamline · **Exec**: E1 (Wave 0, first) · **Depends on**: none · **Blocks**: none (unblocks reviewability of everything else)
**Effort**: Low (half day) · **Cost**: $0 · **Machine fit**: negligible

## Goal
Remove the three known noise sources so every subsequent diff is reviewable: 92 tracked `.omo` session JSONs, 18 unused imports (45 ruff findings total), and the stale `src.ctf_core` import layout in `tests/toolkit_reference`.

## Background / evidence (verified 2026-12-13)
- `git ls-files .omo` = 92 files (`.omo/run-continuation/ses_*.json`, 214 bytes each); `.gitignore` has no `.omo/` entry.
- `ruff check src` = 41 findings (18 F401 unused imports, 15 E701, ...); `streamlit_app.py`+`main.py` bring the total to 45. CI lints only `tests/test_examples_benchmarks.py`.
- `tests/toolkit_reference/unit/test_binary_analysis_f1.py:10` does `from src.ctf_core.db import ...` while the active suite uses `pythonpath=["src"]` + `ctf_core.*` - two layouts, one broken without env (Spec 05).

## Scope
In: `.omo/` → `.gitignore` + `git rm --cached` (files stay on disk); ruff F401 fixes in `src/` (safe, `--fix` for F401 only, then manual review); decide toolkit_reference import fix *here only if trivial* (path insert) else leave disposition to Spec 19 - do not half-fix.
Out: E701/E402 style refactors, behavioral changes, deleting the reference tests, touching `.agents/` (keep STATE/JOURNAL - they are deliberate).

## Files to touch
`.gitignore`, 92 `.omo` files (untracked), `src/**/*.py` (import lines only), `streamlit_app.py`/`main.py` import lines if F401-flagged. No logic lines.

## Implementation steps
1. Baseline counts recorded: `git ls-files .omo | wc -l`, `ruff check src --statistics`.
2. `.gitignore`: add `.omo/`; `git rm -r --cached .omo` (verify files still exist locally after).
3. `ruff check src --select F401 --fix`; review diff hunk-by-hunk (imports only); re-run suite.
4. toolkit_reference imports: if a one-line `sys.path`/`pythonpath` fix makes collection work *with* Spec 05's timing, note it for Spec 19; otherwise leave untouched in this spec.
5. Optional (same PR only if zero-risk): add `ruff check src --select F401` to CI as a ratchet (Spec 10 slice A may own this instead - coordinate, don't duplicate).

## Acceptance criteria
- **Baseline -> Target**: 92 tracked session files + 18 unused imports → 0 tracked `.omo` files; F401 = 0 in `src/`; test suite pass count unchanged (160/161 baseline, same 1 known failure until Spec 02).
- **Human Eval**: `git status` clean of session noise; a reviewer can read the diff in minutes (imports + gitignore only).
- **Agent Eval**: `git ls-files .omo` empty; `ruff check src --select F401` exits 0; `pytest -q` result identical to baseline.
- **Test Plan**: repro = step 1 counts; test type = full-suite regression (no new tests needed - the suite IS the test); edge cases: a file under `.omo/` that is actually referenced by code (grep proves none), an F401 that is a re-export (check `__init__.py` files manually before fixing).

## Risks / Do Not Build
Risk: removing a load-bearing re-export import - F401 in `__init__.py` gets manual review, never blind --fix.
**Do Not Build**: a formatting/lint overhaul. This spec is deletion of noise, nothing else.

## Definition of done
- [ ] `.omo` ignored + untracked (on-disk intact); [ ] F401 zero; [ ] suite result unchanged; [ ] diff contains no logic changes (verified by reviewer).
