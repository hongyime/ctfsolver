# Spec 02 - Workdir precedence + hermetic config tests (C1.2)

**Menu**: 2 · **Tag**: Fix/Log · **Exec**: E2 (Wave 0) · **Depends on**: none · **Blocks**: 17, 5, 1, 19
**Effort**: Low (<1 day) · **Cost**: $0 · **Machine fit**: negligible

## Goal
One documented workdir resolution order, proven by hermetic tests that never read the developer's real `~/.ctfsolver/config.json`.

## Background / evidence
- `src/ctf_harness_app/config.py`: 5-level chain (CLI flag > `CTF_WORKDIR` > session config > `CTFTOOLKIT_WORKSPACE` > error); repo-inside path rejected.
- `tests/test_workdir.py::test_resolve_workdir_raises_when_nothing_set` fails on this machine (6/7) because the real user config exists. Test comment even says "point it to a nonexistent path" but never does.
- pytest `monkeypatch` is the documented isolation tool: https://docs.pytest.org/en/stable/how-to/monkeypatch.html

## Scope
In: inject/point the session-config path in tests (env override or parameter); table-driven precedence tests; malformed-config and spaced/unicode-path cases; document the chain in README/config docstring (already mostly there - verify accuracy).
Out: the rename/deprecation itself (Spec 17), any change to precedence semantics.

## Files to touch
`src/ctf_harness_app/config.py` (small seam only if needed: config-path parameter/env override), `scripts/ctfsolver_config.py` (path override hook if needed), `tests/test_workdir.py`.

## Implementation steps
1. Reproduce baseline: run `pytest tests/test_workdir.py -q` → 1 failed on this machine, 0 failed on a clean profile (record both).
2. Add a config-path seam (e.g. `CTFSOLVER_CONFIG` env or function parameter) with the current default unchanged.
3. Rewrite the failing test to point at a nonexistent temp config; add poisoned-HOME variant (real-looking `workdir` in a fake HOME must be the *only* input when env vars are unset).
4. Add precedence table test: CLI > `CTF_WORKDIR` > session config > legacy var > `WorkdirError`; both-vars-set case; in-repo rejection case.
5. Add malformed-JSON config case (must fall through or error deterministically - pin current intended behavior in the test).

## Acceptance criteria
- **Baseline -> Target**: 6/7 non-hermetic → 7/7 (+new cases) repeatable with HOME unset, poisoned, or real.
- **Human Eval**: suite passes on this machine (real config present) and in CI (no config).
- **Agent Eval**: run the test file twice - once with real HOME, once with `HOME=<temp containing bogus workdir>` - identical results; filesystem spy (or tmp-only assertion) confirms no read of the real config path.
- **Test Plan**: repro = step 1; target `tests/test_workdir.py`; edge cases: both vars set, malformed JSON, path with spaces/unicode, in-repo path.

## Risks / Do Not Build
Risk: seam change alters production resolution - keep default behavior byte-identical, only add override.
**Do Not Build**: a config server or settings framework. One local JSON file, deterministic overrides.

## Definition of done
- [ ] Seam + rewritten/extended tests green with real and poisoned HOME; [ ] precedence documented; [ ] no production behavior change when override unset.
