# Spec 01 - Launcher argv contract + Streamlit AppTest smoke (C1.1)

**Menu**: 1 · **Tag**: Fix/Log · **Exec**: E5 (Wave 1) · **Depends on**: 2, 17 · **Blocks**: 10
**Effort**: Low (<1 day) · **Cost**: $0, no API · **Machine fit**: negligible (<0.2 GB, <1 core)

## Goal
`start_full.bat --workdir <path>` (and `--port`) must work on Windows exactly like `start_full.sh` does on POSIX, and the dashboard entrypoint must have a cheap smoke test that runs in CI without a browser.

## Background / evidence (verified 2026-12-13)
- `logs/threatintelctf-startup.stderr.log`: `Error: No such option '--workdir'`.
- `start_full.bat` ends with `uv run streamlit run "%ROOT%streamlit_app.py" %*`; cmd `shift` does not alter `%*` (verified with a 3-line .bat probe: args unchanged after two shifts). `start_full.sh` correctly forwards only remaining `"$@"`.
- Streamlit AppTest is the documented low-overhead test API: https://docs.streamlit.io/develop/api-reference/app-testing/st.testing.v1.apptest

## Scope
In: fix .bat argv handling (collect remaining args after consuming `--workdir`/`--port`); subprocess test with a stub `streamlit`/`uv` that captures argv+env; AppTest smoke of `streamlit_app.py` with a temp workdir.
Out: replacing Streamlit, changing dashboard UI, Linux launcher rewrite (already correct - only add a contract assertion).

## Files to touch
`start_full.bat` (fix), `tests/test_portable_launchers.py` (extend), new `tests/test_launcher_argv.py`, new `tests/test_dashboard_apptest.py`. No `src/` changes expected.

## Implementation steps
1. Reproduce: run `start_full.bat --workdir <tmp>` on Windows; capture the `--workdir` error (baseline).
2. Fix .bat: build a `REMAINING` arg string during the two flag consumes (append `%~2`-style pairs carefully for quoted paths with spaces); pass only `REMAINING` to streamlit.
3. Add argv test: stub executable records argv/env to a JSON file; assert no `--workdir`/`--port`, `CTF_WORKDIR` set, spaced path intact.
4. Add AppTest smoke: `AppTest.from_file("streamlit_app.py").run(timeout=...)` in a temp workdir; assert zero exceptions and sidebar workdir widget present.
5. Add same argv assertion for `start_full.sh` path (existing stub pattern).

## Acceptance criteria
- **Baseline -> Target**: documented launch fails → both launchers start with selected workdir; AppTest critical path 0 uncaught exceptions; 0 unsupported options forwarded.
- **Human Eval**: on a clean Windows profile, `start_full.bat --workdir D:\CTFs\demo` opens the dashboard showing that workdir, no CLI error.
- **Agent Eval (deterministic)**: `pytest tests/test_launcher_argv.py tests/test_dashboard_apptest.py` green; stub capture JSON contains no `--workdir` token in streamlit argv.
- **Test Plan**: repro = step 1 command; test types = subprocess contract + AppTest unit. Edge cases: workdir path with spaces; missing workdir (must exit 1 with documented message, not hang); `--port`-only invocation.

## Risks / Do Not Build
Risk: cmd quoting for spaced paths - cover in test, do not solve with a framework.
**Do Not Build**: a cross-platform launcher framework or SPA rewrite. One thin wrapper, one Python entrypoint.

## Definition of done
- [ ] .bat fix + `.sh` contract assertion; [ ] 2 new test files green in CI; [ ] full suite still green; [ ] STATE/JOURNAL updated in same commit as code.
