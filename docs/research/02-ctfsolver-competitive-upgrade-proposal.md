# ctfsolver Competitive Upgrade Proposal - 2026-12-13

**Status**: Proposal (research only - no application code was edited)
**Sources**: E14 Cairn project `proj_003` (Cairn/ThePrawnResearch) merged with local
Phase 1A evidence from this checkout.
**Raw harvest**: `docs/research/01-ctfsolver-cairn-harvest.md` (export of project
`proj_003`; E14 copy at `C:\Users\bryan\Projects\theprawnresearch\docs\research\03-ctfsolver-cairn-harvest.md`).
**Re-grounding**: every external URL cited below was re-opened live on 2026-12-13;
every repo claim was re-checked on this machine (see "Verification notes").

---

## 1. Baseline

### Stack
- Python 3.12 application: Streamlit dashboard (`streamlit_app.py`, 877 lines),
  FastMCP backend (`src/ctf_core/server.py`, 2911 lines, 114 MCP tools), 72-tool
  registry executed through Docker containers, SQLite state (`src/ctf_core/db.py`,
  791 lines, WAL mode), 4 agent CLIs (Claude Code, Codex, Kiro, OpenCode) run
  per-challenge, platform connectors for CTFd / rCTF / manual.
- 99 source modules / 27,058 lines; 16,476 lines of tests; 33 skill docs;
  8 Dockerfiles counted by the manifest (7 toolchain images under `docker/` plus
  root `Dockerfile.ctf-tools`) plus `Dockerfile.ctfsolver` for the app.

### Machine / memory constraints
- Windows 11, Intel Core Ultra 5 225U, **63.5 GB RAM**, **~371.9 GB free disk**,
  Docker Desktop 29.6.2. The WSL2 template (`docs/toolkit/.wslconfig.example`)
  suggests 8 GB / 4 cores for WSL, so Docker workloads should be budgeted to that,
  not the full host RAM.
- No `ctftoolkit/*` images are built on this host (only unrelated images exist),
  so no container-runtime feature can be exercised here without a multi-GB build.
  Sage is documented as ~2.5 GB and lazy-built (`docker_runner.py` comment).

### Top errors / bottlenecks / logs (observed)
1. `logs/threatintelctf-startup.stderr.log`: `Error: No such option '--workdir'` -
   `start_full.bat` forwards `%*` to `streamlit run`; `shift` does not change `%*`
   in cmd (verified with a 3-line batch probe). `start_full.sh` does not have this bug.
2. `tests/test_workdir.py::test_resolve_workdir_raises_when_nothing_set` fails on
   this machine because the test reads the real `~/.ctfsolver/config.json`
   (non-hermetic test; file exists here with a saved workdir).
3. `src/ctf_core/db.py:20` raises `EnvironmentError` at import time when
   `CTF_WORKDIR`/`CTFTOOLKIT_WORKSPACE` is unset - this blocks test collection
   (observed when running `tests/toolkit_reference/unit`).
4. Two competing workspace variables (`CTF_WORKDIR` vs `CTFTOOLKIT_WORKSPACE`),
   and the repo `.env` (line 43) sets the legacy `CTFTOOLKIT_WORKSPACE=workspace`.
5. 45 ruff findings across `src` + `streamlit_app.py` + `main.py` (41 in `src`,
   18 unused imports) while CI lints only `tests/test_examples_benchmarks.py`;
   ~49 bare `except:` / `except Exception:` sites; 92 tracked
   `.omo/run-continuation/*.json` session files.
6. The 60 preserved `tests/toolkit_reference` tests are excluded from CI by
   `norecursedirs`; when made runnable locally they give **238 passed / 2 failed**
   (`test_async_scan_f3`, `test_json_output_f6`).

### Test & eval surface
- Active suite: 164 collected -> **160 passed, 1 failed, 3 skipped = 99.4%**
  (skips excluded; the 1 failure is item 2 above).
- CI (`ci.yml`, Windows): 50 runs in `gh run list` history -
  **19 failures (2026-09-19..23, initial development) then 31/31 successes
  (2026-09-23..2026-10-12)** = 62% over the full window, 100% over the recent window.
- CI runs: lockfile check, `pip check`, compileall, pytest, advisory doctor,
  MCP smoke, manifest consistency, secret scan.

### Blind spots
- No coverage tooling configured, no UI tests, no rCTF/manual connector tests,
  no container-runtime tests, no agent-stream tests.
- Modules never imported by the active suite include `server.py`, `db.py`,
  `docker_runner.py`, all 14 `parsers/*`, `platform/*`, `observability/*`, and
  `agents.py` (only auth helpers are exercised).
- **Uptime is unknown for every runtime feature** (no telemetry; "unknown - Needs Seam").
  The only measurable uptime is CI workflow success (above).

---

## 2. Per-category upgrades

Coverage map for the 18 Phase 0 features (no feature dropped):
1->C1.1, 2->Do Now 4, 3->Do Now 4, 4->C1.3, 5->C1.2, 6->C1.2, 7->C2.1,
8->C4.1 + C4.3, 9->Do Next 3, 10->C2.3, 11->C2.2, 12->C1.3 + N2, 13->C3.1,
14->C3.2, 15->C4.1, 16->C1.1, 17->Do Next 5, 18->C4.3.

Summary table (all items are $0/no-API unless stated):

| Tag | Improvement | Evidence | Baseline -> Target | Cost/API | Machine fit | Effort/Testability |
|---|---|---|---|---|---|---|
| Fix/Log | Launcher argv contract + AppTest smoke (C1.1) | startup log; Streamlit AppTest docs (2026-12-13) | Known launch failure -> 0 unsupported args forwarded; AppTest critical path 0 exceptions | $0 | Tiny (<0.2 GB) | Low / deterministic |
| Fix/Log | One workdir source of truth + hermetic config tests (C1.2) | `config.py`, `db.py:20`, `.env:43`, local 6/7 | Two env names, 1 non-hermetic failure -> 7/7 with poisoned HOME; documented precedence | $0 | Tiny | Low / deterministic |
| Competitive | Agent run lifecycle event ledger (C1.3) | `agents.py:781` no overall timeout; 28/28 auth tests; Strix/CAI (2026-12-13) | Runtime uninstrumented -> every run has start/command/exit/artifact/terminal events with one run id | $0 local; model API only if an agent is run | Tiny orchestration | Medium |
| Streamline | MCP schema inventory + domain split (C2.1) | `server.py` 2911 lines, 114 tools | Hand-managed surface -> generated catalog, 100% unique names + valid schemas | $0 | Tiny | Medium |
| Fix/Log | DB import seam + hermetic DB tests (C2.2) | `db.py:20`; DB tests excluded from CI | Import fails without env, DB untested in CI -> collects without env; migrations/rollback in CI | $0 | Tiny | Medium |
| Fix/Log | Security guard negative matrix (C2.3) | `scope.py`, `net_guard.py`, `sanitize.py`, `command_whitelist.py`; scope/evidence 4/4 | Partial -> allow/deny covered per guard; secret canary never logged | $0 | Tiny | Medium |
| Competitive | Evidence provenance: hashes + claim links (C3.1) | `evidence.py`, `writeups.py`; 5/5 + 4/4; Strix validated findings (2026-12-13) | Free-form records -> every claim links to a hashed existing artifact; 0 dangling refs | $0 | Negligible metadata | Low |
| Streamline | Workflow-chain dry-run + I/O contracts (C3.2) | `workflow_chains.py` 1331 lines; 5/5 | Unit-tested but usefulness unknown -> 10 chains dry-run deterministically with explicit missing-prerequisite errors | $0 | Tiny | Medium |
| Streamline | Image cost baseline + smoke matrix (C4.1) | 8 Dockerfiles; no local images; Docker cache docs (2026-12-13) | Build time/size unknown -> recorded cold/warm time, compressed size, tool smoke per image | $0 (disk/network only) | Multi-GB disk, 8 GB WSL cap, serial builds | Medium |
| 10x Bet | CI seam campaign (C4.3) | 60 tests excluded; 2 fail when runnable; 31/31 CI runs | 60 excluded + no DB/UI/parser/runtime coverage -> all maintained tests collect; 0 unexpected skips; deterministic 20-run repeat | $0 on current CI | Unit tier small; image tier opt-in 8 GB | High |

### C1 - Harness & UI

**C1.1 [Fix/Log] Launcher argv contract + Streamlit AppTest smoke**
- Improvement: stop forwarding wrapper-only flags to Streamlit; add a subprocess
  test that captures the exact argv/env of `start_full`, and an AppTest smoke of
  the dashboard entrypoint.
- Evidence: `logs/threatintelctf-startup.stderr.log` (observed error);
  `start_full.bat` (`uv run streamlit run ... %*`); Streamlit AppTest docs
  (https://docs.streamlit.io/develop/api-reference/app-testing/st.testing.v1.apptest,
  re-opened 2026-12-13 - AppTest is the documented low-overhead way to test an app as-is).
- Baseline -> Target: `start_full --workdir X` fails at startup -> dashboard starts
  with the selected workdir; AppTest run of the entrypoint has 0 uncaught exceptions.
- Cost/API: $0, no API.
- Machine fit: negligible (<0.2 GB, <1 core).
- Human Eval: on a clean Windows profile, `start_full.bat --workdir D:\CTFs\demo`
  opens the dashboard and shows the workdir, with no CLI error.
- Agent Eval: fake-Streamlit wrapper test asserts argv contains no `--workdir` and
  env has `CTF_WORKDIR`; AppTest assertion is `len(at.exception) == 0`.
- Test Plan: repro = run the logged command; add `tests/test_launcher_argv.py`
  (subprocess with a stub executable) and `tests/test_dashboard_apptest.py`
  (`AppTest.from_file("streamlit_app.py").run()` with a temporary workdir).
  Edge cases: path with spaces; missing workdir (must exit with the documented error).
- Effort/Testability: Low / deterministic.

**C1.2 [Fix/Log] One workdir source of truth + hermetic config tests**
- Improvement: make `CTF_WORKDIR` canonical, keep `CTFTOOLKIT_WORKSPACE` as a
  deprecated alias with a warning for one release window, document the precedence
  chain, and inject the config path in tests instead of reading `$HOME`.
- Evidence: `src/ctf_harness_app/config.py` (5-level chain), `src/ctf_core/db.py:20`
  (import-time requirement), `.env:43`, local `test_workdir` 6/7 failure caused by the
  real `~/.ctfsolver/config.json`; pytest monkeypatch docs
  (https://docs.pytest.org/en/stable/how-to/monkeypatch.html, re-opened 2026-12-13).
- Baseline -> Target: two names + 1 non-hermetic failure -> one documented name,
  both still resolving, 7/7 tests green with `HOME` poisoned and with the real config present.
- Cost/API: $0.
- Machine fit: negligible.
- Human Eval: launch from a clean profile; state lands only under the chosen workdir;
  legacy variable prints a clear deprecation line.
- Agent Eval: table-driven precedence test (CLI > CTF_WORKDIR > config > legacy >
  error) with `monkeypatch`ed env/HOME; filesystem spy shows no read outside `tmp_path`.
- Test Plan: `tests/test_workdir.py` extended with a poisoned-HOME case; edge cases:
  both vars set, malformed config JSON, path with spaces/unicode.
- Effort/Testability: Low / deterministic.

**C1.3 [Competitive] Agent run lifecycle event ledger**
- Improvement: emit one local JSONL record per run event (start, command, exit,
  artifacts, terminal status, fallback reason) keyed by run id, and make resume /
  fallback decisions inspectable from it.
- Evidence: `agents.py:781` `run_streaming_agent` has heartbeat/no-output notices but
  no overall timeout or terminal event; auth surface 28/28 (`test_agent_auth`); Strix
  markets validated, proof-carrying findings
  (https://github.com/usestrix/strix, re-opened 2026-12-13); CAI is archived
  (https://github.com/aliasrobotics/cai, archive confirmed 2026-12-13 - borrow ideas, not code).
- Baseline -> Target: runtime behavior uninstrumented -> every deterministic
  fake-runner scenario (success, failure, timeout, cancellation) produces exactly one
  terminal event with matching run id and no credentials.
- Cost/API: $0 local; running a real agent uses the selected provider's API/quota.
- Machine fit: <0.3 GB orchestration; no extra runtime.
- Human Eval: from one failed run, a maintainer finds the exact command, exit code,
  stderr tail and fallback reason in under 3 minutes.
- Agent Eval: fake runner emits scripted outputs; assert event ordering, exactly one
  terminal event, container cleanup on timeout, and a secret canary is absent.
- Test Plan: seam = injectable runner in `agents.py`; `tests/test_agent_lifecycle.py`;
  edge cases: partial stdout, kill during fallback, stale container.
- Effort/Testability: Medium.

**Do Not Build / Simplify Instead (C1)**: do not replace Streamlit with a custom
SPA, add a second orchestrator, or add a multi-agent blackboard - fix the launcher,
keep one thin wrapper, and structure the existing single-run lifecycle first.

### C2 - Backend Tool Platform

**C2.1 [Streamline] MCP schema inventory + domain split**
- Improvement: generate the tool inventory from declarations, assert unique names
  and valid input schemas, and split `server.py` by domain only behind a stable
  registration interface (start with the highest-churn domains).
- Evidence: `server.py` 2911 lines; `toolkit_manifest.json` counts 114 MCP tools;
  MCP tool schemas are machine-readable by design; OTel instrumentation docs
  (https://opentelemetry.io/docs/languages/python/instrumentation/, re-opened 2026-12-13)
  support span/attribute/event structure.
- Baseline -> Target: hand-managed surface, 12/12 surface tests -> generated
  catalog is exact (114/114), 100% schemas validate, 0 duplicate names.
- Cost/API: $0.
- Machine fit: negligible runtime impact.
- Human Eval: browse the generated catalog by category and confirm an agent could
  pick the right tool from name + description + args.
- Agent Eval: snapshot test on count, uniqueness, JSON-schema validity, and
  handler presence for every registered tool.
- Test Plan: `tests/test_mcp_surface.py` extended with a catalog snapshot; edge
  cases: optional/default args, deprecated alias, tool without handler (must fail).
- Effort/Testability: Medium (do the index first, split only where churn justifies).

**C2.2 [Fix/Log] DB import seam + hermetic DB tests**
- Improvement: remove the import-time `EnvironmentError` (resolve the path lazily),
  and run schema-create/migrate/rollback/concurrency/backup tests against a temp DB in CI.
- Evidence: `db.py:20`; DB tests live only in excluded `tests/toolkit_reference`;
  Python sqlite3 transaction/commit documentation
  (https://docs.python.org/3/library/sqlite3.html, re-opened 2026-12-13).
- Baseline -> Target: import fails without env, DB untested in CI -> `import ctf_core.db`
  works with no env; migration suite runs on every CI job and is idempotent.
- Cost/API: $0.
- Machine fit: <0.2 GB, temp files only.
- Human Eval: initialize an empty workspace, upgrade a populated fixture, confirm data intact.
- Agent Eval: `pytest` collects with `CTF_WORKDIR` unset; running migrations twice is
  a no-op; a forced mid-transaction failure leaves the previous state readable.
- Test Plan: `tests/test_db.py` with an injected DB path; edge cases: interrupted
  migration, locked DB, missing parent dir.
- Effort/Testability: Medium.

**C2.3 [Fix/Log] Security guard negative matrix**
- Improvement: table-driven allow/deny tests for scope, network guard, sanitization
  and command whitelist; fail-closed defaults; secret redaction in error surfaces.
- Evidence: `scope.py`, `utils/net_guard.py`, `utils/sanitize.py`,
  `utils/command_whitelist.py`; only scope/evidence has active tests (4/4);
  Nuclei's template-driven scoping model
  (https://github.com/projectdiscovery/nuclei, re-opened 2026-12-13) as a reference for declarative, reviewable rules.
- Baseline -> Target: partial coverage -> every guard has allow and deny cases;
  a denied destination never reaches a transport (asserted with mocks).
- Cost/API: $0.
- Machine fit: negligible.
- Human Eval: operator gets a clear allow/deny explanation for hostname, IP,
  redirect and private-range inputs.
- Agent Eval: mocked socket/HTTP asserts zero calls for out-of-scope targets;
  canary secret never appears in logs or exceptions.
- Test Plan: `tests/test_security_guards.py`; edge cases: DNS rebinding,
  IPv6 literal, redirect to forbidden IP, shell metacharacters.
- Effort/Testability: Medium.

**Do Not Build / Simplify Instead (C2)**: do not split 114 tools into
microservices, migrate off SQLite, or invent a new policy DSL - generate an index,
extract only high-churn domains, and test the guards and DB you already have.

### C3 - Knowledge & Case Management

**C3.1 [Competitive] Evidence provenance for cases/writeups**
- Improvement: each evidence record carries the artifact path + SHA-256 + source run
  id + timestamp + claim + validation state; writeups reference evidence ids.
- Evidence: `evidence.py`, `writeups.py`, `cases.py`; 5/5 and 4/4 tests; Strix's
  validated-findings model (https://github.com/usestrix/strix, re-opened 2026-12-13).
- Baseline -> Target: free-form records -> 0 dangling references; every generated
  claim resolves to an existing hashed artifact.
- Cost/API: $0.
- Machine fit: negligible metadata; artifacts are user-controlled.
- Human Eval: a reviewer reproduces a writeup claim from the attached artifact
  without trusting the prose.
- Agent Eval: fixture create/update/delete; assert hash match, rejection of a
  dangling link, and stable export JSON.
- Test Plan: `tests/test_cases_writeups.py` extended; edge cases: artifact modified
  after capture, duplicate names, missing file.
- Effort/Testability: Low.

**C3.2 [Streamline] Workflow-chain dry-run + I/O contracts**
- Improvement: a deterministic dry-run mode per chain, with validated inputs/outputs
  and explicit missing-prerequisite errors; templates declare assumptions and
  expected artifact names.
- Evidence: `workflow_chains.py` 1331 lines, `solver_templates.py` 1353 lines,
  5/5 and 7/7 tests; pwntools' cohesive primitives
  (https://github.com/Gallopsled/pwntools, re-opened 2026-12-13) and CyberChef recipes
  (https://github.com/gchq/CyberChef, re-opened 2026-12-13) as reuse references.
- Baseline -> Target: passing unit tests, runtime usefulness unknown -> 10 curated
  chains dry-run with deterministic step sequences and clear stop reasons.
- Cost/API: $0.
- Machine fit: negligible in dry-run.
- Human Eval: a newcomer solves a seeded sample with a playbook; rubric: correct next
  step, understandable prerequisites, artifact found.
- Agent Eval: fixture input yields expected step sequence and schema; missing binary
  yields an explicit stop, never a hang.
- Test Plan: fake tool runner seam; edge cases: optional branch, failing middle step,
  unavailable binary.
- Effort/Testability: Medium.

**Do Not Build / Simplify Instead (C3)**: do not build a hosted knowledge graph or
a playbook marketplace - add hashes and links to existing local records and curate a
small high-confidence playbook set.

### C4 - Packaging, Testing & Operations

**C4.1 [Streamline] Image cost baseline + smoke matrix**
- Improvement: record cold build time, warm rebuild time, compressed size and one
  tool smoke result per image; optimize layers only where measured.
- Evidence: 8 Dockerfiles; no local images; Sage ~2.5 GB lazy; Docker cache and
  multi-stage docs (https://docs.docker.com/build/cache/ and
  https://docs.docker.com/build/building/multi-stage, re-opened 2026-12-13).
- Baseline -> Target: unknown local build facts -> baseline recorded for every
  image; warm no-change build under 10% of cold (revisit target after baseline);
  every image's smoke command passes.
- Cost/API: $0 (disk/network only).
- Machine fit: multi-GB disk, 8 GB WSL cap, serial builds only; Sage opt-in.
- Human Eval: cold-build `ctf-tools`, then Sage; verify binaries and disk recovery after prune.
- Agent Eval: script asserts image labels, tool version command, build target exists;
  writes size/time JSON artifact.
- Test Plan: optional Docker-marked smoke; edge cases: no network/cache, amd64 vs arm,
  Windows bind mounts, low disk.
- Effort/Testability: Medium.

**C4.3 [10x Bet] CI seam campaign**
- Improvement: incrementally unexclude the preserved tests by hermeticizing their
  dependencies (config/DB first), add AppTest + connector mocks + parser corpus +
  fake-Docker runtime + guard negatives, and split a fast unit tier from an opt-in
  image integration tier. Add coverage only around new seams.
- Evidence: 60 tests excluded; 238/240 pass when runnable; DB tests not in CI;
  31/31 CI runs green (window above); Streamlit AppTest docs and pytest monkeypatch
  docs (both re-opened 2026-12-13).
- Baseline -> Target: 60 excluded, no DB/UI/parser/runtime coverage -> all maintained
  unit tests collect and run in CI; 0 unexpected skips; 20 repeated CI runs identical.
- Cost/API: $0 on the current GitHub Actions tier.
- Machine fit: unit tier <2 GB / 2 cores; image tier opt-in, serial, 8 GB WSL cap.
- Human Eval: maintainer explains a failure from test output alone and reproduces it
  with one local command; PR rubric requires regression + edge case + seam.
- Agent Eval: CI asserts collection count, no unexpected skips, deterministic seeded
  subset repeats identically.
- Test Plan: start from the current baseline (160/161); target `db.py` import seam,
  `test_workdir` hermeticity, then AppTest; edge cases: no Docker daemon, HOME with a
  conflicting config, `CTF_WORKDIR` unset.
- Effort/Testability: High (1-2 weeks solo), but it multiplies every other item.

**Do Not Build / Simplify Instead (C4)**: do not chase 100% line coverage, build
every image at startup, or add a telemetry upload funnel - keep lazy images, local
redacted diagnostics and a deterministic unit tier.

---

## 3. Net-new categories

**N1 [10x Bet] Reproducible local benchmark pack + scored solve rate**
- Improvement: a versioned pack of redistributable challenge fixtures (inputs,
  expected artifacts/flags, toolchain manifest, run id) with deterministic scored
  outputs, starting with 10 fixtures, no model API in the baseline.
- Evidence: the Cairn ledger's own 10x bet; local `examples/local_challenges/` already
  has 5 toy challenge folders + `benchmarks.json`; `tests/test_examples_benchmarks.py` 4/4.
- Baseline -> Target: 5 ad-hoc examples, no score -> 10 versioned fixtures with
  per-category scores reproducible byte-for-byte on repeat runs.
- Cost/API: $0; optional local-LLM evaluation later (slow on this CPU).
- Machine fit: fixtures small; local model runs are the only heavy part - opt-in.
- Human Eval: a third party reproduces a score from the pack README alone.
- Agent Eval: `pytest tests/test_benchmark_pack.py` asserts every fixture's expected
  output matches on 2 consecutive runs and that scores are monotone in fixture count.
- Test Plan: extend `examples/local_challenges/benchmarks.json` into a versioned
  pack with a schema; edge cases: missing tool image (must skip with a reason, not fail).
- Trade-offs: maintainer curation time, licensing care for challenge material, and
  CPU-only model evaluation is slow - keep the baseline tool-only.

**N2 [Net-New] Deterministic run replay from the event ledger**
- Improvement: the existing `ExecutionReplayer` in `observability/tracing.py` (460 lines,
  currently unused outside one metrics hook) replays a run's JSONL events in order and
  diffs two runs' event streams - the foundation for regression-testing agent behavior.
- Evidence: `observability/tracing.py` defines `ExecutionReplayer` and
  `MetricsCollector`, but the only wiring in `src` is `docker_runner.py:503`.
- Baseline -> Target: replayer unused -> a recorded fake run replays to an identical
  event sequence and a changed run is flagged at the first divergent event.
- Cost/API: $0.
- Machine fit: tiny; replay is I/O-bound.
- Human Eval: a maintainer can see exactly where two runs diverged.
- Agent Eval: record -> replay -> compare returns "identical" for the same fixture and
  the expected diff for a mutated fixture.
- Test Plan: `tests/test_replay.py` using the C1.3 event ledger; edge cases: truncated
  log, out-of-order events, killed process without a terminal event.
- Depends on: C1.3.

**N3 [Net-New] Crash-safe run reconciliation and resume**
- Improvement: on startup, reconcile stale run records against live Docker state
   (container gone / still running / orphan), mark runs terminated, and offer a resume
  action with the last prompt and workspace state; rely on the existing per-challenge
   `STATE.md`/`JOURNAL.md` files for cross-agent handover.
- Evidence: `workspace.py` already has `load_harness_state`, `refresh_solved_from_ctfd`,
  `stop_running_agent`; the 49-challenge batch in `.agents/JOURNAL.md` needed four
  interrupted retries; `run_streaming_agent` has no overall timeout.
- Baseline -> Target: stale runs are only discovered by a human -> every interrupted run
  is classified automatically (0 orphans after reconcile) and resumable in one action.
- Cost/API: $0.
- Machine fit: negligible.
- Human Eval: kill an agent mid-run, restart the dashboard, see the run marked
  interrupted with a working resume button.
- Agent Eval: fake container states (running/gone/orphan) map to the expected
  classification; resume passes the last prompt path.
- Test Plan: `tests/test_run_reconcile.py` with a fake Docker adapter; edge cases:
  container still starting, two runs for one challenge, DB row missing.
- Depends on: C1.3.

Net-new Do Not Build: do not add model-API-dependent scoring to the baseline pack,
do not put live-agent tests in every PR, and do not build a second orchestrator for
replay/resume - extend the existing event ledger and workspace state.

---

## 4. Master ledger

### Do Now ($0, low effort, testable)
1. Fix `start_full.bat` argv forwarding + subprocess assertion (C1.1).
2. Single workdir precedence + poisoned-HOME test (C1.2).
3. DB import seam so tests collect without ambient env (C2.2).
4. rCTF/manual connector mock-HTTP fixtures and broader CTFd 401/429/pagination cases
   (not an upgrade item above; from the Cairn ledger, feature 2-3).
5. Evidence hash/link validation (C3.1).

### Do Next
1. MCP catalog snapshot + first domain split (C2.1).
2. Security guard negative matrix (C2.3).
3. Parser golden corpus across all 14 parser modules (from the Cairn ledger, feature 9;
   the "13" in the origin pack was corrected to 14 on re-grounding).
4. Workflow-chain dry-runs (C3.2).
5. Doctor JSON output + remediation codes (Cairn feature 17; effort low).
6. Launcher contract job in Windows CI (C4.3 first slice).

### Explore / 10x Bets
- Reproducible benchmark pack (N1) - the bold bet; trade-offs above.
- CI seam campaign (C4.3) - highest leverage but 1-2 weeks.
- Run replay (N2) and crash-safe resume (N3) - build after the event ledger.

### Missing Eval Prerequisites
- A clean Windows 11 + Docker Desktop runner and a documented WSL resource cap for image timing.
- A fake Docker daemon/agent adapter seam and a mock HTTP transport seam.
- A redistributable parser fixture corpus with expected normalized outputs.
- A stable event/result schema and redaction policy before collecting traces.
- A test collector that reports active/excluded/skipped counts and skip reasons.
- A human rubric/seeded benchmark before any "agent solve rate" claim (no baseline exists).

### Do Not Copy - Delete or Merge Instead
- Do not copy Strix's autonomous live-target validation into challenge runs; use
  bounded challenge containers and proof artifacts only.
- Do not depend on archived CAI (archived 2026-08-28, verified live 2026-12-13);
  borrow trace/benchmark ideas only.
- Do not rebuild CyberChef or CTFd; export to them when useful.
- Do not duplicate pwntools/Volatility/Nuclei capabilities already in the tool images;
  improve schemas, templates and tests around them.
- Merge the two workspace env names; merge repeated adapter error handling around the
  shared normalized contract; keep one thin launcher path and one local event format.
- Delete/retire: 92 tracked `.omo` session JSONs, 18 unused imports, the stale
  `src.ctf_core` import layout in `tests/toolkit_reference` (either fix it into CI or
  move it out of the test tree).

---

## Verification notes (Phase 1C re-grounding)

Checked locally and confirmed: launcher `--workdir` error (log + cmd `%*` probe);
CTFd 14/14; rCTF/manual uninstrumented; auth 28/28; competing env names and `.env:43`;
`test_workdir` 6/7 due to the real user config; 114 MCP tools; `server.py` 2911 lines;
policy 8/8; DB tests excluded; tracing wired only at `docker_runner.py:503`;
cases 5/5; results/evidence 4/4; playbooks 7/7, 5/5, 5/5; launcher tests 2/2 (+3 skipped);
doctor 9/9; CI 31/31 since 2026-09-23 and 19 earlier failures; full suite 160/161;
excluded unit subset 238/240.

Corrected after re-grounding: "13 parsers" -> **14 parser modules** in `src/ctf_core/parsers`;
"8 Dockerfiles" -> 8 counted by the manifest (7 toolchain + root `Dockerfile.ctf-tools`)
**plus** `Dockerfile.ctfsolver` = 9 in the repo; "scope 4/4" -> the 4 tests in
`test_results_evidence_scope.py` cover scope/results/evidence together.

Flagged: Volatility 3 appears in the Cairn summary without a URL - not re-verified, so
it is not used as evidence. CAI's "archived" status is confirmed (2026-08-28).
All 14 unique cited URLs were opened live on 2026-12-13: Streamlit AppTest, CTFd
releases, CTFd, httpx, Strix, CAI, sqlite3, pytest monkeypatch, OTel Python
instrumentation, Docker cache, Docker multi-stage, CyberChef, Nuclei, pwntools.
