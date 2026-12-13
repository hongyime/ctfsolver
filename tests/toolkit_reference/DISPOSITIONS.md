# Toolkit Reference Test Dispositions (Spec 19)

Inventory date: 2026-12-13. Method: every `test_*.py` under
`tests/toolkit_reference/` was collected and run individually (with
`CTFTOOLKIT_WORKSPACE` pointed at a temp dir), root causes recorded, then
buckets applied. Result after fixes: **353 passed, 7 skipped, 0 failed**
(`pytest tests/toolkit_reference`), archived files excluded via
`norecursedirs = ["archived", ...]` in `pyproject.toml`.

## Bucket A - fixed and unexcluded (run in CI)

Layout fixes applied: `from src.ctf_core` -> `from ctf_core` and patch targets
`"src.ctf_core.*"` -> `"ctf_core.*"` (27 files), plus
`Path(__file__).parent.parent / "src"` -> `.parent.parent.parent / "src"` in
root-level files. The patch-target fix matters: with the old `src.` prefix the
mocks silently missed and `test_container_hardening` made real Docker calls
(hang >90s, reproduced and fixed).

| Area | Files | Result |
|---|---|---|
| `unit/` (24 files) | async_scan_f3, binary_analysis_f1, command_whitelist, container_hardening, db_concurrency, dynamic_concurrency, flag_detector, flag_whitelist_p16, idempotency, json_output_f6, log_decision, metrics_wired_p5, mode_controller, nmap_parser, parser_fixes, platform, pull_retry, registry_security, sanitize, script_tools_f1, shodan_client, store_results_p06, windows_adapter (+1) | pass after fixes below |
| `security/` (2 files) | test_injection_resistance.py, test_phase2_security.py | 43 passed |
| `integration/` (4 files) | test_end_to_end.py (10p), test_startup_validation.py + test_platform_integration.py (17p/2s), test_mcp_handshake.py (7p after fix) | pass |
| root (6 files) | test_health.py, test_preservation.py, test_packaging.py (14 passed together), test_linux_compatibility.py (1p/5s), test_agent_pipeline.py (9p after fix), test_bug_condition.py (8p after fix) | pass |

Root causes fixed in Bucket A tests (stale tests, behavior intentional):

1. `unit/test_async_scan_f3.py::test_full_job_lifecycle` - server gained a
   target-scope gate; test now sets scope via
   `monkeypatch.setattr(srv, "_workspace_root", ...)` + `set_target_scope`.
2. `unit/test_json_output_f6.py::test_run_nmap_json_format` - same scope gate
   returned the block message instead of JSON; same hermetic scope setup.
3. `integration/test_mcp_handshake.py` - expected MCP server name
   `"ctf-toolkit"`; actual (and documented) name is `"ctfsolver"`.
4. `test_agent_pipeline.py`, `test_bug_condition.py` - resolved
   `tests/src/ctf_core/server.py` (FileNotFoundError); fixed to repo-root
   relative `src/ctf_core/server.py`.

## Bucket B - rewrite

None required: every valuable preserved suite fit Bucket A after layout fixes.
(The `src.ctf_core` -> `ctf_core` migration is the rewrite, applied in place.)

## Bucket C - archived opt-in (`tests/toolkit_reference/archived/`)

Moved with `git mv`, excluded by `norecursedirs`. Re-inclusion requires the
noted seam first; do not unexclude by editing this list alone.

| File | Reason (evidence 2026-12-13) |
|---|---|
| `test_docker_mcp.py` | Hangs >90s without live Docker/env (timeout, no completion) |
| `test_phase4_observability.py` | Hangs >120s standalone (timeout, no completion) |
| `hands_on/test_phase0_e2e.py` (now `test_phase0_e2e.py`) | Hangs >90s standalone (live e2e) |
| `test_mcp_server.py` (integration) | 8p/1f: `test_run_nmap_success` needs real nmap/Docker tool execution |
| `test_phase3_comprehensive.py`, `test_phase3_final.py`, `test_phase3_final_comprehensive.py`, `test_phase3_fixed.py`, `test_phase3_working.py` | Script-style suites: pytest collects 0 tests |

Note: `hands_on/` tier scripts (`t1_*.py` etc.) never matched `test_*.py` and
remain untouched reference material, not part of the 44-file inventory.
