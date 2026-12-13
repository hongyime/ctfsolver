# Spec 14 - Connector contract fixtures: CTFd hardening + rCTF/manual seams (Extras)

**Menu**: 14 · **Tag**: Fix/Log · **Exec**: E6 (Wave 1) · **Depends on**: 5 · **Blocks**: 8 (partially), 10 (slice)
**Effort**: Low-Medium (1-3 days) · **Cost**: $0 · **Machine fit**: tiny (<0.1 GB)

## Goal
All three platform connectors (CTFd, rCTF, manual) are proven against hermetic mock-HTTP fixtures: pagination, 401/429/malformed-JSON, attachment naming - with typed errors and no token ever logged.

## Background / evidence
- `src/ctf_harness_app/ctfd.py`: `CTFdClient` with `fetch_bytes` exponential backoff (3 attempts, 502/503/504/429), `normalize_base_url`, `solved_challenge_ids`; `tests/test_ctfd.py` 14/14 - but no live-contract cases for error shapes.
- `src/ctf_harness_app/platforms/{base,ctfd,rctf,manual,registry}.py`: `submit_flag` on CTFd connector is a stub returning "Submit via browser" (accepted=false) - pin that behavior in a test so it can't silently change.
- CTFd API churn is real: release notes show API changes across 3.8.x (https://github.com/CTFd/CTFd/releases, re-opened 2026-12-13). httpx-style strict timeouts are the reference (https://github.com/encode/httpx) - but this repo uses `requests`; do not swap HTTP libs in this spec.

## Scope
In: shared fixture transport seam (injectable session/transport), ≥10 cases per connector (valid list/detail/download, pagination cursor, 401, 429 with Retry-After, malformed JSON, empty page), normalized-field assertions, canary-token log check.
Out: HTTP library migration, new platforms, live-server tests, submit-flag implementation (explicitly out - current documented behavior is browser submission).

## Files to touch
`src/ctf_harness_app/ctfd.py` (transport seam only), `platforms/rctf.py`, `platforms/manual.py` (seam/error shape only if needed), `tests/test_ctfd.py` (extend), new `tests/test_platform_contracts.py`.

## Implementation steps
1. Add transport injection to `CTFdClient` (default = current requests behavior, unchanged).
2. Build fixture responses mirroring real CTFd/rCTF payloads (list with `solved_by_me`, detail with files/hints, pagination `next`).
3. Cases per connector: happy path field mapping; 401 → `AuthError`; 429 → backoff then typed failure; malformed JSON → typed error (no traceback leak); attachment filename sanitization (`../`, spaces, unicode).
4. Manual connector: YAML/dict input validation cases (missing fields → named error listing fields).
5. Canary: token string asserted absent from all captured logs/exceptions.

## Acceptance criteria
- **Baseline -> Target**: CTFd 14/14 basic, rCTF/manual 0 → ≥10 contract cases per connector green; every request bounded by timeout; 0 silently dropped attachments.
- **Human Eval**: import one valid + one malformed fixture per platform; errors name the field/status precisely.
- **Agent Eval**: `pytest tests/test_platform_contracts.py tests/test_ctfd.py` green with network disabled; canary absent from logs.
- **Test Plan**: repro = today rCTF auth/list paths have no tests (grep proves 0 imports in tests); test type = unit with fake transport; edge cases: empty pagination page, duplicate filenames, missing optional metadata, `submit_flag` stub contract pinned.

## Risks / Do Not Build
Risk: fixture drift vs real platforms - fixtures mirror documented payloads; note source/date in fixture headers.
**Do Not Build**: a plugin marketplace, a generic super-connector framework, or a `requests`→`httpx` migration (separate decision if ever).

## Definition of done
- [ ] Transport seam + ≥10 cases/connector; [ ] stub-submit contract pinned; [ ] no HTTP lib change; [ ] existing 14 CTFd tests still green.
