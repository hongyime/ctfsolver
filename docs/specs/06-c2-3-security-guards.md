# Spec 06 - Security guard negative test matrix (C2.3)

**Menu**: 6 · **Tag**: Fix/Log · **Exec**: E7 (Wave 1) · **Depends on**: none · **Blocks**: 10 (slice)
**Effort**: Medium (2-4 days) · **Cost**: $0 · **Machine fit**: negligible

## Goal
Prove - with mocked transports, never real network - that out-of-scope targets are denied before any connection, shell metacharacters cannot escape sanitization, and secrets never leak into logs/errors.

## Background / evidence
- Guards: `src/ctf_core/scope.py`, `src/ctf_core/utils/net_guard.py` (`check_connection_allowed`), `src/ctf_core/utils/sanitize.py`, `src/ctf_core/utils/command_whitelist.py`, `src/ctf_core/utils/sudo_guard.py`.
- Only `test_results_evidence_scope.py` (4 tests, scope+results+evidence combined) covers this area actively; `docker_runner.py` performs the offline-network launch and pull-retry (MAX_PULL_RETRIES=3) - both need deny-path assertions.
- Reference model: Nuclei's declarative, reviewable scoping (https://github.com/projectdiscovery/nuclei) - borrow the table-driven style, not its engine.

## Scope
In: table-driven allow/deny tests per guard; fail-closed audit (every raise/return path classified); redirect-to-forbidden and DNS cases via mocks; canary-secret log assertions.
Out: new policy DSL, changing guard semantics (unless a test exposes a real bypass - then stop and spec the fix separately), live network calls in tests.

## Files to touch
New `tests/test_security_guards.py`; `src/ctf_core/scope.py`, `utils/net_guard.py`, `utils/sanitize.py`, `utils/command_whitelist.py` only if a bypass is found (minimal fix + regression test in same commit).

## Implementation steps
1. Inventory every guard entry point and its callers (grep); list allow/deny branches.
2. Write tables: hostname in/out of scope, IP, CIDR, IPv6 literal, subdomain trick (`evil.example.com.attacker.test`), private-range (127/10/192.168/169.254), redirect chain ending out-of-scope.
3. Mock socket/HTTP transport at the seam each guard actually uses; assert zero transport calls for denied inputs.
4. Sanitizer/whitelist tables: `;`, `&&`, `|`, backticks, `$()`, quotes, newline injection, leading-dash flags.
5. Canary test: plant a fake secret in env/args; run allowed+denied paths; assert canary absent from logs/exceptions (reuse `mask_command` expectations).

## Acceptance criteria
- **Baseline -> Target**: partial (4 combined tests) → every guard module has allow+deny cases; 0 network calls for denied targets in mocks.
- **Human Eval**: operator can read one deny message per case and state why it was denied.
- **Agent Eval**: `pytest tests/test_security_guards.py` green AND a mutation check: temporarily flipping one deny to allow makes exactly its case fail (do locally, revert).
- **Test Plan**: repro = existing gap (guard modules unimported by active suite); test type = unit with transport mocks; edge cases: DNS-rebinding shape (resolve-then-change via mock), redirect loop, empty/None target.

## Risks / Do Not Build
Risk: over-mocking hides real bypasses - keep one test per guard at the highest practical seam (the function the runner actually calls).
**Do Not Build**: a new policy DSL or replacing the guards. Consolidate and prove what exists.

## Definition of done
- [ ] Matrix green in CI with network disabled in test env; [ ] any bypass found fixed separately with regression test; [ ] deny messages reviewed for clarity.
