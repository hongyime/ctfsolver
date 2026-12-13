# Spec 16 - Doctor: machine-readable JSON + remediation codes (Extras)

**Menu**: 16 · **Tag**: Streamline · **Exec**: E12 (Wave 2, anytime) · **Depends on**: none · **Blocks**: none
**Effort**: Low (1-2 days) · **Cost**: $0 · **Machine fit**: negligible

## Goal
Every doctor check returns `{status: pass|warn|fail, code, remediation}` in both human and JSON modes, so a new user (or CI, or a support paste) can act without reading source.

## Background / evidence
- `src/ctf_core/doctor.py` (627 lines); `tests/test_doctor.py` 9/9; CI step is advisory (`continue-on-error: true`) because agent auth is absent in CI - JSON mode makes that distinction explicit instead of mushy.
- `scripts/doctor.py` wrapper exists; `--no-images` flag in use.

## Scope
In: `--json` output mode with stable schema, per-check remediation strings (command to run / file to create), exit-code mapping (fail=1, warn=0 documented), tests with injected failing probes.
Out: telemetry/upload, auto-fixing the machine, new checks beyond what's broken/misleading today (small additions allowed only if they replace a vague message).

## Files to touch
`src/ctf_core/doctor.py`, `scripts/doctor.py` (flag passthrough only), `tests/test_doctor.py` (extend). CI step updated to capture JSON artifact (optional, Spec 10 slice).

## Implementation steps
1. Inventory current checks + messages; classify each pass/warn/fail with a stable code (`docker_daemon`, `workdir_missing`, `auth_claude`, ...).
2. Add `--json` emitting `{"checks":[{name,status,code,remediation,detail}], "summary":{...}}`; human output derived from the same data (single source).
3. Keep default human output byte-stable where practical (existing users/scripts may grep it) - additive changes only.
4. Tests: inject probes for missing executable, daemon down, invalid workdir → assert status/code/remediation key + exit codes; schema test (keys/types stable).

## Acceptance criteria
- **Baseline -> Target**: 9/9 text tests → every required check emits machine status + remediation; JSON schema pinned by test; CI consumes it without `continue-on-error` ambiguity (fail vs warn explicit).
- **Human Eval**: deliberately break Docker/workdir on a test profile; a newcomer fixes both from doctor output alone.
- **Agent Eval**: `pytest tests/test_doctor.py` green incl. injected-failure cases; `--json` output parses and validates against the pinned schema.
- **Test Plan**: repro = run doctor with daemon stopped today (text-only); test type = unit with fake probes; edge cases: PATH entry inaccessible, daemon hangs (timeout → fail with code, not hang), stale image label.

## Risks / Do Not Build
Risk: schema churn - version the JSON (`schema_version: 1`) from day one.
**Do Not Build**: a diagnostics-upload funnel or auto-repair. Local, redacted, advisory.

## Definition of done
- [ ] `--json` + remediation codes; [ ] human output preserved; [ ] tests incl. injected failures; [ ] CI advisory step annotated with warn/fail semantics.
