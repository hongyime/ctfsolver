# Spec 03 - Agent run lifecycle event ledger (C1.3)

**Menu**: 3 · **Tag**: Competitive · **Exec**: E9 (Wave 2) · **Depends on**: 5 · **Blocks**: 12, 13, 8 (partially)
**Effort**: Medium (2-3 days) · **Cost**: $0 local; real-agent runs use provider quota only in manual checks · **Machine fit**: <0.3 GB orchestration

## Goal
Every agent run (Claude/Codex/Kiro/OpenCode, dashboard or batch) emits a correlated, inspectable local event record: start → command → exit → artifacts → terminal status, with fallback reasons - no credentials, ever.

## Background / evidence
- `src/ctf_harness_app/agents.py:781` `run_streaming_agent`: heartbeat + no-output notices exist; no overall timeout, no terminal event, exit code only. Auth/env surface 28/28 in `tests/test_agent_auth.py`; container runtime uninstrumented.
- Strix's validated-findings/proof model (https://github.com/usestrix/strix) and CAI tracing ideas (https://github.com/aliasrobotics/cai, **archived 2026-08-28 - ideas only, no dependency**) were the benchmark inputs.

## Scope
In: JSONL event sink (one file per run under the challenge dir), run-id generation/propagation through `run_claude/run_codex/run_kiro/run_opencode/run_auto/run_auto_with_fallback/run_batch`, fake-runner seam for tests, redaction of auth env values, schema v1 doc.
Out: OTel exporter, Jaeger/Prometheus, UI replay viewer (Spec 12 is replay), changing agent CLIs or prompts.

## Files to touch
`src/ctf_harness_app/agents.py`, optionally `src/ctf_core/observability/tracing.py` (reuse `MetricsCollector` event shape or leave untouched - decide in step 2), new `tests/test_agent_lifecycle.py`.

## Implementation steps
1. Freeze schema v1: `{run_id, ts, event, agent, action, exit_code?, artifact?, reason?}`; events: `started, command, heartbeat?(optional, off by default), finished, failed, timeout, cancelled, fallback`.
2. Add injectable runner seam: `run_streaming_agent(..., runner=None)` defaulting to current `subprocess.Popen` path; tests inject a scripted fake.
3. Wire events at start/command/finish/fallback points; guarantee exactly one terminal event (`finished|failed|timeout|cancelled`) in a `finally`.
4. Redact: reuse `mask_command` (agents.py:383); assert no env secret values in any event.
5. Add overall timeout parameter (default: none/disabled to preserve behavior; env-tunable) that kills the process group/container command and emits `timeout`.
6. Document schema in `docs/` (one short section) - Specs 12/13 consume it.

## Acceptance criteria
- **Baseline -> Target**: auth 28/28, runtime unknown → 100% of fake-runner scenarios (success/failure/timeout/cancel) emit ordered events with one run id and exactly one terminal event.
- **Human Eval**: from one failed fake run, maintainer finds command, exit code, stderr tail, fallback reason in <3 minutes from the JSONL alone.
- **Agent Eval**: `pytest tests/test_agent_lifecycle.py` asserts ordering, terminal uniqueness, cleanup-on-timeout (fake process killed), and secret-canary absence from all JSONL lines.
- **Test Plan**: repro = run a fake failure today and show no structured record; test type = unit with fake runner; edge cases: partial stdout then kill, cancellation during fallback, empty output with exit 0 (existing warning path still fires).

## Risks / Do Not Build
Risk: heartbeat spam inflating files - keep heartbeat events off by default, cap JSONL growth.
**Do Not Build**: a multi-agent blackboard, second orchestrator, or hosted trace backend. Structure the existing single-run lifecycle first.

## Definition of done
- [ ] Schema v1 documented; [ ] all 4 agent entrypoints + fallback emit events; [ ] fake-runner tests green incl. canary; [ ] existing 28 auth tests still green.
