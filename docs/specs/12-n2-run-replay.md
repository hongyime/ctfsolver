# Spec 12 - Deterministic run replay from the event ledger (N2)

**Menu**: 12 · **Tag**: Net-New · **Exec**: E16 (Wave 4) · **Depends on**: 3 · **Blocks**: none
**Effort**: Medium (2-3 days) · **Cost**: $0 · **Machine fit**: tiny, I/O-bound

## Goal
Recorded runs replay exactly: feed a Spec 03 JSONL ledger back through the replayer and get the identical event sequence; diff two runs and name the first divergent event. This is the regression-testing foundation for agent behavior.

## Background / evidence
- `src/ctf_core/observability/tracing.py` (460 lines) already defines `ExecutionReplayer`, `MetricsCollector`, `Tracer` - but the only wiring in `src/` is one metrics hook (`docker_runner.py:503`). The replayer is effectively dead code awaiting a real event source (Spec 03).
- Spec 03 schema v1 is the contract this spec consumes; do not invent a second format.

## Scope
In: adapter from JSONL ledger → replayer events; `compare(run_a, run_b)` returning first-divergence (index, event types, run ids); CLI/MCP surface only if an existing tool pattern fits trivially (else library-only + tests).
Out: executing replayed agent actions live, UI time-travel viewer, OTel import/export.

## Files to touch
`src/ctf_core/observability/tracing.py` (adapter + compare; reuse `ExecutionReplayer.load_recording/replay`), new `tests/test_replay.py`. Possibly `src/ctf_core/server.py` only for a `replay_run` tool if Spec 04's catalog pattern makes it a 10-line addition - optional, decide at implementation.

## Implementation steps
1. Define mapping ledger-event → replayer event (preserve run_id, ts, sequence index).
2. Implement pure replay: load → sort by recorded sequence (not wall clock) → emit normalized stream; assert stable across repeat loads.
3. Implement compare: first index where (event, agent, action, exit_code) differ; report both records + context window (±2 events).
4. Tests with fake-runner ledgers from Spec 03 fixtures: identical runs, mutated run (divergence at known index), truncated ledger (error names last good index), out-of-order lines (sorted by sequence field).

## Acceptance criteria
- **Baseline -> Target**: replayer unused (1 hook) → recorded fake run replays identically; mutated run flagged at exactly the first divergent event.
- **Human Eval**: maintainer opens a diff and states where/why two runs diverged in <2 minutes.
- **Agent Eval**: `pytest tests/test_replay.py` asserts identical-stream equality and exact divergence index for the mutated fixture.
- **Test Plan**: repro = today `ExecutionReplayer` has no ledger input path; test type = unit on fixture JSONL; edge cases: truncated file, missing terminal event, duplicate sequence numbers (must error deterministically).

## Risks / Do Not Build
Risk: wall-clock ordering flakes - sequence numbers are authoritative; timestamps display-only.
**Do Not Build**: a second orchestrator or live re-execution engine. Replay = reading records, nothing more.

## Definition of done
- [ ] Adapter + compare implemented on existing replayer; [ ] fixture tests green incl. truncation/ordering; [ ] no new event format introduced.
