# Spec 13 - Crash-safe run reconciliation and resume (N3)

**Menu**: 13 · **Tag**: Net-New · **Exec**: E17 (Wave 4) · **Depends on**: 3 · **Blocks**: none
**Effort**: Medium (2-4 days) · **Cost**: $0 · **Machine fit**: negligible

## Goal
On startup the dashboard reconciles every non-terminal run against live Docker state (still running / gone / orphan), marks interrupted runs terminal, and offers one-action resume with the last prompt + workspace state - so an interrupted 49-challenge batch never needs manual archaeology again.

## Background / evidence
- `src/ctf_harness_app/workspace.py` already has `load_harness_state`, `refresh_solved_from_ctfd`, `stop_running_agent`; per-challenge `STATE.md`/`JOURNAL.md` exist for cross-agent handover.
- `.agents/JOURNAL.md` (2026-10-12): the 49-challenge batch needed four interrupted retries; `.harness-state.json` is the on-disk run record.
- `agents.py` `run_streaming_agent` has heartbeat but no overall timeout/terminal classification (Spec 03 fixes the ledger; this spec consumes it).

## Scope
In: startup reconcile pass (fake-Docker seam for tests), classification taxonomy, terminal-event emission for killed processes, dashboard resume action reusing existing prompt builders (`build_followup_prompt`), `STATE.md` note on resume.
Out: auto-resuming without user action, killing containers not owned by this harness, cross-machine run migration.

## Files to touch
`src/ctf_harness_app/workspace.py` (reconcile), `src/ctf_harness_app/agents.py` (resume entry reusing Spec 03 events), `streamlit_app.py` (resume button/status chip - minimal), new `tests/test_run_reconcile.py`.

## Implementation steps
1. Taxonomy: `running` (container alive), `interrupted` (process gone, no terminal event), `orphaned` (container alive, no matching run record), `complete` (terminal event present).
2. Reconcile function: iterate run records → query Docker adapter (injectable) → classify → for interrupted, append terminal `failed` event with reason `interrupted` to the ledger (Spec 03 format).
3. Resume: rebuild prompt via `build_followup_prompt(challenge_dir, ...)`, launch through existing `run_auto` path with a new run id linked to the old (`resumes` field).
4. UI: chip on interrupted runs + Resume button; no new pages.
5. Tests with fake Docker adapter: all four classifications, two-runs-one-challenge, DB row missing, container still starting (grace: leave `running`).

## Acceptance criteria
- **Baseline -> Target**: stale runs found only by a human → 100% of interrupted runs classified automatically at startup (0 orphans unreported), resumable in one action.
- **Human Eval**: kill an agent mid-run, restart dashboard, see the run marked interrupted with a working Resume that continues from the last prompt.
- **Agent Eval**: `pytest tests/test_run_reconcile.py` asserts classification table + exactly one terminal event appended per interrupted run + resume passes the correct prompt path to the fake runner.
- **Test Plan**: repro = simulate missing terminal event (fixture ledger); test type = unit with fake Docker; edge cases: container starting, duplicate runs, missing DB row, Docker daemon down (reconcile must degrade to "unknown", never crash startup).

## Risks / Do Not Build
Risk: reconciler kills a legitimately running container - it must never kill; classify-only for `running`, act only on records with no live process.
**Do Not Build**: auto-resume loops or a job supervisor. Human-in-the-loop resume only.

## Definition of done
- [ ] Taxonomy + reconcile + resume action; [ ] fake-Docker tests green; [ ] daemon-down startup still works; [ ] no external containers touched (asserted in tests for foreign labels).
