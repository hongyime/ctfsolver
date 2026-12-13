# Spec 08 - Workflow-chain dry-run + I/O contracts (C3.2)

**Menu**: 8 · **Tag**: Streamline · **Exec**: E13 (Wave 3) · **Depends on**: 3, 14, 15 · **Blocks**: none
**Effort**: Medium (2-4 days) · **Cost**: $0 · **Machine fit**: negligible in dry-run

## Goal
Any workflow chain can be dry-run deterministically: given fixture inputs it prints the exact step sequence, tool, and expected artifacts - or stops immediately with a named missing prerequisite. No Docker, no network, no hangs.

## Background / evidence
- `src/ctf_core/workflow_chains.py` (1,331 lines), `solver_templates.py` (1,353), `playbook_scoring.py` (593); tests 5/5 + 7/7 - scoring/selection tested, execution usefulness unknown.
- References: pwntools cohesive primitives (https://github.com/Gallopsled/pwntools), CyberChef reusable recipes (https://github.com/gchq/CyberChef).

## Scope
In: `dry_run(chain_id, inputs)` returning ordered steps with declared inputs/outputs; prerequisite validation (binary/image/file) with explicit stop reasons; contracts declared per template (assumptions, expected artifact names); tests for 10 curated chains.
Out: executing chains in dry-run, adding new chains beyond the curated 10, recommendation/marketplace features, playbook-scoring changes.

## Files to touch
`src/ctf_core/workflow_chains.py`, `src/ctf_core/solver_templates.py` (contract fields only), possibly `src/ctf_core/tool_packs.py` (prereq source), new `tests/test_workflow_dryrun.py`.

## Implementation steps
1. Pick 10 chains (highest `score_playbooks` usage / existing golden expectations in `tests/golden/workflow_suggestion_expectations.json`).
2. Declare per-step contract: inputs, outputs (artifact names), requires (tool/image/file).
3. Implement dry-run as a pure function over the chain graph + a fake capability probe seam (injectable, defaults to real `shutil.which`/registry checks).
4. Stop conditions return structured reasons: `missing_binary`, `missing_image`, `missing_input`, `failed_step` (simulated), never raise bare exceptions or hang.
5. Tests: golden step sequences per chain; each stop reason triggered once; output schema assertion.

## Acceptance criteria
- **Baseline -> Target**: unit-pass, usefulness unknown → 10/10 curated chains dry-run deterministically (byte-identical repeat output); missing prerequisite = named stop, 0 hangs (test timeout enforced).
- **Human Eval**: newcomer runs a seeded sample; rubric - correct next step named, prerequisites understandable, expected artifact path clear.
- **Agent Eval**: `pytest tests/test_workflow_dryrun.py` green; repeat-run equality asserted; unavailable-binary fixture yields `missing_binary` naming the binary.
- **Test Plan**: repro = today there is no dry-run entrypoint (score-only); test type = unit with fake probe; edge cases: optional branch skipped, middle step would fail, image present but binary absent.

## Risks / Do Not Build
Risk: contract duplication with registry/tool_packs - reference, don't copy, capability data.
**Do Not Build**: hundreds of generic playbooks or a recommendation marketplace. Curate 10 good chains.

## Definition of done
- [ ] Dry-run API + 10 contracts; [ ] stop-reason taxonomy tested; [ ] existing template/chain tests still green; [ ] docs list the 10 chains.

## Implementation note (2026-12-13)
Landed as dry_run_workflow_chain in workflow_chains.py (pure, probe seam). Only 9 chains exist in the repo (spec assumed 10); all 9 are curated/tested.
