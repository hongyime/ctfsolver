# Execution Plan - ctfsolver Competitive Upgrades (All 19 Tasks)

**Approved**: 2026-12-13 (Bryan: "I'm okay with all of them")
**Source**: `docs/research/02-ctfsolver-competitive-upgrade-proposal.md`, E14 Cairn `proj_003`
**Specs**: `docs/specs/01-*.md` ... `19-*.md` (menu numbers preserved from the pick list)

## How to read this

- **Menu #** = stable ID used in chat and spec filenames. Never renumber.
- **Exec #** = recommended implementation order below. It is *not* the same as Menu #.
- **Wave** = sequencing group. Tasks in a wave can run in parallel unless they touch the same files.
- Every task is $0/no-API-first. The only spend risk is agent model usage when *running* real agents (Tasks 3, 12, 13, 11) - all their tests use fakes by default.

## Dependency graph (what blocks what)

```
18 cleanup ─┐
2 workdir ──> 17 env merge ──> 5 DB seam ──> 19 reference tests ──> 10 CI campaign
2 workdir ──> 1 launcher/AppTest ────────────────────────────────────^
5 DB seam ──> 14 connector fixtures ─┐
6 guards (independent) ──────────────┤
15 parser corpus ────────────────────┤
3 event ledger ──> 12 replay         ├─> 10 CI campaign (final gate)
                 └─> 13 reconcile    │
7 evidence (independent)             │
4 MCP inventory/split (after 5)      │
8 workflow dry-run (after 3,14,15) ──┘
16 doctor JSON (independent, anytime)
9 image baseline ──> 11 benchmark pack
10 CI campaign ────> 11 benchmark pack (score runs in CI tiers)
```

Hard deps only: `17←2`, `5←2/17`, `1←2`, `19←5`, `12←3`, `13←3`, `8←3+14+15`, `10←1,5,6,14,15,19`, `11←9+10`.
Everything else is parallel-safe.

## Waves

### Wave 0 - Unblock (days 1-3, all Low, parallel-friendly)
| Exec | Menu | Task | Effort | Why first |
|---|---|---|---|---|
| E1 | 18 | Cleanup: `.omo` JSONs, unused imports, stale test imports | Low | Noise removal; makes later diffs reviewable. Touch nothing else. |
| E2 | 2 | Workdir precedence + hermetic config tests | Low | Fixes the only red test (`test_workdir` 6/7). Unblocks 17, 5, 1, 19. |
| E3 | 17 | Merge `CTFTOOLKIT_WORKSPACE` → `CTF_WORKDIR` (deprecate alias) | Low | Same files as E2; land immediately after as its own commit. |
| E4 | 5 | DB import seam + hermetic DB tests | Medium | Removes import-time `EnvironmentError`; unblocks 19 + 10. |

Parallel: E1 alone (touches tests/imports); E2→E3→E4 is one chain (same config/db files, sequential commits).

### Wave 1 - Test seams (days 3-7, Low/Medium)
| Exec | Menu | Task | Depends |
|---|---|---|---|
| E5 | 1 | Launcher argv contract + AppTest smoke | 2, 17 |
| E6 | 14 | Connector fixtures: rCTF/manual mocks + CTFd 401/429/pagination | 5 (needs importable db/config) |
| E7 | 6 | Security guard negative matrix | none |
| E8 | 15 | Parser golden corpus (14 modules) | none |

Parallel tracks: Windows launcher (E5) ∥ HTTP fixtures (E6) ∥ security (E7) ∥ parsers (E8). No shared files except `tests/` additions.
Slice of **10 (CI campaign) starts here**: add each new test file to CI as it lands; do not wait for E18.

### Wave 2 - Core platform (week 2)
| Exec | Menu | Task | Depends |
|---|---|---|---|
| E9 | 3 | Agent run lifecycle event ledger (JSONL + run id) | 5 |
| E10 | 7 | Evidence provenance (hash + claim links) | none (∥ E9) |
| E11 | 4 | MCP catalog snapshot first; domain split only for high-churn domains | 5 |
| E12 | 16 | Doctor JSON + remediation codes | none (∥ anytime) |

E9 is the keystone: E13/E14 (Menu 12/13) and half of E18's value depend on its event schema. Freeze the schema (v1) before building on it.

### Wave 3 - Knowledge, images, reconciliation (week 2-3)
| Exec | Menu | Task | Depends |
|---|---|---|---|
| E13 | 8 | Workflow-chain dry-run + I/O contracts | 3, 14, 15 |
| E14 | 19 | Reference-test reconciliation (60 excluded tests: fix/rewrite/archive) | 5, 17 |
| E15 | 9 | Image cost baseline + smoke matrix | none, but serial/heavy - schedule alone, overnight builds OK |

E14 dispositions feed E18; record a decision row per test file (no silent deletions).
E15 is the only multi-GB/disk-heavy task: one image at a time, 8 GB WSL cap, Sage last/opt-in.

### Wave 4 - Bets & net-new (week 3-4)
| Exec | Menu | Task | Depends |
|---|---|---|---|
| E16 | 12 | Deterministic run replay | 3 |
| E17 | 13 | Crash-safe reconciliation + resume | 3 |
| E18 | 10 | CI seam campaign (final gate: tiers, skip accounting, 20-run determinism) | 1, 5, 6, 14, 15, 19 |
| E19 | 11 | Benchmark pack + scored solve rate (10 fixtures, tool-only baseline) | 9, 10 |

E16 ∥ E17 (both consume the E9 ledger, touch different modules). E19 last: it needs measured images (E15) and CI tiers (E18) to be credible.

## Critical path (longest chain)

`2 → 17 → 5 → 19 → 10 → 11` and `3 → 8 → 10`. Protect E2/E4/E9 from scope creep; everything else can slip without moving the end date much.

## Guardrails for every task (carry into PR acceptance criteria)

1. $0 first; flag any paid/metered/lock-in element and pair with a $0 alternative.
2. Machine fit stated per task: this host 63.5 GB RAM, Docker budgeted to 8 GB/4 cores, ~372 GB free disk.
3. Every acceptance criterion is falsifiable: Human Eval rubric + deterministic Agent Eval + concrete Test Plan (repro, test file, edge cases).
4. No feature dropped: menu coverage = C1: 1,2,3 · C2: 4,5,6 · C3: 7,8 · C4: 9,10 · Net-new: 11,12,13 · Extras: 14,15,16 · Cleanup: 17,18,19.
5. Anti-bloat per spec's "Do Not Build" line is a review gate, not advice.

## How execution will run (per task)

1. Branch/PR per menu task (atomic, conventional commit, `.agents/STATE.md` + `JOURNAL.md` updated in same commit).
2. Implement smallest complete change → run its Agent Eval + full suite if cheap (`pytest -q`, currently ~2-3 min) → `lsp`/ruff on touched files.
3. Verify before claiming: read the test/CI result back; no "done" from exit codes alone.
4. Land in Exec order, but parallelize Wave 1-2 tracks; re-check the dependency graph before starting E13+.

## First three commits (recommended start)

1. E1/18 cleanup (imports + `.omo` retirement) - mechanical, zero risk.
2. E2/2 hermetic workdir test (test-only first, then precedence docs) - turns the suite green.
3. E3/17 env merge - same files, own commit, deprecation warning proves backward compat.
