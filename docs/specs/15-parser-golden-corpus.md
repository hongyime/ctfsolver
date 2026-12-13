# Spec 15 - Parser golden corpus for all 14 parser modules (Extras)

**Menu**: 15 · **Tag**: Competitive · **Exec**: E8 (Wave 1) · **Depends on**: none · **Blocks**: 8 (fixtures), 10 (slice)
**Effort**: Medium (3-5 days) · **Cost**: $0 · **Machine fit**: corpus <1 GB; stream large inputs; <1 core per parser test

## Goal
Every output parser has golden-file contract tests: representative valid output → stable normalized JSON with provenance; malformed input → typed error, never a traceback or silent empty result.

## Background / evidence
- `src/ctf_core/parsers/`: 14 modules (capa, ferox, ffuf, floss, generic, hashcat, hydra, masscan, nikto, nmap, nuclei, sploit, sqlmap, volatility). Shared shape: `generate_summary` ×14, `format_for_database` ×9 (AST-verified duplication - the contract to pin, not refactor in this spec).
- Active suite imports **none** of them; provenance ideas from CyberChef recipes (https://github.com/gchq/CyberChef) and Nuclei templates (https://github.com/projectdiscovery/nuclei), both re-opened 2026-12-13.

## Scope
In: per-parser golden fixtures (≥3 each: minimal valid, rich valid, malformed/truncated), normalized-output schema assertion, provenance fields if the parser already emits source info (else assert current fields - no schema invention).
Out: fixing parser bugs beyond trivial crash-on-malformed (file separately if found), CyberChef clone, new parsers, performance work.

## Files to touch
`tests/golden/parsers/<tool>/` fixtures (new), new `tests/test_parsers_golden.py` (parametrized). `src/ctf_core/parsers/*.py` only for crash-on-malformed fixes, each with its golden case in the same commit.

## Implementation steps
1. For each parser: capture/generate one minimal real-shaped sample output (nmap XML, ffuf JSON, etc. - hand-written minimal, no live target data).
2. Golden test: parse → assert normalized structure (keys/types/counts) + determinism (parse twice, equal).
3. Malformed cases: empty, truncated mid-record, wrong type (JSON where XML expected), oversized line - assert typed error or documented empty result, whichever the parser contract chooses today (pin it).
4. Provenance assertion where supported: source tool/version fields round-trip unchanged.
5. Any crash found → minimal fix + regression golden in same commit; list non-trivial bugs in PR description for separate specs.

## Acceptance criteria
- **Baseline -> Target**: 0/14 parsers covered in active suite → 14/14 with ≥3 goldens each; malformed input raises typed errors in 100% of cases.
- **Human Eval**: reviewer compares one normalized output per parser against its raw fixture and agrees field-for-field.
- **Agent Eval**: `pytest tests/test_parsers_golden.py` green; repeat-parse equality asserted per fixture.
- **Test Plan**: repro = grep tests for parser imports (0 today); test type = parametrized unit/golden; edge cases: empty file, truncated, unicode in paths/URLs, very long line (size-capped fixture).

## Risks / Do Not Build
Risk: golden brittleness to benign formatting - assert structure/counts, not raw string equality, except where the parser's machine output is itself the contract.
**Do Not Build**: a universal parser framework or new operations engine. Pin the 14 existing contracts.

## Definition of done
- [ ] 14×≥3 goldens green; [ ] malformed behavior pinned per parser; [ ] crash fixes (if any) minimal + regressed; [ ] fixture provenance noted (hand-written/synthetic).
