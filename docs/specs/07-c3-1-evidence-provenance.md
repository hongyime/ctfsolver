# Spec 07 - Evidence provenance: hashed artifacts + claim links (C3.1)

**Menu**: 7 · **Tag**: Competitive · **Exec**: E10 (Wave 2) · **Depends on**: 3 (run id; optional until then) · **Blocks**: none
**Effort**: Low (1-2 days) · **Cost**: $0 · **Machine fit**: negligible metadata

## Goal
Every evidence record and writeup claim resolves to an existing artifact file with a matching SHA-256 - broken or stale references fail loudly instead of silently rotting.

## Background / evidence
- `src/ctf_core/evidence.py`, `writeups.py`, `cases.py`; tests 5/5 (`test_cases_writeups.py`) + 4/4 (evidence/scope) - shape tested, provenance not guaranteed.
- Benchmark: Strix validated findings with proof artifacts (https://github.com/usestrix/strix).

## Scope
In: add `artifact_path`, `sha256`, `source_run_id` (when Spec 03 exists), `captured_at`, `claim`, `validation_state` to evidence records; writeup generation emits evidence ids; an integrity-check function returning broken refs.
Out: hosted knowledge graph, changing case/writeup UX beyond surfacing broken refs, auto-deleting stale evidence.

## Files to touch
`src/ctf_core/evidence.py`, `src/ctf_core/writeups.py`, `src/ctf_core/cases.py` (only if record shape lives there), `tests/test_cases_writeups.py` (extend), schema/migration in `db.py` if evidence is table-backed (coordinate with Spec 05).

## Implementation steps
1. Locate the evidence record shape(s) and writeup template; inventory fields today.
2. Add provenance fields with backward-compatible defaults (old records: `validation_state="legacy-unverified"`).
3. `verify_evidence(case)` → list of broken refs (missing file, hash mismatch); call it in writeup generation and expose via existing case-context resource/MCP tool if one fits.
4. Extend tests: create→verify→tamper→detected; delete artifact→detected; duplicate names; export JSON stable (sorted keys).

## Acceptance criteria
- **Baseline -> Target**: free-form records → 100% of new claims link to existing hashed artifacts; 0 dangling refs in generated writeups.
- **Human Eval**: reviewer picks any writeup claim, opens the artifact, confirms hash/source run without trusting prose.
- **Agent Eval**: fixture tamper test: flipping one artifact byte makes `verify_evidence` report exactly that record.
- **Test Plan**: repro = tamper a fixture artifact today (nothing detects it); test type = unit on temp case dirs; edge cases: artifact modified after capture, missing file, duplicate filename, legacy record without hash.

## Risks / Do Not Build
Risk: hashing large forensic artifacts is slow - stream in chunks (existing utils pattern), cap by streaming not reading whole files.
**Do Not Build**: a graph database or hosted knowledge base. Hashes + links in existing local records.

## Definition of done
- [ ] Provenance fields + verify function; [ ] legacy records still load; [ ] tamper/missing tests green; [ ] writeup output shows evidence ids.
