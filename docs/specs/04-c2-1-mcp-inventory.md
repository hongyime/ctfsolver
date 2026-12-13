# Spec 04 - MCP schema inventory + domain split (C2.1)

**Menu**: 4 · **Tag**: Streamline · **Exec**: E11 (Wave 2) · **Depends on**: 5 · **Blocks**: none (11 uses it optionally)
**Effort**: Medium (3-5 days; inventory slice = 1 day) · **Cost**: $0 · **Machine fit**: negligible runtime (<0.2 GB)

## Goal
Generate the authoritative MCP tool catalog from declarations (114 tools today), fail CI on drift/duplicates, and split `server.py` (2,911 lines) by domain *only* where churn justifies it - behind a stable registration interface.

## Background / evidence
- `src/ctf_core/server.py` 2,911 lines; `toolkit_manifest.json` counts 114 MCP tools; surface tests 12/12 (`tests/test_mcp_surface.py`), smoke 3/3, HTTP launcher 4/4.
- `scripts/generate_manifest.py` + CI manifest-consistency step already prove the generated-inventory pattern works in this repo.

## Scope
In (slice 1, mandatory): catalog generator + snapshot test (name, description, required args, handler presence). In (slice 2, conditional): extract domains with highest recent churn (check `git log`) into modules registering on the same `FastMCP` instance.
Out: microservices, transport changes, tool behavior changes, renaming tools.

## Files to touch
`src/ctf_core/server.py` (registration seam), new catalog module/script (mirror `scripts/generate_manifest.py` style), `tests/test_mcp_surface.py` (snapshot), optionally new `src/ctf_core/tools_<domain>.py` modules.

## Implementation steps
1. Inventory: enumerate `mcp._tool_manager` (or decorator registry) → JSON catalog {name, params, required}; commit as snapshot fixture.
2. Test: snapshot equality, unique names, valid JSON-schema per tool, handler exists for every entry; a handler-less registration must fail the test.
3. Run `git log --oneline --stat` churn analysis; pick at most 2 domains for slice 2; extract verbatim (no behavior change) behind `register_<domain>(mcp, ctx)`.
4. Re-run full surface + smoke tests after each extraction; keep public tool names/args byte-identical.

## Acceptance criteria
- **Baseline -> Target**: hand-managed 114 tools in one module → generated catalog exact (114/114), 100% schemas validate, 0 duplicate names, drift fails CI.
- **Human Eval**: catalog browsable by category; an agent could pick the right tool from name+description+args alone.
- **Agent Eval**: snapshot test green; deliberately registering a duplicate-name dummy in a test throws/asserts (proving the guard works).
- **Test Plan**: repro = edit a tool signature locally → snapshot test fails with a readable diff; edge cases: optional/default args, deprecated alias, missing handler.

## Risks / Do Not Build
Risk: big-bang refactor - forbidden. Inventory first, extract ≤2 domains, each extraction its own commit.
**Do Not Build**: microservices per tool or a plugin marketplace.

## Definition of done
- [ ] Catalog generated + snapshot test in CI; [ ] ≤2 domain extractions with zero behavior change (surface tests green); [ ] `server.py` line count reduced only where extracted.

## Implementation note (2026-12-13, full-send)
Slice 1 landed: src/ctf_core/mcp_catalog.py, scripts/generate_mcp_catalog.py, snapshot 	ests/golden/mcp_tool_catalog.json, tests/test_mcp_catalog.py. Slice 2 (domain split) deferred: git log --oneline -20 -- src/ctf_core/server.py shows only 4 commits since absorption and tools share module globals (db/docker_runner), so extraction risk outweighs value now. Revisit when churn rises; catalog guards drift meanwhile.
