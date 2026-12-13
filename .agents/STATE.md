# State — ctfsolver

**Last updated**: 2026-10-12 (1.4 collection created and verified)
**Branch**: main (up to date with origin)

## Current Status
The bounded local solver batch and all four retries are complete. The 49-challenge corpus is in the user downloads folder, outside this checkout. There are now 33 nonempty local answer files; 16 other challenges were previously marked platform-solved and had blank local files. The original answer audit supported 30 of its 32 nonempty answers; the selected literal from the original 1.2 run remains unknown, and the 5.4.1 historical favicon candidate remains unverified: an authenticated read-only fetch of the full 145-node graph has no ProtonMail domain node, and the current domain report dhash differs from the saved historical candidate. For 1.4, the user explicitly authorized a VirusTotal collection write. The `content:"gLASs D1cK"` query returned three files; the `Turla_Malware_workshop` collection was created and its metadata and three file relationships were verified. Its URL is saved in the local answer and the requested collation document. No CTF answer was submitted. 2.7 and 4.2 are source-supported, with the 4.2 domain-vs-URL wording caveat; 4.6 was recovered through a read-only VirusTotal Intelligence URL search. The collation document covers all 49 challenges, includes the original 32 saved answers and the new 1.4 URL, and contains no API key. The key was read transiently only. Three nonsecret reference files are organized in the downloads folder, and the valid Mandiant APT-1 report is staged in nine related challenge evidence folders.
## Repo Summary
- **Purpose**: CTFd challenge solver dashboard — harnesses Claude Code or Codex to solve CTF challenges in per-challenge containers
- **Project name**: clank-the-flag
- **Stack**: Python 3.12+, Docker, MCP, Streamlit, aiosqlite, Playwright, Shodan, Pydantic, Rich
- **Key files**: `main.py`, `streamlit_app.py`, `pyproject.toml`, `docker-compose.yml`, `SPEC.md`
- **Config**: `.env.example` present; actual `.env` gitignored and not present in repo

## Open PRs / Issues
- 0 open PRs
- 0 open issues

## Security Status
- `.env` correctly gitignored; no actual `.env` committed
- `.env.example` contains empty placeholders only (ANTHROPIC_API_KEY, OPENAI_API_KEY, CTFD_TOKEN, etc.)
- Secret scan: only CTF challenge test descriptions mention "secret/password" — no hardcoded credentials

## Next Steps
- Continue read-only verification of remaining uncertain local answers; never submit CTF flags or answers.

2026-09-27: Added read-only first-party helper source binds for existing forensic and Ghidra tool containers. Five isolated source-mount fixture tests passed without Docker. Warm Ghidra broker changes need a new session; no image build, target execution, deployment, commit or push.

## 2026-09-27: Restore PR labeler configuration

Added the missing labels configuration referenced by the existing pull-request-target workflow. Its permissions and pinned action remain unchanged. The base-branch repair must merge before later PR runs can load the configuration.

2026-09-27: Prepared standalone app development with sync-only source delivery, Streamlit polling and explicit MCP process/session restart behavior. No Docker socket/auth mounts or real workdir are used. App publication is separate from the seven tool images; config parsing and inert smoke do not establish tool runtime. Legacy app MCP non-loopback mismatch remains documented.

## 2026-09-27 — Development usage-statistics privacy

Disable Streamlit browser usage statistics in the app development Compose dashboard.
The explicit setting needs no image rebuild; static Compose validation passes.
Runtime verification of the effective Streamlit setting remains pending.

## 2026-09-27 — SMB app source watch

Keep six directory sync rules and one allowlisted root-file rule per service.
Native matcher checks cover initial/live source delivery and private exclusions;
the bounded SMB runtime check remains pending. No image rebuild is required.
## 2026-12-13: Full-send competitive upgrades (Wave 0 done)
Wave 0 of 19 approved tasks complete: Spec 18 cleanup (.omo untracked, F401=0), Spec 2 hermetic workdir tests, Spec 17 CTF_WORKDIR canonical (legacy alias warns), Spec 5 lazy DB path + tests/test_db.py. Full suite 169 pass / 3 skip / 0 fail.
Wave 1 complete: Spec 1 launcher argv + AppTest, Spec 14 connector contracts, Spec 6 guard matrix (fixed equals-form forbidden-flag bypass in command_whitelist), Spec 15 parser goldens 14x3 (fixed volatility name truncation + sqlmap Type capture). Full suite 397 pass / 4 skip / 0 fail.
Wave 2 complete: Spec 3 run-event ledger v1 (JSONL, fake-runner tests), Spec 7 evidence provenance + writeup integrity section, Spec 16 doctor --json + remediation codes, Spec 4 MCP catalog snapshot (domain split deferred, low churn). Full suite 414 pass / 4 skip / 0 fail.
Wave 3 complete: Spec 8 dry-run (9/9 chains), Spec 19 reference reconciliation (353p/7s, 9 archived), Spec 9 image baseline (6/7 measured, sage deferred).
Wave 4 complete: Spec 12 ledger replay/compare, Spec 13 classify/reconcile/resume, Spec 10 CI unit/docker tiers + accounting + determinism smoke, Spec 11 benchmark pack v2 (10 fixtures, byte-stable score). All 19 tasks done. CI-equivalent local gate: 800 passed / 11 skipped (platform-specific) / accounting exit 0. Specs + plan in docs/specs/. Nothing waits on Bryan.

<!-- MOLT_AUTO_START -->
## Auto State

- Updated: 2026-10-12 14:19:38 +08:00
- Machine: PRAWN-T14
- Harness: codex
- Event: session-start
- Branch: main
- HEAD: 5b29b4a
- Dirty files: 2
- Resume hint: Read .agents/STATE.md, then the latest file in .agents/handoffs/ if present.
<!-- MOLT_AUTO_END -->
