# Journal — ctfsolver

## 2026-09-16 — Baseline audit (opencode/Sisyphus-Junior)
- First `.agents/` setup for this repo.
- Repo is "clank-the-flag": CTFd challenge solver dashboard using Claude Code / Codex in per-challenge Docker containers.
- Stack: Python 3.12+, Docker, MCP, Streamlit, Playwright, Shodan, aiosqlite.
- No AGENTS.md present; only the synced template from sourcerepo is absent here.
- Secret scan clean: .env gitignored and absent; .env.example has empty placeholders only.
- 0 open PRs, 0 open issues. No action required.
- 2026-09-19 20:06:41 +08:00 [PRAWN-T14/claude/stop] branch=main head=6c8f631 dirty=4
- 2026-09-19 22:24:52 +08:00 [PRAWN-T14/claude/stop] branch=main head=c428282 dirty=1
- 2026-09-19 22:39:03 +08:00 [PRAWN-T14/claude/stop] branch=main head=c428282 dirty=1
- 2026-09-19 23:23:25 +08:00 [PRAWN-T14/claude/stop] branch=main head=c428282 dirty=2
- 2026-09-20 09:23:13 +08:00 [PRAWN-T14/claude/stop] branch=main head=c428282 dirty=2
- 2026-09-20 09:28:40 +08:00 [PRAWN-T14/claude/stop] branch=main head=c428282 dirty=2
- 2026-09-20 09:53:35 +08:00 [PRAWN-T14/claude/stop] branch=main head=c428282 dirty=2
- 2026-09-20 13:07:21 +08:00 [PRAWN-T14/claude/stop] branch=main head=c428282 dirty=3
- 2026-09-20 14:05:55 +08:00 [PRAWN-T14/claude/stop] branch=main head=c428282 dirty=8
- 2026-09-20 18:21:09 +08:00 [PRAWN-T14/claude/stop] branch=main head=c428282 dirty=9
- 2026-09-20 19:02:49 +08:00 [PRAWN-T14/claude/stop] branch=main head=c428282 dirty=9
- 2026-09-20 19:42:17 +08:00 [PRAWN-T14/claude/stop] branch=main head=c428282 dirty=9
- 2026-09-20 19:50:20 +08:00 [PRAWN-T14/claude/stop] branch=main head=c428282 dirty=9
- 2026-09-20 21:06:50 +08:00 [PRAWN-T14/claude/stop] branch=main head=c428282 dirty=9
- 2026-09-20 21:34:06 +08:00 [PRAWN-T14/claude/stop] branch=main head=c428282 dirty=9
- 2026-09-20 21:55:30 +08:00 [PRAWN-T14/claude/stop] branch=main head=c428282 dirty=2
- 2026-09-20 22:09:29 +08:00 [PRAWN-T14/claude/stop] branch=main head=c428282 dirty=2
- 2026-09-20 22:24:05 +08:00 [PRAWN-T14/claude/stop] branch=main head=c428282 dirty=2
- 2026-09-20 22:50:44 +08:00 [PRAWN-T14/claude/stop] branch=main head=c428282 dirty=2
- 2026-09-20 22:59:30 +08:00 [PRAWN-T14/claude/stop] branch=main head=c428282 dirty=2
- 2026-09-20 23:05:25 +08:00 [PRAWN-T14/claude/stop] branch=main head=c428282 dirty=3
- 2026-09-20 23:27:16 +08:00 [PRAWN-T14/claude/stop] branch=main head=c428282 dirty=4
- 2026-09-20 23:35:41 +08:00 [PRAWN-T14/claude/stop] branch=main head=c428282 dirty=9
- 2026-09-20 23:58:39 +08:00 [PRAWN-T14/claude/stop] branch=main head=cf5bfa0 dirty=2
- 2026-09-21 07:24:02 +08:00 [PRAWN-T14/claude/stop] branch=main head=8633fe5 dirty=2
- 2026-09-21 07:38:52 +08:00 [PRAWN-T14/claude/stop] branch=main head=60aa9fd dirty=2
- 2026-09-21 08:21:24 +08:00 [PRAWN-T14/claude/stop] branch=main head=60aa9fd dirty=2
- 2026-09-21 08:30:28 +08:00 [PRAWN-T14/claude/stop] branch=main head=24dcd50 dirty=2

2026-09-27: Added read-only first-party helper source binds for existing forensic and Ghidra tool containers. Five isolated source-mount fixture tests passed without Docker. Warm Ghidra broker changes need a new session; no image build, target execution, deployment, commit or push.

## 2026-09-27: Restore PR labeler configuration

Added the missing labels configuration referenced by the existing pull-request-target workflow. Its permissions and pinned action remain unchanged. The base-branch repair must merge before later PR runs can load the configuration.

2026-09-27: Separate app dev/publisher route preserves the MCP loopback guard through a shared dev network namespace, keeps dependencies outside source, and avoids private host-client configs in the app image. Add a Dockerfile-specific ignore file so the existing docs COPY has valid inputs without changing toolkit build ignores.

2026-09-27: Disable Streamlit browser usage statistics in the development dashboard environment; preserve MCP settings, production commands and image contents. Static parsing passes; runtime setting verification remains pending.

2026-09-27: Consolidate the three root-file watches into one allowlisted root rule to avoid duplicate Windows SMB parent watches. Keep directory rules for nested initial sync, all private exclusions, telemetry opt-out and runtime settings unchanged. Static/matcher checks pass; actual SMB runtime validation remains separate.
- 2026-10-12 12:06:06 +08:00 [PRAWN-T14/codex/session-start] branch=main head=5b29b4a dirty=1

2026-10-12: Initialize the dashboard platform and URL fields from local session config; credentials remain outside persistent config.
- 2026-10-12 12:24:05 +08:00 [PRAWN-T14/codex/session-start] branch=main head=5b29b4a dirty=2

2026-10-12: CTF run authorized; user explicitly prohibited flag submissions. Platform login may be used to fetch challenge content only; keep credentials transient and run solving locally without any submission request.

2026-10-12: Imported 49 challenge metadata workspaces; no attachments were present. Sixteen were marked solved at the latest authenticated listing. Added a no-submission/passive-scope instruction to each prompt. The external workspace denies atomic replacement, so used an in-memory direct-write fallback; no ACL or repository code change.

2026-10-12: Reduced the solver image to Codex plus the cached tool base because all challenges were CTI metadata-only; AWS/MCP mounts are disabled for this run. First launch stopped at Docker container-name validation (challenge names contain spaces); no agent process or flag submission occurred. Retry will sanitize generated names in memory.

2026-10-12: Docker container names are sanitized in memory. The first real container authenticated successfully, but CTF_HARNESS_CODEX_MODEL=gpt-5.4 is unsupported by this ChatGPT login. Local codex debug models shows gpt-5.6-terra; retry with that model in memory. No challenge flags were submitted.

2026-10-12: Re-ran the first unsolved challenge with the locally catalogued gpt-5.6-terra model; Codex exited 0 and marked the local challenge state solved. The current queue is 32 CTF-unsolved challenges. No flags submitted.
- 2026-10-12 12:56:07 +08:00 [PRAWN-T14/codex/session-start] branch=main head=5b29b4a dirty=2
2026-10-12: Started a bounded four-worker Codex batch for the imported threat-intelligence CTF challenges. Added read-only subagent reviews for local answer evidence and prompt blockers. Preserve the explicit boundary: never submit any CTF answer or flag; keep results local.

2026-10-12: The active batch has saved 19 nonempty local flag files so far. Independent read-only reviews found evidence support for the first four answers, with a missing-prompt-context caveat for 1.3 and a legacy YARA syntax caveat for 1.7. No challenge answer or flag was submitted.

2026-10-12: Sorted the newly downloaded nonsecret references into the local CTF workspace downloads folder and staged a signature-verified Mandiant APT-1 report in nine related challenge evidence folders. Existing files were preserved when names collided; no credential file was copied into the agent workspace.
- 2026-10-12 13:40:16 +08:00 [PRAWN-T14/codex/session-start] branch=main head=5b29b4a dirty=2

2026-10-12: Completed all four interrupted local retries successfully. Reconciled 49 imported challenges: 32 have nonempty local answer files, 16 were already marked solved by the platform, and 1.4 remains unresolved because it requires a VirusTotal account-changing collection creation. Used the user-authorized API key only in a transient host process for read-only VirusTotal Intelligence searches to resolve 4.6; no CTF answer/flag was submitted and no account-changing API request was made.
2026-10-12: Paused further investigation at the user's request. Recorded that challenge 5.4.1's historical favicon candidate conflicts with the current VirusTotal domain report and is not confirmed by the linked graph's domain nodes. No additional API requests will be made until resumed.- 2026-10-12 13:57:13 +08:00 [PRAWN-T14/codex/session-start] branch=main head=5b29b4a dirty=2
2026-10-12: Confirmed the 49-challenge corpus is in the user download folder rather than this checkout. Read-only review confirms 1.4 requires creating a VirusTotal collection to obtain a server-generated share URL and remains unresolved; 5.4.1 also remains unverified. No challenge answers were submitted.
2026-10-12: Completed read-only review of all 32 nonempty answers: 30 are supported by local/first-party evidence, while 1.3 and 5.4.1 remain uncertain; 2.7 and 4.2 are source-supported with a wording caveat for 4.2. Of 17 empty files, 16 correspond to platform-solved challenges and 1.4 remains blocked by its required account-changing collection creation. A read-only collection-list GET returned HTTP 403. No CTF answer or flag was submitted.
2026-10-12: Created the requested local collation document outside this checkout, containing all 32 nonempty FLAG.txt values and statuses for all 49 challenges. Verified all 32 source values are present and the API key is absent. Read-only VT GET searches for the two CISA strings returned 0 and 3 records without resolving 1.3; the current ProtonMail report differs from the saved historical 5.4.1 candidate; collection listing returned HTTP 403. No collection was created and no CTF answer was submitted.
- 2026-10-12 14:19:38 +08:00 [PRAWN-T14/codex/session-start] branch=main head=5b29b4a dirty=2

2026-10-12: With explicit user approval, created and verified the VirusTotal collection Turla_Malware_workshop for challenge 1.4 using the three content search results for gLASs D1cK. Saved its URL in the local answer and collation document. No CTF answer was submitted and the API key was not persisted.


2026-10-12: Read-only VirusTotal API retrieval of the referenced 145-node public graph found no ProtonMail domain node; the current protonmail.com report dhash differs from the saved 2020 historical candidate. Kept 5.4.1 unverified and left the local answer unchanged.

- 2026-12-13 Full-send Wave 0: canonical CTF_WORKDIR + lazy DB resolution chosen (env merges, no behavior change) because import-time failures blocked hermetic tests and the only red test; .omo session artifacts retired to stop diff noise.
- 2026-12-13 Wave 1: normalized forbidden-flag comparison in command_whitelist (equals-form bypass was real) and anchored volatility pslist regex; golden tests pin parser contracts rather than refactoring duplicated parser shapes.
- 2026-12-13 Wave 2: event ledger schema frozen at v1 (Spec 12/13 depend on it); MCP domain split deferred because server.py churn is 4 commits since absorption and tools share globals — catalog snapshot guards drift instead.
- 2026-12-13 Specs 8+19: reference tests unexcluded after import/patch-target migration (353 pass); hang-prone live suites archived explicitly instead of silently excluded — dispositions recorded per file.
- 2026-12-13 Spec 9: measured 6/7 images (warm rebuilds 0.4-2.3% of cold) — no Dockerfile optimization justified; sage deferred as lazy 2.5GB opt-in per docker_runner design.
- 2026-12-13 Wave 4 (12/13/10): sequence numbers are authoritative for replay (wall-clock ordering flakes); reconcile never kills containers — classify-only for running/foreign, terminal ledger event only for interrupted runs.
- 2026-12-13 Spec 11+final: benchmark pack v2 scores tool routing only (no model API in baseline) for reproducibility; all 19 full-send tasks landed in execution order with CI accounting floor 700 tests.
