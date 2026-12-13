# Run event ledger (schema v1)

Every agent run appends JSON lines to `<challenge_dir>/run-events.jsonl`
(`ctf_harness_app.agents.emit_run_event`, schema version 1).

| Field | Meaning |
|---|---|
| `schema` | Ledger schema version (currently 1) |
| `seq` | 1-based sequence of the line in the file |
| `ts` | UTC ISO-8601 timestamp of emission |
| `run_id` | Harness run id (`null` for `fallback` events) |
| `agent` / `action` | Agent name and dashboard action |
| `event` | `started`, `command`, `finished`, `failed`, `timeout`, `cancelled`, `fallback` |
| `exit_code` | Terminal events only |
| `command` | Command event only; always the masked command (secrets redacted) |
| `log` / `last` | Raw log and last-message filenames (start/terminal events) |
| `reason`, `from_agent` | `fallback` events only |

Exactly one terminal event (`finished|failed|timeout|cancelled`) is emitted per
`run_streaming_agent` call. Optional overall timeout: `timeout_s` parameter or
`CTF_HARNESS_AGENT_TIMEOUT_S` env var (seconds; unset = no timeout, historical behavior).
Consumed by Spec 12 (replay) and Spec 13 (reconcile/resume).
