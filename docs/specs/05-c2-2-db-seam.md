# Spec 05 - DB import seam + hermetic DB tests (C2.2)

**Menu**: 5 · **Tag**: Fix/Log · **Exec**: E4 (Wave 0) · **Depends on**: 2, 17 · **Blocks**: 19, 10
**Effort**: Medium (2-4 days) · **Cost**: $0 · **Machine fit**: <0.2 GB, temp files only

## Goal
`import ctf_core.db` must never raise for missing env vars, and schema create/migrate/rollback/concurrency/backup must be unit-tested against a temp SQLite DB in CI.

## Background / evidence
- `src/ctf_core/db.py:20` raises `EnvironmentError` at import when `CTF_WORKDIR`/`CTFTOOLKIT_WORKSPACE` unset - verified: collecting `tests/toolkit_reference/unit` without env errors out (4 collection errors).
- DB tests exist only in the excluded reference tree; active suite never imports `db.py`.
- SQLite transaction semantics: https://docs.python.org/3/library/sqlite3.html

## Scope
In: lazy DB-path resolution (function, cached), explicit `db_path` injection everywhere tests need it, `tests/test_db.py` (create, migrate-idempotent, rollback-on-failure, concurrent writers, backup/restore), CI step already runs pytest so tests run automatically once collected.
Out: moving off SQLite, schema redesign, touching challenge data in real workdirs.

## Files to touch
`src/ctf_core/db.py` (resolve lazily; keep `DEFAULT_DB_PATH` semantics for existing callers via a lazy accessor), callers that read `DEFAULT_DB_PATH` at import (grep first), new `tests/test_db.py`, `conftest` fixture for temp DB if absent.

## Implementation steps
1. Reproduce: `python -c "import ctf_core.db"` with env unset → `EnvironmentError` (baseline, capture).
2. Grep all `DEFAULT_DB_PATH` / import-time env reads; convert to lazy `get_default_db_path()`; keep a module-level name only if a caller truly needs it (then make it a lazy proxy or update caller).
3. Error moves to first *use* (`CTFDatabase()` connect / `init_database()`), with the same actionable message.
4. Write `tests/test_db.py` with `tmp_path` DBs: fresh init, double-migrate no-op, forced mid-transaction failure → prior state intact, two concurrent writers (WAL), backup file copy → restore → row counts equal.
5. Run with env unset AND set; both green.

## Acceptance criteria
- **Baseline -> Target**: import fails without env; DB untested in CI → import succeeds env-free; migration/rollback suite green in every CI run.
- **Human Eval**: init an empty workspace DB, upgrade a populated fixture DB, confirm challenge rows intact.
- **Agent Eval**: `env -u CTF_WORKDIR -u CTFTOOLKIT_WORKSPACE pytest tests/test_db.py -q` green; double-init leaves schema version/data unchanged (asserted).
- **Test Plan**: repro = step 1; test type = unit/integration hybrid on temp files; edge cases: interrupted migration (kill between steps), locked DB (second writer timeout), missing parent dir (actionable error, no partial file).

## Risks / Do Not Build
Risk: lazy resolution changes error timing for production launches - acceptable and intended; launcher/doctor already validate workdir early (Spec 16 extends this).
**Do Not Build**: a database server. SQLite local-first is correct for a solo single-user tool.

## Definition of done
- [ ] Import env-free; [ ] `tests/test_db.py` in CI; [ ] no caller regression (smoke + doctor tests green); [ ] real-workdir DB untouched by tests (temp only).
