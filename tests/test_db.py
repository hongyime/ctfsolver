"""Hermetic DB tests: temp SQLite files only, never the real workdir DB."""
import asyncio
import os
import shutil
import subprocess
import sys
from pathlib import Path

import aiosqlite
import pytest

from ctf_core import db as db_module
from ctf_core.db import CTFDatabase, get_default_db_path, init_database, migrate_database


async def _count(db_path: Path, table: str = "targets") -> int:
    async with aiosqlite.connect(db_path) as conn:
        cur = await conn.execute(f"SELECT COUNT(*) FROM {table}")
        row = await cur.fetchone()
        return row[0]


def test_import_env_free_subprocess():
    env = os.environ.copy()
    for key in ("CTF_WORKDIR", "CTFTOOLKIT_WORKSPACE", "CTFTOOLKIT_DB_PATH"):
        env.pop(key, None)
    env["PYTHONPATH"] = str(Path(__file__).parent.parent / "src")
    result = subprocess.run(
        [sys.executable, "-c", "import ctf_core.db; print('OK')"],
        env=env,
        capture_output=True,
        text=True,
        cwd=Path(__file__).parent.parent,
    )
    assert result.returncode == 0, result.stderr
    assert "OK" in result.stdout


def test_get_default_db_path_precedence(monkeypatch, tmp_path):
    monkeypatch.setenv("CTFTOOLKIT_DB_PATH", str(tmp_path / "explicit.db"))
    monkeypatch.setenv("CTF_WORKDIR", str(tmp_path / "wd"))
    assert get_default_db_path() == tmp_path / "explicit.db"
    monkeypatch.delenv("CTFTOOLKIT_DB_PATH")
    assert get_default_db_path() == tmp_path / "wd" / "ctf_state.db"
    monkeypatch.delenv("CTF_WORKDIR")
    monkeypatch.setenv("CTFTOOLKIT_WORKSPACE", str(tmp_path / "legacy"))
    assert get_default_db_path() == tmp_path / "legacy" / "ctf_state.db"
    monkeypatch.delenv("CTFTOOLKIT_WORKSPACE")
    with pytest.raises(EnvironmentError, match="CTF_WORKDIR"):
        get_default_db_path()


@pytest.mark.asyncio
async def test_fresh_init(tmp_path):
    db_path = tmp_path / "fresh" / "ctf_state.db"
    assert await init_database(db_path) is True
    assert db_path.exists()
    assert await _count(db_path) == 0


@pytest.mark.asyncio
async def test_double_migrate_idempotent(tmp_path):
    db_path = tmp_path / "ctf_state.db"
    assert await init_database(db_path) is True
    database = CTFDatabase(db_path)
    await database.connect()
    await database.insert_target("10.0.0.1", "host-a")
    await database.close()
    before = await _count(db_path)
    assert await migrate_database(db_path) is True
    assert await migrate_database(db_path) is True
    assert await init_database(db_path) is True
    assert await _count(db_path) == before
    async with aiosqlite.connect(db_path) as conn:
        cur = await conn.execute("PRAGMA user_version")
        assert (await cur.fetchone())[0] == db_module.SCHEMA_VERSION


@pytest.mark.asyncio
async def test_rollback_on_failure(tmp_path):
    db_path = tmp_path / "ctf_state.db"
    await init_database(db_path)
    database = CTFDatabase(db_path)
    await database.connect()
    await database.insert_target("10.0.0.2", "keep")
    with pytest.raises(RuntimeError, match="boom"):
        async with database.transaction():
            await database.insert_target("10.0.0.3", "rollback-me")
            raise RuntimeError("boom")
    await database.close()
    assert await _count(db_path) == 1
    async with aiosqlite.connect(db_path) as conn:
        cur = await conn.execute("SELECT hostname FROM targets")
        assert [r[0] for r in await cur.fetchall()] == ["keep"]


@pytest.mark.asyncio
async def test_concurrent_writers(tmp_path):
    db_path = tmp_path / "ctf_state.db"
    await init_database(db_path)

    async def writer(n: int) -> None:
        database = CTFDatabase(db_path)
        await database.connect()
        for i in range(20):
            await database.insert_target(f"10.1.{n}.{i}", f"h-{n}-{i}")
        await database.close()

    await asyncio.gather(writer(1), writer(2))
    assert await _count(db_path) == 40
    async with aiosqlite.connect(db_path) as conn:
        cur = await conn.execute("PRAGMA journal_mode")
        assert (await cur.fetchone())[0].lower() == "wal"


@pytest.mark.asyncio
async def test_backup_restore(tmp_path):
    db_path = tmp_path / "ctf_state.db"
    await init_database(db_path)
    database = CTFDatabase(db_path)
    await database.connect()
    await database.insert_target("10.0.0.4", "before-backup")
    await database.close()
    backup = tmp_path / "backup.db"
    shutil.copy2(db_path, backup)
    database = CTFDatabase(db_path)
    await database.connect()
    await database.insert_target("10.0.0.5", "after-backup")
    await database.close()
    assert await _count(db_path) == 2
    shutil.copy2(backup, db_path)
    assert await _count(db_path) == 1
    assert await _count(backup) == 1


@pytest.mark.asyncio
async def test_locked_db_second_writer(tmp_path):
    db_path = tmp_path / "ctf_state.db"
    await init_database(db_path)
    first = CTFDatabase(db_path)
    await first.connect()
    async with first.transaction():
        await first.insert_target("10.0.0.6", "locked")
        second = CTFDatabase(db_path)
        await second.connect()
        await second._db.execute("PRAGMA busy_timeout=100")
        with pytest.raises(Exception):
            await second.insert_target("10.0.0.7", "blocked")
        await second.close()
    await first.close()
    assert await _count(db_path) == 1


@pytest.mark.asyncio
async def test_missing_parent_dir_no_partial_file(tmp_path):
    blocker = tmp_path / "blocker"
    blocker.write_text("not a directory")
    db_path = blocker / "ctf_state.db"
    assert await init_database(db_path) is False
    assert not db_path.exists()
