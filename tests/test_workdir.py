"""Tests for T61/T62/T65-T69: workdir resolution, AuthError, platform registry."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

import pytest


def _isolate(monkeypatch, tmp_path):
    monkeypatch.setenv("CTFSOLVER_CONFIG", str(tmp_path / "config.json"))
    monkeypatch.delenv("CTF_WORKDIR", raising=False)
    monkeypatch.delenv("CTFTOOLKIT_WORKSPACE", raising=False)


def _write_config(path, workdir):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"workdir": str(workdir)}), encoding="utf-8")


# Test 1: resolve_workdir() raises WorkdirError when no env set
def test_resolve_workdir_raises_when_nothing_set(monkeypatch, tmp_path):
    _isolate(monkeypatch, tmp_path)
    from ctf_harness_app.config import resolve_workdir, WorkdirError
    with pytest.raises(WorkdirError):
        resolve_workdir()


# Test 2: cli_flag takes top priority
def test_resolve_workdir_cli_flag_priority(monkeypatch, tmp_path):
    _isolate(monkeypatch, tmp_path)
    monkeypatch.setenv("CTF_WORKDIR", str(tmp_path / "env_dir"))
    from ctf_harness_app.config import resolve_workdir
    result = resolve_workdir(cli_flag=str(tmp_path / "cli_dir"))
    assert result == (tmp_path / "cli_dir").resolve()


# Test 3: CTF_WORKDIR env var works
def test_resolve_workdir_env_var(monkeypatch, tmp_path):
    _isolate(monkeypatch, tmp_path)
    monkeypatch.setenv("CTF_WORKDIR", str(tmp_path / "my_workdir"))
    from ctf_harness_app.config import resolve_workdir
    result = resolve_workdir()
    assert result == (tmp_path / "my_workdir").resolve()


# Test 4: in-repo path is rejected
def test_resolve_workdir_rejects_repo_path(monkeypatch, tmp_path):
    _isolate(monkeypatch, tmp_path)
    from ctf_harness_app.config import resolve_workdir, WorkdirError, REPO_ROOT
    monkeypatch.setenv("CTF_WORKDIR", str(REPO_ROOT / "subdir"))
    with pytest.raises(WorkdirError, match="outside the repo"):
        resolve_workdir()


# Test 5: session config is used when env vars are unset
def test_resolve_workdir_session_config(monkeypatch, tmp_path):
    _isolate(monkeypatch, tmp_path)
    _write_config(tmp_path / "config.json", tmp_path / "from_config")
    from ctf_harness_app.config import resolve_workdir
    assert resolve_workdir() == (tmp_path / "from_config").resolve()


# Test 6: legacy var resolves when nothing else is set
def test_resolve_workdir_legacy_var(monkeypatch, tmp_path):
    _isolate(monkeypatch, tmp_path)
    monkeypatch.setenv("CTFTOOLKIT_WORKSPACE", str(tmp_path / "legacy_dir"))
    from ctf_harness_app.config import resolve_workdir
    assert resolve_workdir() == (tmp_path / "legacy_dir").resolve()


# Test 7: both vars set -> canonical wins
def test_resolve_workdir_both_vars_canonical_wins(monkeypatch, tmp_path):
    _isolate(monkeypatch, tmp_path)
    monkeypatch.setenv("CTF_WORKDIR", str(tmp_path / "canonical"))
    monkeypatch.setenv("CTFTOOLKIT_WORKSPACE", str(tmp_path / "legacy"))
    from ctf_harness_app.config import resolve_workdir
    assert resolve_workdir() == (tmp_path / "canonical").resolve()


# Test 8: session config outranks the legacy var
def test_resolve_workdir_config_beats_legacy(monkeypatch, tmp_path):
    _isolate(monkeypatch, tmp_path)
    _write_config(tmp_path / "config.json", tmp_path / "from_config")
    monkeypatch.setenv("CTFTOOLKIT_WORKSPACE", str(tmp_path / "legacy"))
    from ctf_harness_app.config import resolve_workdir
    assert resolve_workdir() == (tmp_path / "from_config").resolve()


# Test 9: malformed config falls through to the legacy var
def test_resolve_workdir_malformed_config_falls_through(monkeypatch, tmp_path):
    _isolate(monkeypatch, tmp_path)
    (tmp_path / "config.json").write_text("{not json", encoding="utf-8")
    monkeypatch.setenv("CTFTOOLKIT_WORKSPACE", str(tmp_path / "legacy"))
    from ctf_harness_app.config import resolve_workdir
    assert resolve_workdir() == (tmp_path / "legacy").resolve()


# Test 10: paths with spaces and unicode resolve unchanged
def test_resolve_workdir_spaced_unicode_path(monkeypatch, tmp_path):
    _isolate(monkeypatch, tmp_path)
    target = tmp_path / "CTF 2026 日本語" / "challenges"
    monkeypatch.setenv("CTF_WORKDIR", str(target))
    from ctf_harness_app.config import resolve_workdir
    assert resolve_workdir() == target.resolve()


# Test 11: poisoned HOME is ignored when the seam points at an empty config
def test_resolve_workdir_poisoned_home(monkeypatch, tmp_path):
    fake_home = tmp_path / "home"
    _write_config(fake_home / ".ctfsolver" / "config.json", tmp_path / "poisoned")
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setenv("CTFSOLVER_CONFIG", str(tmp_path / "empty-config.json"))
    monkeypatch.delenv("CTF_WORKDIR", raising=False)
    monkeypatch.delenv("CTFTOOLKIT_WORKSPACE", raising=False)
    from ctf_harness_app.config import resolve_workdir, WorkdirError
    with pytest.raises(WorkdirError):
        resolve_workdir()


# Test 12: poisoned HOME config is the only input when the seam points at it
def test_resolve_workdir_poisoned_home_is_only_input(monkeypatch, tmp_path):
    fake_home = tmp_path / "home"
    cfg = fake_home / ".ctfsolver" / "config.json"
    _write_config(cfg, tmp_path / "from_fake_home")
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setenv("CTFSOLVER_CONFIG", str(cfg))
    monkeypatch.delenv("CTF_WORKDIR", raising=False)
    monkeypatch.delenv("CTFTOOLKIT_WORKSPACE", raising=False)
    from ctf_harness_app.config import resolve_workdir
    assert resolve_workdir() == (tmp_path / "from_fake_home").resolve()


# Test 13: AuthError is importable and is an Exception
def test_auth_error_is_exception():
    from ctf_harness_app.platforms import AuthError
    err = AuthError("bad creds")
    assert isinstance(err, Exception)
    assert str(err) == "bad creds"


# Test 14: platform registry lookup
def test_platform_registry_all_three():
    from ctf_harness_app.platforms import get_connector, list_platforms
    platforms = {p["id"] for p in list_platforms()}
    assert platforms == {"ctfd", "rctf", "manual"}
    for pid in ("ctfd", "rctf", "manual"):
        c = get_connector(pid)
        assert c is not None


# Test 15: unknown platform raises ValueError
def test_platform_registry_unknown_raises():
    from ctf_harness_app.platforms import get_connector
    with pytest.raises(ValueError, match="Unknown platform"):
        get_connector("bogus")


# Test 16: legacy-only env resolves and warns once
def test_resolve_workdir_legacy_warns(monkeypatch, tmp_path, capsys):
    _isolate(monkeypatch, tmp_path)
    from ctf_harness_app import config
    monkeypatch.setattr(config, "_LEGACY_WARNED", False)
    monkeypatch.setenv("CTFTOOLKIT_WORKSPACE", str(tmp_path / "legacy_dir"))
    assert config.resolve_workdir() == (tmp_path / "legacy_dir").resolve()
    err = capsys.readouterr().err
    assert "CTFTOOLKIT_WORKSPACE" in err and "deprecated" in err.lower()


# Test 17: warning fires only once per process
def test_resolve_workdir_legacy_warns_once(monkeypatch, tmp_path, capsys):
    _isolate(monkeypatch, tmp_path)
    from ctf_harness_app import config
    monkeypatch.setattr(config, "_LEGACY_WARNED", False)
    monkeypatch.setenv("CTFTOOLKIT_WORKSPACE", str(tmp_path / "legacy_dir"))
    config.resolve_workdir()
    config.resolve_workdir()
    assert capsys.readouterr().err.count("DEPRECATION") == 1


# Test 18: both vars set -> canonical wins, no warning
def test_resolve_workdir_both_vars_no_warning(monkeypatch, tmp_path, capsys):
    _isolate(monkeypatch, tmp_path)
    from ctf_harness_app import config
    monkeypatch.setattr(config, "_LEGACY_WARNED", False)
    monkeypatch.setenv("CTF_WORKDIR", str(tmp_path / "canonical"))
    monkeypatch.setenv("CTFTOOLKIT_WORKSPACE", str(tmp_path / "legacy"))
    assert config.resolve_workdir() == (tmp_path / "canonical").resolve()
    assert capsys.readouterr().err == ""


# Test 19: neither set -> error, no warning
def test_resolve_workdir_nothing_no_warning(monkeypatch, tmp_path, capsys):
    _isolate(monkeypatch, tmp_path)
    from ctf_harness_app import config
    monkeypatch.setattr(config, "_LEGACY_WARNED", False)
    with pytest.raises(config.WorkdirError):
        config.resolve_workdir()
    assert capsys.readouterr().err == ""


# Test 20: workspace_env returns (value, source_name)
def test_workspace_env(monkeypatch):
    monkeypatch.setenv("CTF_WORKDIR", "  /some/path  ")
    from ctf_harness_app.config import workspace_env
    assert workspace_env("CTF_WORKDIR") == ("/some/path", "CTF_WORKDIR")
    monkeypatch.delenv("CTF_WORKDIR", raising=False)
    assert workspace_env("CTF_WORKDIR") == (None, "CTF_WORKDIR")
