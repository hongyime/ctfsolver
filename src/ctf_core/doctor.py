"""Local environment doctor checks for the ctfsolver backend."""

from __future__ import annotations

import argparse
import importlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence


STATUS_PASS = "PASS"
STATUS_WARN = "WARN"
STATUS_FAIL = "FAIL"
STATUS_SKIP = "SKIP"

MIN_PYTHON = (3, 12)
EXPECTED_REGISTRY_TOOLS = 60
EXPECTED_DOCKERFILES = 6
SERVER_ID = "ctfsolver"
PROJECT_ROOT = Path(__file__).resolve().parents[2]
DOCTOR_SCHEMA_VERSION = 1

REMEDIATION_BY_NAME = {
    "Python": "Install Python >= 3.12 and re-run doctor.",
    "uv": "Install uv: https://docs.astral.sh/uv/getting-started/installation/",
    "Docker daemon": "Install Docker Desktop, start it, then re-run doctor.",
    "Docker Compose": "Install Docker Compose v2 (bundled with Docker Desktop).",
    "MCP server import": "Run `uv sync --locked --all-groups`, then re-run doctor.",
    "Registry": "Run `uv sync --locked --all-groups`, then re-run doctor.",
    "Project paths": "Run doctor from a complete ctfsolver checkout (git pull).",
    "Workspace permissions": "Set CTF_WORKDIR to a writable directory outside the repo.",
    "Workdir": "Set CTF_WORKDIR to a writable directory outside the repo, or pass --workdir.",
    "MCP config templates": "Regenerate MCP config: uv run python scripts/setup.py --write --auth-check",
    "Claude auth": "Run `claude` login on the host, or set ANTHROPIC_API_KEY.",
    "Codex auth": "Run `codex login` on the host, or set OPENAI_API_KEY / CODEX_ACCESS_TOKEN.",
    "Kiro auth": "Run `kiro-cli login` on the host shortly before use, or set KIRO_API_KEY / AWS_PROFILE.",
    "OpenCode auth": "Run `opencode auth login` on the host, or set OPENCODE_API_KEY.",
    "Docker images": "Build images explicitly: docker compose -f docker-compose.yml build",
}


def check_code(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9]+", "_", name).strip("_").upper() or "CHECK"


def remediation_for(check: CheckResult) -> str:
    if check.status == STATUS_PASS:
        return ""
    return REMEDIATION_BY_NAME.get(check.name, "See the check details above.")


@dataclass(frozen=True)
class CheckResult:
    name: str
    status: str
    message: str
    details: tuple[str, ...] = ()

    @property
    def is_failure(self) -> bool:
        return self.status == STATUS_FAIL

    @property
    def is_warning(self) -> bool:
        return self.status == STATUS_WARN


@dataclass(frozen=True)
class DoctorReport:
    checks: tuple[CheckResult, ...]

    @property
    def hard_failures(self) -> tuple[CheckResult, ...]:
        return tuple(check for check in self.checks if check.is_failure)

    @property
    def warnings(self) -> tuple[CheckResult, ...]:
        return tuple(check for check in self.checks if check.is_warning)

    @property
    def ok(self) -> bool:
        return not self.hard_failures

    @property
    def exit_code(self) -> int:
        return 0 if self.ok else 1


def _run_command(args: Sequence[str], *, timeout: int = 10) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        list(args),
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def _which(command: str) -> str | None:
    return shutil.which(command)


def _command_text(result: subprocess.CompletedProcess[str]) -> str:
    output = (result.stdout or result.stderr or "").strip()
    return output.splitlines()[0] if output else ""


def _check_python() -> CheckResult:
    version = sys.version_info
    current = f"{version.major}.{version.minor}.{version.micro}"
    required = ".".join(str(part) for part in MIN_PYTHON)
    if version >= MIN_PYTHON:
        return CheckResult("Python", STATUS_PASS, f"{current} meets >= {required}")
    return CheckResult("Python", STATUS_FAIL, f"{current} is below required >= {required}")


def _check_uv() -> CheckResult:
    uv = _which("uv")
    if not uv:
        return CheckResult("uv", STATUS_FAIL, "uv executable was not found on PATH")

    try:
        result = _run_command([uv, "--version"])
    except Exception as exc:  # noqa: BLE001 - report the local tool failure.
        return CheckResult("uv", STATUS_FAIL, f"uv could not be executed: {exc}")

    if result.returncode == 0:
        detail = _command_text(result)
        message = detail if detail else "uv is available"
        return CheckResult("uv", STATUS_PASS, message, (f"path: {uv}",))

    detail = _command_text(result)
    return CheckResult("uv", STATUS_FAIL, "uv returned a nonzero exit code", (detail,))


def _check_docker() -> tuple[CheckResult, bool]:
    docker = _which("docker")
    if not docker:
        return CheckResult("Docker daemon", STATUS_FAIL, "docker executable was not found on PATH"), False

    try:
        result = _run_command([docker, "info", "--format", "{{.ServerVersion}}"], timeout=15)
    except Exception as exc:  # noqa: BLE001 - surface daemon startup/socket failures.
        return CheckResult("Docker daemon", STATUS_FAIL, f"docker info failed: {exc}", (f"path: {docker}",)), False

    if result.returncode == 0:
        version = _command_text(result) or "running"
        return CheckResult("Docker daemon", STATUS_PASS, f"running ({version})", (f"path: {docker}",)), True

    detail = _command_text(result)
    return CheckResult(
        "Docker daemon",
        STATUS_FAIL,
        "docker is installed but the daemon is not reachable",
        tuple(filter(None, (detail, f"path: {docker}"))),
    ), False


def _check_docker_compose() -> CheckResult:
    docker = _which("docker")
    if docker:
        try:
            result = _run_command([docker, "compose", "version"], timeout=10)
        except Exception as exc:  # noqa: BLE001
            result = subprocess.CompletedProcess([docker, "compose", "version"], 1, "", str(exc))
        if result.returncode == 0:
            return CheckResult("Docker Compose", STATUS_PASS, _command_text(result) or "docker compose is available")

    docker_compose = _which("docker-compose")
    if docker_compose:
        try:
            result = _run_command([docker_compose, "version"], timeout=10)
        except Exception as exc:  # noqa: BLE001
            return CheckResult("Docker Compose", STATUS_FAIL, f"docker-compose failed: {exc}")
        if result.returncode == 0:
            return CheckResult("Docker Compose", STATUS_PASS, _command_text(result) or "docker-compose is available")
        return CheckResult("Docker Compose", STATUS_FAIL, "docker-compose returned a nonzero exit code", (_command_text(result),))

    return CheckResult("Docker Compose", STATUS_FAIL, "Docker Compose was not found")


def _check_server_import() -> CheckResult:
    try:
        importlib.import_module("ctf_core.server")
    except Exception as exc:  # noqa: BLE001 - import diagnostics are the point of this check.
        return CheckResult("MCP server import", STATUS_FAIL, "ctf_core.server import failed", (f"{type(exc).__name__}: {exc}",))
    return CheckResult("MCP server import", STATUS_PASS, "ctf_core.server imports successfully")


def _check_registry_count() -> CheckResult:
    try:
        registry = importlib.import_module("ctf_core.registry")
        tool_registry = getattr(registry, "TOOL_REGISTRY")
        count = len(tool_registry)
    except Exception as exc:  # noqa: BLE001
        return CheckResult("Registry", STATUS_FAIL, "ctf_core.registry could not be inspected", (f"{type(exc).__name__}: {exc}",))

    if count >= EXPECTED_REGISTRY_TOOLS:
        return CheckResult("Registry", STATUS_PASS, f"{count} tools registered")
    return CheckResult("Registry", STATUS_FAIL, f"{count} tools registered; expected at least {EXPECTED_REGISTRY_TOOLS}")


def _check_project_paths(project_root: Path) -> CheckResult:
    required = [
        project_root / "src" / "ctf_core" / "server.py",
        project_root / "docker-compose.yml",
        project_root / "docker",
    ]
    missing = [str(path) for path in required if not path.exists()]
    dockerfiles = list((project_root / "docker").glob("*/Dockerfile"))

    details = [
        f"project root: {project_root}",
        f"dockerfiles: {len(dockerfiles)}",
        f"CTFTOOLKIT_WORKSPACE: {os.environ.get('CTFTOOLKIT_WORKSPACE', '<default>')}",
        f"CTFTOOLKIT_DB_PATH: {os.environ.get('CTFTOOLKIT_DB_PATH', '<default>')}",
        f"CTFTOOLKIT_DOWNLOADS: {os.environ.get('CTFTOOLKIT_DOWNLOADS', '<default>')}",
    ]

    if missing:
        return CheckResult("Project paths", STATUS_FAIL, "required project paths are missing", tuple(missing + details))
    if len(dockerfiles) < EXPECTED_DOCKERFILES:
        return CheckResult(
            "Project paths",
            STATUS_FAIL,
            f"{len(dockerfiles)} Dockerfiles found; expected at least {EXPECTED_DOCKERFILES}",
            tuple(details),
        )
    return CheckResult("Project paths", STATUS_PASS, "required paths are present", tuple(details))


def _workspace_path(project_root: Path, workspace: Path | None) -> Path:
    if workspace is not None:
        return workspace
    return Path(os.environ.get("CTFTOOLKIT_WORKSPACE") or project_root / "workspace")


def _check_workspace_permissions(project_root: Path, workspace: Path | None = None) -> CheckResult:
    path = _workspace_path(project_root, workspace)
    try:
        path.mkdir(parents=True, exist_ok=True)
        if not path.is_dir():
            return CheckResult("Workspace permissions", STATUS_FAIL, f"workspace is not a directory: {path}")
        fd, tmp_name = tempfile.mkstemp(prefix=".doctor-", dir=path)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write("ok")
            Path(tmp_name).read_text(encoding="utf-8")
        finally:
            Path(tmp_name).unlink(missing_ok=True)
    except Exception as exc:  # noqa: BLE001
        return CheckResult("Workspace permissions", STATUS_FAIL, "workspace is not writable", (f"{path}", f"{type(exc).__name__}: {exc}"))

    return CheckResult("Workspace permissions", STATUS_PASS, "workspace is writable", (str(path),))


def _validate_mcp_config(path: Path) -> list[str]:
    errors: list[str] = []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        return [f"{path.name}: invalid JSON ({exc})"]

    server = data.get("mcpServers", {}).get(SERVER_ID)
    if not isinstance(server, dict):
        return [f"{path.name}: missing mcpServers.{SERVER_ID}"]

    if server.get("command") != "uv":
        errors.append(f"{path.name}: command should be uv")
    args = server.get("args")
    if not isinstance(args, list) or "-m" not in args or "ctf_core.server" not in args:
        errors.append(f"{path.name}: args should launch python -m ctf_core.server")
    env = server.get("env")
    if not isinstance(env, dict):
        errors.append(f"{path.name}: env should be an object")
    else:
        for key in ("CTFTOOLKIT_WORKSPACE", "CTFTOOLKIT_DB_PATH"):
            if key not in env:
                errors.append(f"{path.name}: env missing {key}")
    return errors


def _check_mcp_templates(project_root: Path) -> CheckResult:
    template_names = ("mcp.json", "mcp-windows.json")
    errors: list[str] = []
    details: list[str] = []

    for name in template_names:
        path = project_root / name
        if not path.is_file():
            errors.append(f"{name}: missing")
            continue
        errors.extend(_validate_mcp_config(path))
        details.append(f"{name}: present")

    local_config = project_root / "mcp.local.json"
    if local_config.exists():
        local_errors = _validate_mcp_config(local_config)
        errors.extend(local_errors)
        details.append("mcp.local.json: present")
    else:
        details.append("mcp.local.json: not generated yet")

    if errors:
        return CheckResult("MCP config templates", STATUS_FAIL, "MCP config validation failed", tuple(errors + details))
    return CheckResult("MCP config templates", STATUS_PASS, "MCP config templates are valid", tuple(details))


def _auth_check(name: str, env_vars: Sequence[str], file_path: Path, guidance: str) -> CheckResult:
    for env_var in env_vars:
        if os.environ.get(env_var):
            return CheckResult(f"{name} auth", STATUS_PASS, "environment auth is present", (f"source: {env_var}",))
    if file_path.exists():
        return CheckResult(f"{name} auth", STATUS_PASS, "host CLI auth file is present", (str(file_path),))
    return CheckResult(f"{name} auth", STATUS_WARN, guidance, (f"checked: {file_path}",))


def _check_claude_auth() -> CheckResult:
    auth_dir = Path(os.environ.get("CTF_HARNESS_CLAUDE_CONFIG_DIR") or Path.home() / ".claude")
    return _auth_check(
        "Claude",
        ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN"),
        auth_dir / ".credentials.json",
        "missing; sign in with Claude Code or set ANTHROPIC_API_KEY / ANTHROPIC_AUTH_TOKEN",
    )


def _check_codex_auth() -> CheckResult:
    auth_dir = Path(os.environ.get("CTF_HARNESS_CODEX_HOME") or Path.home() / ".codex")
    return _auth_check(
        "Codex",
        ("OPENAI_API_KEY", "CODEX_ACCESS_TOKEN", "OPENAI_OAUTH_TOKEN", "CODEX_OAUTH_TOKEN"),
        auth_dir / "auth.json",
        "missing; sign in with Codex or set OPENAI_API_KEY / CODEX_ACCESS_TOKEN",
    )


def _check_kiro_auth() -> CheckResult:
    kiro_dir = Path(os.environ.get("CTF_HARNESS_KIRO_CONFIG_DIR") or Path.home() / ".kiro")
    # Kiro's real auth is in data.sqlite3 under LOCALAPPDATA (Windows) or
    # ~/.local/share/kiro-cli (Linux/macOS). ~/.kiro/secrets.json holds only MCP
    # client creds, not the chat auth.
    override = os.environ.get("CTF_HARNESS_KIRO_DATA_DIR")
    if override:
        kiro_data_dir = Path(override).expanduser()
    elif os.name == "nt":
        local_appdata = os.environ.get("LOCALAPPDATA") or (Path.home() / "AppData" / "Local")
        kiro_data_dir = Path(local_appdata) / "Kiro-Cli"
    else:
        kiro_data_dir = Path.home() / ".local" / "share" / "kiro-cli"
    kiro_sqlite = kiro_data_dir / "data.sqlite3"

    for env_var in ("KIRO_API_KEY", "AWS_BEARER_TOKEN_BEDROCK", "AWS_PROFILE"):
        if os.environ.get(env_var):
            return CheckResult("Kiro auth", STATUS_PASS, "environment auth is present", (f"source: {env_var}",))
    if kiro_sqlite.exists():
        return CheckResult(
            "Kiro auth",
            STATUS_PASS,
            f"host Kiro data.sqlite3 is present ({kiro_sqlite.stat().st_size // 1024} KB)",
            (str(kiro_sqlite),),
        )
    if (kiro_dir / "secrets.json").exists():
        return CheckResult(
            "Kiro auth",
            STATUS_WARN,
            "only ~/.kiro/secrets.json present (MCP creds); chat auth needs data.sqlite3",
            (str(kiro_dir / "secrets.json"), f"expected: {kiro_sqlite}"),
        )
    aws_sso_cache = Path.home() / ".aws" / "sso" / "cache"
    if aws_sso_cache.exists():
        return CheckResult(
            "Kiro auth",
            STATUS_WARN,
            "no Kiro data.sqlite3; only ~/.aws/sso/cache (may not match Kiro's identity)",
            (str(aws_sso_cache),),
        )
    return CheckResult(
        "Kiro auth",
        STATUS_WARN,
        "missing; run `kiro-cli login --license pro --identity-provider <sso-url> --region <sso-region>`",
        (f"checked: {kiro_sqlite}",),
    )


def _check_opencode_auth() -> CheckResult:
    opencode_dir = Path(os.environ.get("CTF_HARNESS_OPENCODE_HOME") or Path.home() / ".local" / "share" / "opencode")
    return _auth_check(
        "OpenCode",
        ("OPENCODE_API_KEY", "OPENCODE_AUTH_TOKEN", "OPENCODE_OAUTH_TOKEN"),
        opencode_dir / "auth.json",
        "missing; sign in with `opencode auth login` or set OPENCODE_API_KEY / OPENCODE_AUTH_TOKEN "
        "(or fall back to ANTHROPIC_API_KEY / OPENAI_API_KEY)",
    )


def _check_iam_key_pool() -> CheckResult:
    """Report Bedrock IAM key pool size + verified count. WARN when pool is empty
    (harness works without it, but concurrent Bedrock runs risk rate limits).
    """
    import json as _json
    pool_env = os.environ.get("CTF_HARNESS_IAM_KEY_POOL")
    pool_path = Path(pool_env).expanduser() if pool_env else Path.home() / ".opencode" / "bedrock-iam-key-pool.json"
    if not pool_path.exists():
        return CheckResult(
            "IAM key pool",
            STATUS_WARN,
            "no pool file (Bedrock agents work without it, but rotation disabled)",
            (f"expected at {pool_path}",),
        )
    try:
        data = _json.loads(pool_path.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        return CheckResult("IAM key pool", STATUS_FAIL, f"pool file is invalid JSON: {exc}", (str(pool_path),))
    keys = data.get("keys") or []
    verified = sum(1 for k in keys if k.get("bedrock_ok") is True)
    unverified = sum(1 for k in keys if k.get("bedrock_ok") is None)
    failed = sum(1 for k in keys if k.get("bedrock_ok") is False)
    region = data.get("region") or "?"
    accounts = sorted({k.get("account", "?") for k in keys})
    details = [
        f"path: {pool_path}",
        f"region: {region}",
        f"accounts: {', '.join(accounts)}",
        f"verified: {verified}",
        f"unverified: {unverified}",
        f"failed: {failed}",
    ]
    if not keys:
        return CheckResult("IAM key pool", STATUS_WARN, "pool file exists but has 0 keys", tuple(details))
    if failed and failed == len(keys):
        return CheckResult("IAM key pool", STATUS_FAIL, "all pool keys are marked failed", tuple(details))
    msg = f"{len(keys)} IAM keys ({verified} Bedrock-verified) in region {region}"
    status = STATUS_PASS if verified else STATUS_WARN
    return CheckResult("IAM key pool", status, msg, tuple(details))


def _check_agent_fallback() -> CheckResult:
    """Report which agents are authed + the effective fallback order.

    Never fails hard — always PASS/WARN. WARN when zero agents are authed
    (the harness can't run anything). PASS otherwise.
    """
    try:
        from ctf_harness_app import agents as _agents  # local import to avoid cycle at doctor-import
    except Exception as exc:  # noqa: BLE001
        return CheckResult("Agent fallback", STATUS_WARN, f"could not import agents module: {exc}")
    try:
        avail = _agents.agent_availability()
    except Exception as exc:  # noqa: BLE001
        return CheckResult("Agent fallback", STATUS_WARN, f"agent_availability raised: {exc}")
    authed = [a for a, ok in avail.items() if ok]
    order_env = os.environ.get("CTF_HARNESS_AGENT_FALLBACK_ORDER", "").strip()
    order = tuple(a.strip() for a in order_env.split(",") if a.strip()) if order_env else _agents.AGENT_FALLBACK_ORDER
    details = [
        f"authed: {authed or 'none'}",
        f"fallback order: {' > '.join(order)}",
    ]
    if not authed:
        return CheckResult(
            "Agent fallback",
            STATUS_WARN,
            "no agents have usable auth (harness can't dispatch)",
            tuple(details),
        )
    # Which agent would resolve_available_agent() pick with no preference?
    try:
        chosen = _agents.resolve_available_agent(preferred=None)
    except Exception:
        chosen = None
    if chosen:
        details.append(f"default pick: {chosen}")
    return CheckResult(
        "Agent fallback",
        STATUS_PASS,
        f"{len(authed)}/{len(avail)} agents authed",
        tuple(details),
    )


def _registry_images() -> list[str]:
    registry = importlib.import_module("ctf_core.registry")
    return sorted({entry.image for entry in getattr(registry, "TOOL_REGISTRY") if entry.image})


def _check_docker_images(*, docker_available: bool) -> CheckResult:
    if not docker_available:
        return CheckResult("Docker images", STATUS_SKIP, "skipped because Docker is not reachable")

    docker = _which("docker")
    if not docker:
        return CheckResult("Docker images", STATUS_SKIP, "skipped because docker executable was not found")

    try:
        images = _registry_images()
    except Exception as exc:  # noqa: BLE001
        return CheckResult("Docker images", STATUS_WARN, "could not list registry images", (f"{type(exc).__name__}: {exc}",))

    missing: list[str] = []
    present: list[str] = []
    for image in images:
        try:
            result = _run_command([docker, "image", "inspect", image], timeout=10)
        except Exception as exc:  # noqa: BLE001
            missing.append(f"{image} ({exc})")
            continue
        if result.returncode == 0:
            present.append(image)
        else:
            missing.append(image)

    if missing:
        details = [f"present: {len(present)}", "missing: " + ", ".join(missing)]
        return CheckResult("Docker images", STATUS_WARN, f"{len(missing)} image(s) missing locally", tuple(details))
    return CheckResult("Docker images", STATUS_PASS, f"all {len(present)} registry image(s) are present")


def _check_workdir(workspace_override: Path | None = None) -> CheckResult:
    """Verify CTF_WORKDIR (or fallback CTFTOOLKIT_WORKSPACE) is configured and usable.

    *workspace_override* is used when run_doctor() is called with an explicit
    workspace path (e.g. via CLI --workspace or test fixtures); in that case
    env-var lookup is skipped so the caller's resolved path is the single source.
    """
    if workspace_override is not None:
        path = workspace_override.resolve()
        source = "workspace_override"
    else:
        ctf_workdir = os.environ.get("CTF_WORKDIR", "").strip()
        legacy = os.environ.get("CTFTOOLKIT_WORKSPACE", "").strip()
        raw = ctf_workdir or legacy
        source = "CTF_WORKDIR" if ctf_workdir else "CTFTOOLKIT_WORKSPACE"

        if not raw:
            return CheckResult(
                "Working directory",
                STATUS_FAIL,
                "CTF_WORKDIR is not set \u2014 pass --workdir or set CTF_WORKDIR",
            )

        path = Path(raw)
        if not path.is_absolute():
            return CheckResult(
                "Working directory",
                STATUS_FAIL,
                f"CTF_WORKDIR must be an absolute path; got: {raw}",
                (f"source: {source}",),
            )
        path = path.resolve()

    # Must be outside repo root
    try:
        path.relative_to(PROJECT_ROOT)
        return CheckResult(
            "Working directory",
            STATUS_FAIL,
            f"CTF_WORKDIR must be outside the repo root; got: {path}",
            (f"repo root: {PROJECT_ROOT}", f"source: {source}"),
        )
    except ValueError:
        pass  # not under repo root \u2014 good

    if not path.exists():
        return CheckResult(
            "Working directory",
            STATUS_WARN,
            f"path does not exist yet (will be created at runtime): {path}",
            (f"source: {source}",),
        )

    if not os.access(path, os.W_OK):
        return CheckResult(
            "Working directory",
            STATUS_FAIL,
            f"CTF_WORKDIR exists but is not writable: {path}",
            (f"source: {source}",),
        )

    return CheckResult("Working directory", STATUS_PASS, str(path), (f"source: {source}",))


def run_doctor(
    *,
    project_root: Path | None = None,
    workspace: Path | None = None,
    include_images: bool = True,
) -> DoctorReport:
    root = (project_root or PROJECT_ROOT).resolve()
    docker_result, docker_available = _check_docker()
    checks = [
        _check_python(),
        _check_uv(),
        docker_result,
        _check_docker_compose(),
        _check_server_import(),
        _check_registry_count(),
        _check_project_paths(root),
        _check_workspace_permissions(root, workspace),
        _check_workdir(workspace),
        _check_mcp_templates(root),
        _check_claude_auth(),
        _check_codex_auth(),
        _check_kiro_auth(),
        _check_opencode_auth(),
        _check_iam_key_pool(),
        _check_agent_fallback(),
    ]
    if include_images:
        checks.append(_check_docker_images(docker_available=docker_available))
    return DoctorReport(tuple(checks))


def report_to_dict(report: DoctorReport) -> dict:
    counts = {status: 0 for status in (STATUS_PASS, STATUS_WARN, STATUS_FAIL, STATUS_SKIP)}
    checks = []
    for check in report.checks:
        counts[check.status] = counts.get(check.status, 0) + 1
        checks.append({
            "name": check.name,
            "status": check.status,
            "code": check_code(check.name),
            "message": check.message,
            "details": [d for d in check.details if d],
            "remediation": remediation_for(check),
        })
    return {
        "schema_version": DOCTOR_SCHEMA_VERSION,
        "ok": report.ok,
        "exit_code": report.exit_code,
        "summary": {
            "pass": counts.get(STATUS_PASS, 0),
            "warn": counts.get(STATUS_WARN, 0),
            "fail": counts.get(STATUS_FAIL, 0),
            "skip": counts.get(STATUS_SKIP, 0),
        },
        "checks": checks,
    }


def format_report(report: DoctorReport) -> str:
    lines = ["ctfsolver doctor", ""]
    for check in report.checks:
        lines.append(f"[{check.status}] {check.name}: {check.message}")
        for detail in check.details:
            if detail:
                lines.append(f"  - {detail}")
        remediation = remediation_for(check)
        if remediation:
            lines.append(f"  -> fix: {remediation}")

    lines.append("")
    if report.ok:
        if report.warnings:
            lines.append(f"Doctor completed with {len(report.warnings)} warning(s).")
        else:
            lines.append("Doctor passed.")
    else:
        lines.append(f"Doctor found {len(report.hard_failures)} hard failure(s).")
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check local ctfsolver backend prerequisites.")
    parser.add_argument("--project-root", type=Path, default=None, help=argparse.SUPPRESS)
    parser.add_argument("--workspace", type=Path, default=None, help=argparse.SUPPRESS)
    parser.add_argument("--no-images", action="store_true", help="skip local Docker image status checks")
    parser.add_argument("--json", action="store_true", help="emit machine-readable JSON report")
    args = parser.parse_args(argv)

    report = run_doctor(
        project_root=args.project_root,
        workspace=args.workspace,
        include_images=not args.no_images,
    )
    if args.json:
        print(json.dumps(report_to_dict(report), indent=2))
    else:
        print(format_report(report))
    return report.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
