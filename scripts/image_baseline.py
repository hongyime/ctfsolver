"""Measure Docker image build cost + smoke (Spec 09).

Serial builds only. Usage:
    uv run python scripts/image_baseline.py --image ctf-tools
    uv run python scripts/image_baseline.py --all-standard
    uv run python scripts/image_baseline.py --check
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import time
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent.parent
OUT_PATH = PROJECT_ROOT / "docs" / "research" / "image-baseline-2026-12-13.json"

IMAGES = {
    "ctf-tools": ("docker/ctf-tools/Dockerfile", ["python3", "--version"]),
    "ctf-pwn": ("docker/ctf-pwn/Dockerfile", ["python3", "-c", "import pwn; print(pwn.__version__ if hasattr(pwn, '__version__') else 'pwn ok')"]),
    "ctf-re": ("docker/ctf-re/Dockerfile", ["rizin", "-v"]),
    "ctf-crypto": ("docker/ctf-crypto/Dockerfile", ["openssl", "version"]),
    "ctf-forensics": ("docker/ctf-forensics/Dockerfile", ["python3", "--version"]),
    "ctf-sage": ("docker/ctf-sage/Dockerfile", ["sage", "--version"]),
    "ctf-mobile": ("docker/ctf-mobile/Dockerfile", ["python3", "--version"]),
}
STANDARD = ["ctf-tools", "ctf-pwn", "ctf-re", "ctf-crypto", "ctf-forensics"]


def _run(args: list[str], timeout: int = 1800) -> subprocess.CompletedProcess[str]:
    return subprocess.run(args, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout, cwd=PROJECT_ROOT)


def _timed_build(image: str, dockerfile: str) -> tuple[float, bool, str]:
    start = time.monotonic()
    try:
        result = _run(["docker", "build", "-t", f"ctftoolkit/{image}", "-f", dockerfile, "."], timeout=3600)
        return time.monotonic() - start, result.returncode == 0, (result.stderr or result.stdout)[-2000:]
    except subprocess.TimeoutExpired:
        return time.monotonic() - start, False, "build timed out"


def _image_size_bytes(image: str) -> int | None:
    try:
        result = _run(["docker", "image", "inspect", f"ctftoolkit/{image}", "--format", "{{.Size}}"], timeout=60)
        return int(result.stdout.strip()) if result.returncode == 0 else None
    except Exception:
        return None


def _smoke(image: str, command: list[str]) -> bool:
    try:
        result = _run(["docker", "run", "--rm", f"ctftoolkit/{image}", *command], timeout=180)
        return result.returncode == 0
    except Exception:
        return False


def measure(names: list[str]) -> dict:
    server = _run(["docker", "version", "--format", "{{.Server.Version}}"], timeout=60)
    disk = shutil.disk_usage(PROJECT_ROOT)
    results = []
    for name in names:
        dockerfile, smoke_cmd = IMAGES[name]
        cold_s, cold_ok, cold_tail = _timed_build(name, dockerfile)
        warm_s, warm_ok, _ = _timed_build(name, dockerfile) if cold_ok else (0.0, False, "")
        results.append({
            "image": f"ctftoolkit/{name}",
            "dockerfile": dockerfile,
            "cold_build_s": round(cold_s, 1),
            "cold_ok": cold_ok,
            "warm_build_s": round(warm_s, 1),
            "warm_ok": warm_ok,
            "size_bytes": _image_size_bytes(name),
            "smoke_command": smoke_cmd,
            "smoke_ok": _smoke(name, smoke_cmd) if cold_ok else False,
            "cold_error_tail": "" if cold_ok else cold_tail,
        })
        print(f"{name}: cold={cold_s:.1f}s ok={cold_ok} warm={warm_s:.1f}s smoke={results[-1]['smoke_ok']}", flush=True)
    return {
        "schema_version": 1,
        "host": {
            "docker_server_version": server.stdout.strip(),
            "disk_free_bytes_at_start": disk.free,
        },
        "images": results,
    }


def validate(payload: dict) -> list[str]:
    errors = []
    if payload.get("schema_version") != 1:
        errors.append("schema_version must be 1")
    for entry in payload.get("images", []):
        for key in ("image", "cold_build_s", "cold_ok", "warm_build_s", "warm_ok", "size_bytes", "smoke_ok"):
            if key not in entry:
                errors.append(f"{entry.get('image')}: missing {key}")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description="Measure ctfsolver Docker image costs.")
    parser.add_argument("--image", action="append", choices=sorted(IMAGES), help="image short name (repeatable)")
    parser.add_argument("--all-standard", action="store_true", help="measure ctf-tools/pwn/re/crypto/forensics serially")
    parser.add_argument("--include-sage", action="store_true", help="also measure ctf-sage (~2.5GB)")
    parser.add_argument("--include-mobile", action="store_true", help="also measure ctf-mobile")
    parser.add_argument("--check", action="store_true", help="validate committed baseline JSON only")
    parser.add_argument("--out", type=Path, default=OUT_PATH)
    args = parser.parse_args()

    if args.check:
        payload = json.loads(args.out.read_text(encoding="utf-8"))
        errors = validate(payload)
        if errors:
            print("\n".join(errors))
            return 1
        print(f"baseline OK: {len(payload['images'])} image(s)")
        return 0

    names = list(args.image or [])
    if args.all_standard:
        names += STANDARD
    if args.include_sage and "ctf-sage" not in names:
        names.append("ctf-sage")
    if args.include_mobile and "ctf-mobile" not in names:
        names.append("ctf-mobile")
    names = list(dict.fromkeys(names))
    if not names:
        parser.error("specify --image or --all-standard")
    payload = measure(names)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    existing = []
    if args.out.exists() and "--image" in sys.argv:
        try:
            existing = json.loads(args.out.read_text(encoding="utf-8")).get("images", [])
        except Exception:
            existing = []
    by_image = {entry["image"]: entry for entry in existing}
    by_image.update({entry["image"]: entry for entry in payload["images"]})
    payload["images"] = [by_image[key] for key in sorted(by_image)]
    args.out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
