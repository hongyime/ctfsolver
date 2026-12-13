"""Regenerate the MCP tool catalog snapshot (Spec 04).

Usage:
    uv run python scripts/generate_mcp_catalog.py --write
"""

from __future__ import annotations

import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SRC = PROJECT_ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from ctf_core.mcp_catalog import SNAPSHOT_PATH, catalog_json  # noqa: E402
from ctf_core.server import mcp  # noqa: E402


def main() -> int:
    rendered = catalog_json(mcp)
    if "--write" in sys.argv:
        SNAPSHOT_PATH.parent.mkdir(parents=True, exist_ok=True)
        SNAPSHOT_PATH.write_text(rendered, encoding="utf-8")
        print(f"wrote {SNAPSHOT_PATH}")
        return 0
    current = SNAPSHOT_PATH.read_text(encoding="utf-8") if SNAPSHOT_PATH.exists() else ""
    if current != rendered:
        print("MCP catalog snapshot is stale; re-run with --write")
        return 1
    print("MCP catalog snapshot is current")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
