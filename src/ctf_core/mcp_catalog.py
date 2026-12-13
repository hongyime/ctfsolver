"""Generated MCP tool catalog (Spec 04 slice 1).

The catalog is derived from the live FastMCP registry so drift between
`server.py` declarations and the committed snapshot fails tests. Domain
extraction of `server.py` is deferred: recent churn is low (4 commits),
and tools share module globals, so the index lands first.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


CATALOG_SCHEMA_VERSION = 1
SNAPSHOT_PATH = Path(__file__).resolve().parents[2] / "tests" / "golden" / "mcp_tool_catalog.json"


def _tool_entries(fastmcp: Any) -> list[Any]:
    manager = getattr(fastmcp, "_tool_manager", None)
    if manager is None or not hasattr(manager, "list_tools"):
        raise TypeError("expected a FastMCP server with a tool manager")
    return list(manager.list_tools())


def build_tool_catalog(fastmcp: Any) -> dict[str, Any]:
    tools: list[dict[str, Any]] = []
    seen: set[str] = set()
    for tool in _tool_entries(fastmcp):
        name = str(getattr(tool, "name", ""))
        if not name:
            raise ValueError("registered MCP tool without a name")
        if name in seen:
            raise ValueError(f"duplicate MCP tool name: {name}")
        seen.add(name)
        parameters = getattr(tool, "parameters", None) or {}
        tools.append({
            "name": name,
            "description": (getattr(tool, "description", None) or "").strip(),
            "required": list(parameters.get("required", [])),
            "parameters": parameters,
        })
    tools.sort(key=lambda item: item["name"])
    return {
        "schema_version": CATALOG_SCHEMA_VERSION,
        "count": len(tools),
        "tools": tools,
    }


def catalog_json(fastmcp: Any) -> str:
    return json.dumps(build_tool_catalog(fastmcp), indent=2, sort_keys=True) + "\n"


def load_snapshot(path: Path = SNAPSHOT_PATH) -> dict[str, Any]:
    return json.loads(Path(path).read_text(encoding="utf-8"))
