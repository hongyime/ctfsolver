"""Spec 04 - MCP tool catalog snapshot guards."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from ctf_core.mcp_catalog import build_tool_catalog, load_snapshot


def _fake_mcp(tools):
    return SimpleNamespace(_tool_manager=SimpleNamespace(list_tools=lambda: tools))


def _tool(name, required=None):
    return SimpleNamespace(
        name=name,
        description=f"{name} description",
        parameters={"type": "object", "properties": {"x": {"type": "string"}}, "required": required or []},
    )


def test_catalog_matches_committed_snapshot():
    from ctf_core.server import mcp

    built = build_tool_catalog(mcp)
    snapshot = load_snapshot()
    assert built == snapshot


def test_catalog_count_matches_manifest():
    from ctf_core.server import mcp

    root = Path(__file__).resolve().parents[1]
    manifest = json.loads((root / "toolkit_manifest.json").read_text(encoding="utf-8"))
    built = build_tool_catalog(mcp)
    assert built["count"] == manifest["counts"]["mcp_tools"] == len(built["tools"])


def test_catalog_unique_names_and_schema_shape():
    from ctf_core.server import mcp

    built = build_tool_catalog(mcp)
    names = [t["name"] for t in built["tools"]]
    assert len(names) == len(set(names))
    for tool in built["tools"]:
        params = tool["parameters"]
        assert params.get("type") == "object"
        assert isinstance(params.get("properties"), dict)
        assert set(tool["required"]) <= set(params["properties"])


def test_duplicate_tool_name_rejected():
    fake = _fake_mcp([_tool("dup"), _tool("dup")])
    with pytest.raises(ValueError, match="duplicate"):
        build_tool_catalog(fake)


def test_catalog_sorted_by_name():
    built = build_tool_catalog(_fake_mcp([_tool("zeta"), _tool("alpha")]))
    assert [t["name"] for t in built["tools"]] == ["alpha", "zeta"]
    assert built["count"] == 2
