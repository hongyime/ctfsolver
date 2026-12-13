"""Spec 08 - workflow-chain dry-run contracts (all 9 chains)."""

from __future__ import annotations

import pytest

from ctf_core.workflow_chains import (
    WORKFLOW_CHAINS,
    dry_run_workflow_chain,
)


def _all_available(_tool: str) -> bool:
    return True


@pytest.mark.parametrize("chain", WORKFLOW_CHAINS, ids=[c.chain_id for c in WORKFLOW_CHAINS])
def test_every_chain_dry_runs_deterministically(chain):
    first = dry_run_workflow_chain(chain.chain_id, capability_probe=_all_available)
    second = dry_run_workflow_chain(chain.chain_id, capability_probe=_all_available)
    assert first == second
    assert first["status"] == "ok"
    assert first["stopped_at"] is None
    assert [s["step_id"] for s in first["steps"]] == [s.step_id for s in chain.steps]
    for planned, declared in zip(first["steps"], chain.steps):
        assert planned["tool"] == declared.tool
        assert planned["available"] is True
        assert set(planned["parameters"]) == {k for k, _ in declared.parameter_templates}


def test_nine_chains_curated():
    assert len(WORKFLOW_CHAINS) == 9


def test_missing_binary_stops_at_first_unavailable_step():
    chain = WORKFLOW_CHAINS[0]
    blocked_tool = chain.steps[1].tool

    def probe(tool: str) -> bool:
        return tool != blocked_tool

    result = dry_run_workflow_chain(chain.chain_id, capability_probe=probe)
    assert result["status"] == "missing_binary"
    assert result["stopped_at"] == chain.steps[1].step_id
    assert blocked_tool in result["stop_reason"]
    assert [s["step_id"] for s in result["steps"]] == [chain.steps[0].step_id, chain.steps[1].step_id]
    assert result["steps"][-1]["available"] is False


def test_missing_input_named_when_inputs_given():
    result = dry_run_workflow_chain("web_recon", inputs={}, capability_probe=_all_available)
    assert result["status"] == "missing_input"
    assert result["stopped_at"] == WORKFLOW_CHAINS[0].steps[0].step_id
    assert "target" in result["stop_reason"]


def test_inputs_fill_templates_and_defaults_apply():
    result = dry_run_workflow_chain(
        "web_recon",
        inputs={"target": "https://ctf.example", "workspace": "/tmp/ws"},
        capability_probe=_all_available,
    )
    first = result["steps"][0]
    assert first["parameters"]["target"] == "https://ctf.example"
    assert first["parameters"]["aggression"] == "1"
    assert first["unresolved_inputs"] == []


def test_unknown_chain_is_structured_stop():
    result = dry_run_workflow_chain("nope_chain", capability_probe=_all_available)
    assert result["status"] == "unknown_chain"
    assert result["steps"] == []
    assert "nope_chain" in result["stop_reason"]


def test_default_probe_uses_registry():
    result = dry_run_workflow_chain("web_recon")
    assert result["status"] in {"ok", "missing_binary", "missing_input"}
    assert result["steps"]
