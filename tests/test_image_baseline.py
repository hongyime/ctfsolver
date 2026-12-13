"""Spec 09 - image baseline JSON schema guard."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest


def _load_module():
    path = Path(__file__).resolve().parents[1] / "scripts" / "image_baseline.py"
    spec = importlib.util.spec_from_file_location("image_baseline", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_committed_baseline_validates():
    module = _load_module()
    payload = json.loads(module.OUT_PATH.read_text(encoding="utf-8"))
    assert module.validate(payload) == []
    assert len(payload["images"]) >= 6


def test_validate_rejects_missing_keys():
    module = _load_module()
    payload = {"schema_version": 1, "images": [{"image": "ctftoolkit/ctf-pwn"}]}
    errors = module.validate(payload)
    assert errors
    assert all("ctf-pwn" in e for e in errors)


@pytest.mark.docker
def test_baseline_images_exist_locally():
    module = _load_module()
    payload = json.loads(module.OUT_PATH.read_text(encoding="utf-8"))
    present = []
    for entry in payload["images"]:
        if not entry["cold_ok"]:
            continue
        size = module._image_size_bytes(entry["image"].split("/")[-1])
        if size is not None:
            present.append(entry["image"])
            assert size > 0
    if not present:
        pytest.skip("no baseline images built on this host (opt-in docker tier)")
