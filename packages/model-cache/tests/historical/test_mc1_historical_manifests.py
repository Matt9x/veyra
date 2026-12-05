"""Historical MC1 frozen-manifest and R2-amendment hash controls.

Requires original single-repo `outputs/MC1-FROZEN-INPUT-MANIFEST.json` and
`outputs/MC0-F-R2-AMENDMENTS.json` excluded from the source archive.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from reference.frozen_hash import frozen_content_hash

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_mc1_n27_live_frozen_artifacts_match_their_recorded_state() -> None:
    manifest_path = REPO_ROOT / "outputs" / "MC1-FROZEN-INPUT-MANIFEST.json"
    if not manifest_path.exists():
        pytest.skip("MC1 frozen input manifest not present")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    drifted = [
        entry["path"]
        for entry in manifest["artifacts"]
        if frozen_content_hash(REPO_ROOT / entry["path"]) != entry["sha256"]
    ]
    assert drifted == [], f"frozen artifacts drifted from their recorded state: {drifted}"


def test_mc1_r1_n3_r2_amendment_scope_is_exactly_authorized() -> None:
    amendments_path = REPO_ROOT / "outputs" / "MC0-F-R2-AMENDMENTS.json"
    if not amendments_path.exists():
        pytest.skip("R2 amendment record not present")
    record = json.loads(amendments_path.read_text(encoding="utf-8"))
    declared = {a["path"] for a in record["amendments"]}
    actually_changed = {
        a["path"]
        for a in record["amendments"]
        if frozen_content_hash(REPO_ROOT / a["path"]) != a["sha256_before_r2"]
    }
    assert actually_changed == declared
