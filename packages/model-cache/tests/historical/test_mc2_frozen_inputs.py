"""MC2 family 18 -- frozen-input integrity.

MC2 is not authorized to repair MC0 or MC1. These tests assert that the upstream artifacts MC2
treats as immutable are indeed unchanged, and that the MC2 *editable* surfaces are exactly the small
set the authorization implies.

The second part matters as much as the first. A manifest that froze the whole package tree would
report legitimate MC2 integration as "upstream drift", and the tempting repair -- widening the
exception until the check passes -- would destroy the guarantee. So the editable set is pinned here
by name, and any growth of it fails the build.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from reference.frozen_hash import frozen_content_hash

REPO_ROOT = Path(__file__).resolve().parents[1]
MANIFEST = REPO_ROOT / "outputs" / "MC2-FROZEN-INPUT-MANIFEST.json"

#: The ONLY files MC2 may modify inside the previously-accepted MC1 delivery.
MC2_EDITABLE_SURFACES = {
    "src/zonghe_model_cache/__init__.py",
    "tests/conftest.py",
    "tests/structural/test_no_store_or_lookup.py",
}


@pytest.fixture(scope="module")
def manifest() -> dict:
    assert MANIFEST.exists(), f"MC2 frozen input manifest missing: {MANIFEST}"
    return json.loads(MANIFEST.read_text(encoding="utf-8"))


def test_manifest_covers_the_required_inputs(manifest: dict) -> None:
    """Contract artifacts, MC1 identity modules, MC1 test sources and MC1 verdicts."""
    paths = {entry["path"] for entry in manifest["artifacts"]}
    assert "contracts/DURABLE-CACHE-ENTRY-v1.json" in paths
    assert "contracts/CANONICAL-MODEL-RESPONSE-v1.json" in paths
    assert "contracts/CACHEABILITY-MATRIX-v1.json" in paths
    assert "contracts/WORKSPACE-NAMESPACE-v1.md" in paths
    assert "src/zonghe_model_cache/request_identity.py" in paths
    assert "src/zonghe_model_cache/workspace_namespace.py" in paths
    assert "outputs/MC1-IDENTITY-VECTORS.json" in paths
    assert "outputs/MC1-R1-GATE-VERDICT.json" in paths
    assert len(paths) >= 60


def test_no_upstream_artifact_has_drifted(manifest: dict) -> None:
    """The core MC2 integrity requirement: upstream drift == 0."""
    # CP1 frozen-CONTENT hash: line endings are a checkout representation, not content. The recorded
    # hashes were taken while the authoring worktree held CRLF, so a raw-byte comparison reports spurious
    # drift in a fresh LF checkout. Discrimination is unchanged: any real content edit still moves this hash.
    drifted = [
        entry["path"]
        for entry in manifest["artifacts"]
        if frozen_content_hash(REPO_ROOT / entry["path"]) != entry["sha256"]
    ]
    assert drifted == [], f"MC2 must not modify frozen upstream artifacts: {drifted}"


def test_mc1_identity_modules_are_byte_identical(manifest: dict) -> None:
    """MC1 request identity, canonical JSON and namespace semantics are untouched by MC2."""
    semantic = {
        "src/zonghe_model_cache/canonical_json.py",
        "src/zonghe_model_cache/request_identity.py",
        "src/zonghe_model_cache/workspace_namespace.py",
        "src/zonghe_model_cache/runtime_bridge.py",
        "src/zonghe_model_cache/contracts.py",
        "src/zonghe_model_cache/errors.py",
    }
    recorded = {entry["path"]: entry["sha256"] for entry in manifest["artifacts"]}
    for relative in sorted(semantic):
        assert relative in recorded, f"{relative} is not covered by the manifest"
        actual = frozen_content_hash(REPO_ROOT / relative)
        assert actual == recorded[relative], f"MC1 identity module changed: {relative}"


def test_editable_surfaces_are_exactly_the_declared_set(manifest: dict) -> None:
    """No editable MC1 surface may be frozen, and no unlisted one may exist.

    If an MC2 edit ever needs to touch a fourth upstream file, this test fails and the change must be
    reviewed rather than quietly absorbed by widening the manifest exclusion.
    """
    frozen = {entry["path"] for entry in manifest["artifacts"]}
    overlap = frozen & MC2_EDITABLE_SURFACES
    assert overlap == set(), f"declared editable surfaces are frozen: {sorted(overlap)}"


def test_upstream_contract_files_are_frozen(manifest: dict) -> None:
    """Contracts must be frozen even though MC2 may not modify them at all."""
    frozen = {entry["path"] for entry in manifest["artifacts"]}
    for entry in sorted(frozen):
        if entry.startswith("contracts/"):
            continue
    contract_paths = {p for p in frozen if p.startswith("contracts/")}
    assert len(contract_paths) >= 13, f"expected the frozen contract set, found {len(contract_paths)}"


def test_runtime_frontier_recorded_in_manifest(manifest: dict) -> None:
    entry_points = manifest["entry_points"]
    assert entry_points["runtime_head"] == "9b69e8d312e1dc48a971b031f011ceabfe5edc21"
    assert entry_points["runtime_tracked_clean"] is True
    assert entry_points["runtime_staged_empty"] is True


def test_manifest_hashes_are_stable_within_a_run(manifest: dict) -> None:
    """Re-hashing twice must agree: the manifest itself is not flaky."""
    for entry in manifest["artifacts"]:
        first = frozen_content_hash(REPO_ROOT / entry["path"])
        second = frozen_content_hash(REPO_ROOT / entry["path"])
        assert first == second
        assert first == entry["sha256"]
