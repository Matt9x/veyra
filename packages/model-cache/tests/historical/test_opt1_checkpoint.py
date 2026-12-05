"""OPT1 checkpoint controls -- semantic-preserving optimization scope and provenance.

OPT1 sits between CP1 and MC5. It made the accepted MC0-MC4 stack faster and smaller WITHOUT
changing any semantic: the same frozen contracts, the same digests, the same identity vectors,
the same lookup vocabulary, the same durability guarantees. These controls prove the SCOPE and
PROVENANCE of that change:

* the OPT1 manifest is the new MC5 binding and matches the current tree exactly;
* coverage is not reduced: every CP1 path is still listed;
* every changed path carries its previous CP1 hash in-file, and that previous value is exactly
  what the untouched CP1 manifest recorded -- so the change is auditable, never silently absorbed;
* the CP1 manifest itself is byte-pinned: history is not rewritten;
* the MC2 frozen-input manifest's rebaselined entries trace back to the same CP1 values.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "tools"))

from build_cp1_manifest import find_absolute_path_leaks  # noqa: E402
from cp1_hash_modes import content_hash  # noqa: E402

OPT1_MANIFEST = REPO_ROOT / "outputs" / "PRE-MC5-OPT1-MANIFEST.json"
CP1_MANIFEST = REPO_ROOT / "outputs" / "PRE-MC5-CP1-MANIFEST.json"
MC2_MANIFEST = REPO_ROOT / "outputs" / "MC2-FROZEN-INPUT-MANIFEST.json"


@pytest.fixture(scope="module")
def opt1() -> dict:
    assert OPT1_MANIFEST.exists(), "OPT1 manifest missing"
    return json.loads(OPT1_MANIFEST.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def cp1() -> dict:
    assert CP1_MANIFEST.exists(), "CP1 manifest missing"
    return json.loads(CP1_MANIFEST.read_text(encoding="utf-8"))


def _all_entries(manifest: dict) -> list[dict]:
    return manifest["semantic_frozen_baseline"] + manifest["qualification_evidence_baseline"]


def _changed_entries(manifest: dict) -> dict[str, dict]:
    return {e["path"]: e for e in _all_entries(manifest) if "sha256_previous_cp1" in e}


# -----------------------------------------------------------------------------------
# The new binding: OPT1 manifest <-> current tree
# -----------------------------------------------------------------------------------


def test_every_opt1_entry_matches_the_current_tree(opt1: dict) -> None:
    """The emitted OPT1 manifest must be internally consistent right now."""
    mismatched = [
        entry["path"]
        for entry in _all_entries(opt1)
        if content_hash((REPO_ROOT / entry["path"]).read_bytes(), entry["hash_mode"]) != entry["sha256"]
    ]
    assert mismatched == [], "OPT1 manifest does not match the tree: " + repr(mismatched)


def test_opt1_manifest_has_zero_absolute_path_leaks(opt1: dict) -> None:
    """The CP1 portability contract carries over: every scalar is scanned, not just path fields."""
    leaks = find_absolute_path_leaks(opt1)
    assert leaks == [], "absolute/host paths leaked into the OPT1 manifest: " + json.dumps(leaks[:5], indent=2)
    assert opt1.get("absolute_path_leaks") == []


def test_opt1_declares_a_semantic_preserving_change_class(opt1: dict) -> None:
    assert opt1["change_class"] == "SEMANTIC_PRESERVING_OPTIMIZATION"
    assert opt1["supersedes"] == "outputs/PRE-MC5-CP1-MANIFEST.json"


# -----------------------------------------------------------------------------------
# Coverage and provenance against the untouched CP1 artifact
# -----------------------------------------------------------------------------------


def test_opt1_covers_every_cp1_path_with_no_semantic_delta(opt1: dict, cp1: dict) -> None:
    """Coverage is not reduced: every CP1 path is still listed, and the semantic baseline is stable."""
    opt1_paths = {e["path"] for e in _all_entries(opt1)}
    cp1_paths = {e["path"] for e in _all_entries(cp1)}
    assert cp1_paths - opt1_paths == set(), "OPT1 dropped CP1 coverage: " + repr(sorted(cp1_paths - opt1_paths))
    delta = opt1["semantic_baseline_delta"]
    assert delta["added"] == [] and delta["removed"] == [], "semantic baseline changed"


def test_superseded_entries_carry_their_exact_cp1_hash(opt1: dict, cp1: dict) -> None:
    """Every changed path's previous hash is EXACTLY what CP1 recorded, and the content really moved."""
    cp1_hashes = {e["path"]: e["sha256"] for e in _all_entries(cp1)}
    for path, entry in _changed_entries(opt1).items():
        assert path in cp1_hashes, "changed path was not frozen by CP1: " + path
        assert entry["sha256_previous_cp1"] == cp1_hashes[path], (
            "previous-value provenance broken for " + path
        )
        assert entry["sha256_previous_cp1"] != entry["sha256"], (
            "declared change did not actually move the content: " + path
        )
        assert entry.get("opt1_justification"), "no stated justification: " + path


def test_changed_set_is_exactly_the_declared_opt1_scope(opt1: dict) -> None:
    """Set equality, not a subset test: nothing moved outside the declared scope, nothing declared is stale."""
    assert set(opt1["changed_paths"]) == set(_changed_entries(opt1))


def test_cp1_manifest_is_pinned_unchanged(opt1: dict) -> None:
    """History is not rewritten: the CP1 artifact still hashes to the value OPT1 recorded for it."""
    assert content_hash(CP1_MANIFEST.read_bytes(), "TEXT_LF_CANONICAL") == opt1["cp1_manifest_sha256"]


# -----------------------------------------------------------------------------------
# MC2 manifest rebaseline provenance
# -----------------------------------------------------------------------------------


def test_mc2_rebaselined_entries_trace_back_to_cp1(opt1: dict, cp1: dict) -> None:
    """The MC2 manifest's in-place rebaseline must preserve the CP1-era hash per moved entry."""
    cp1_hashes = {e["path"]: e["sha256"] for e in _all_entries(cp1)}
    mc2 = json.loads(MC2_MANIFEST.read_text(encoding="utf-8"))
    moved = [e for e in mc2["artifacts"] if "sha256_before_opt1" in e]
    assert moved, "expected the OPT1 rebaseline to be visible in the MC2 manifest"
    for entry in moved:
        assert entry["path"] in opt1["changed_paths"], (
            "MC2 manifest moved outside the declared OPT1 scope: " + entry["path"]
        )
        assert entry["sha256_before_opt1"] == cp1_hashes[entry["path"]], (
            "MC2 previous-value provenance broken for " + entry["path"]
        )
        assert entry.get("opt1_justification"), "no stated justification: " + entry["path"]
