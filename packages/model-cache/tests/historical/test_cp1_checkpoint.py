"""CP1 checkpoint controls -- path portability and EOL hash discrimination."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "tools"))

from build_cp1_manifest import find_absolute_path_leaks, path_leaks  # noqa: E402
from cp1_hash_modes import (  # noqa: E402
    RAW_BYTES,
    TEXT_LF_CANONICAL,
    content_hash,
    normalize_line_endings_lf,
)

MANIFEST = REPO_ROOT / "outputs" / "PRE-MC5-CP1-MANIFEST.json"


@pytest.fixture(scope="module")
def manifest() -> dict:
    assert MANIFEST.exists(), "CP1 manifest missing"
    return json.loads(MANIFEST.read_text(encoding="utf-8"))


# -----------------------------------------------------------------------------------
# Section F/O -- absolute path rejection
# -----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad",
    [
        "C:/Users/someone/file.py",
        "D:\\projects\\file.py",
        "\\\\server\\share\\file.py",
        "/home/someone/file.py",
        "/Users/someone/file.py",
        "C:\\Users\\someone\\Documents\\Codex\\x.py",
        "~/file.py",
        "file:///C:/x.py",
        "",
        "a\\b.py",
    ],
)
def test_absolute_and_nonportable_paths_are_rejected(bad) -> None:
    """Section F: the validator must reject every non-portable form, not just the current username."""
    assert path_leaks(bad), "validator accepted a non-portable path: " + repr(bad)


@pytest.mark.parametrize(
    "good",
    ["src/x.py", "contracts/A-v1.json", "outputs/MC4-GATE-VERDICT.json", "docs/MC0-INVARIANTS.md",
     "pyproject.toml"],
)
def test_portable_relative_paths_are_accepted(good) -> None:
    assert path_leaks(good) == [], "validator rejected a portable path: " + repr(good)


def test_emitted_manifest_has_zero_absolute_paths(manifest: dict) -> None:
    """Section F: ABSOLUTE_PATHS_IN_CP1_MANIFEST = 0, scanning EVERY scalar (section O)."""
    leaks = find_absolute_path_leaks(manifest)
    assert leaks == [], "absolute/host paths leaked into the manifest: " + json.dumps(leaks[:5], indent=2)
    assert manifest.get("absolute_path_leaks") == []


def test_leak_scanner_detects_a_planted_absolute_path() -> None:
    """Section O: plant an absolute path in a NON-path field; the scanner must still RED."""
    clean = {"artifact": "X", "semantic_frozen_baseline": [{"path": "src/a.py", "sha256": "0" * 64}]}
    assert find_absolute_path_leaks(clean) == []

    planted = {
        "artifact": "X",
        "semantic_frozen_baseline": [
            {"path": "src/a.py", "sha256": "0" * 64, "semantic_owner_phase": "C:/Users/someone/x"}
        ],
    }
    leaks = find_absolute_path_leaks(planted)
    assert leaks, "a planted absolute path in a metadata field was NOT detected"


def test_leak_scanner_catches_host_fragments_anywhere() -> None:
    """A host path can leak through prose too; prose is scanned for host fragments."""
    planted = {"note": "see C:\\Users\\someone\\Documents\\Codex for details"}
    assert find_absolute_path_leaks(planted), "host fragment in prose was not detected"


# -----------------------------------------------------------------------------------
# Section P/J -- EOL hash discrimination
# -----------------------------------------------------------------------------------


def test_eol_only_change_does_not_move_the_content_hash() -> None:
    """Section P: LF and CRLF are the SAME frozen content."""
    lf = b"alpha\nbeta\ngamma\n"
    crlf = b"alpha\r\nbeta\r\ngamma\r\n"
    assert content_hash(lf, TEXT_LF_CANONICAL) == content_hash(crlf, TEXT_LF_CANONICAL)


def test_lone_cr_normalizes_to_lf() -> None:
    assert normalize_line_endings_lf(b"a\rb\r") == b"a\nb\n"
    assert content_hash(b"a\rb\n", TEXT_LF_CANONICAL) == content_hash(b"a\nb\n", TEXT_LF_CANONICAL)


def test_one_ordinary_character_change_moves_the_hash() -> None:
    """A hash test that accepts arbitrary content differences is invalid."""
    a = b"alpha\nbeta\ngamma\n"
    b = b"alpha\nbeta\ndelta\n"
    assert content_hash(a, TEXT_LF_CANONICAL) != content_hash(b, TEXT_LF_CANONICAL)


def test_trailing_space_and_tab_differences_are_not_ignored() -> None:
    """Only line endings are ignored: whitespace changes must still move the hash."""
    base = b"a\nb\n"
    assert content_hash(base, TEXT_LF_CANONICAL) != content_hash(b"a \nb\n", TEXT_LF_CANONICAL)
    assert content_hash(base, TEXT_LF_CANONICAL) != content_hash(b"a\n\tb\n", TEXT_LF_CANONICAL)
    assert content_hash(base, TEXT_LF_CANONICAL) != content_hash(b"a\nb\n\n", TEXT_LF_CANONICAL)


def test_raw_bytes_mode_stays_byte_exact() -> None:
    lf = b"a\nb\n"
    crlf = b"a\r\nb\r\n"
    assert content_hash(lf, RAW_BYTES) != content_hash(crlf, RAW_BYTES)
    assert content_hash(lf, RAW_BYTES) == content_hash(lf, RAW_BYTES)


def test_unknown_hash_mode_raises_no_silent_fallback() -> None:
    with pytest.raises(ValueError):
        content_hash(b"x", "SOMETHING_ELSE")


# -----------------------------------------------------------------------------------
# Section I/N -- manifest structure and baseline completeness
# -----------------------------------------------------------------------------------


def test_every_entry_declares_a_known_hash_mode(manifest: dict) -> None:
    from cp1_hash_modes import HASH_MODES

    for entry in manifest["semantic_frozen_baseline"] + manifest["qualification_evidence_baseline"]:
        assert entry["hash_mode"] in HASH_MODES, entry["path"]
        assert entry.get("hash_mode_justification"), "no stated justification: " + entry["path"]


def test_semantic_baseline_covers_all_product_semantics(manifest: dict) -> None:
    paths = {e["path"] for e in manifest["semantic_frozen_baseline"]}
    for required in (
        "src/zonghe_model_cache/request_identity.py",
        "src/zonghe_model_cache/store.py",
        "src/zonghe_model_cache/flight.py",
        "src/zonghe_model_cache/flight_identity.py",
        "src/zonghe_model_cache/telemetry/aggregator.py",
        "src/zonghe_model_cache/telemetry/events.py",
        "src/zonghe_model_cache/composition/__init__.py",
        "src/zonghe_model_cache/__init__.py",
        "pyproject.toml",
    ):
        assert required in paths, "semantic baseline missing " + required
    contracts = {x for x in paths if x.startswith("contracts/")}
    assert len(contracts) >= 13


def test_manifest_entries_match_their_recorded_hash_outside_the_declared_opt1_scope(manifest: dict) -> None:
    """The emitted manifest must stay internally consistent, historically scoped.

    CP1 is historical evidence superseded for MC5 binding by OPT1 (a semantic-preserving
    optimization). The control therefore keeps FULL discrimination in both directions:

    * every path OPT1 did NOT declare as changed must still match its CP1 hash -- nothing may
      have moved since CP1 outside the declared, justified OPT1 scope;
    * a path OPT1 declared as changed must match the OPT1 manifest's superseding hash and
      nothing else -- absorbing an arbitrary edit would be exactly the quiet widening CP1
      existed to prevent.
    """
    opt1 = json.loads((REPO_ROOT / "outputs" / "PRE-MC5-OPT1-MANIFEST.json").read_text(encoding="utf-8"))
    opt1_hashes = {
        entry["path"]: entry["sha256"]
        for entry in opt1["semantic_frozen_baseline"] + opt1["qualification_evidence_baseline"]
    }
    superseded = set(opt1["changed_paths"])
    for entry in manifest["semantic_frozen_baseline"] + manifest["qualification_evidence_baseline"]:
        actual = content_hash((REPO_ROOT / entry["path"]).read_bytes(), entry["hash_mode"])
        if entry["path"] in superseded:
            assert actual == opt1_hashes[entry["path"]], (
                "OPT1-superseded path matches neither its CP1 nor its OPT1 hash: " + entry["path"]
            )
        else:
            assert actual == entry["sha256"], "hash mismatch for " + entry["path"]


def test_historical_cp0_manifest_is_preserved(manifest: dict) -> None:
    """Section E/U: CP0 stays historical evidence, listed in the CP1 evidence baseline."""
    paths = {e["path"] for e in manifest["qualification_evidence_baseline"]}
    assert "outputs/PRE-MC5-CP0-MANIFEST.json" in paths


def test_cp1_manifest_declares_it_supersedes_cp0(manifest: dict) -> None:
    assert manifest["supersedes"] == "outputs/PRE-MC5-CP0-MANIFEST.json"
    assert manifest["checkpoint_phase"] == "PRE-MC5-CP1"
