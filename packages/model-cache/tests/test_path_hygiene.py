"""Path portability and EOL hash discrimination unit controls (extracted from CP1)."""

from __future__ import annotations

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


@pytest.mark.parametrize(
    "bad",
    [
        "C:/Users/someone/file.py",
        "D:\\projects\\file.py",
        "\\\\server\\share\\file.py",
        "/home/someone/file.py",
        "/Users/someone/file.py",
        "C:\\Users\\someone\\workspace\\x.py",
        "~/file.py",
        "file:///C:/x.py",
        "",
        "a\\b.py",
    ],
)
def test_absolute_and_nonportable_paths_are_rejected(bad) -> None:
    """Validator must reject every non-portable form, not just one user pattern."""
    assert path_leaks(bad), "validator accepted a non-portable path: " + repr(bad)


@pytest.mark.parametrize(
    "good",
    [
        "src/x.py",
        "contracts/A-v1.json",
        "outputs/MC4-GATE-VERDICT.json",
        "docs/MC0-INVARIANTS.md",
        "pyproject.toml",
    ],
)
def test_portable_relative_paths_are_accepted(good) -> None:
    assert path_leaks(good) == [], "validator rejected a portable path: " + repr(good)


def test_leak_scanner_detects_a_planted_absolute_path() -> None:
    """Plant an absolute path in a non-path field; the scanner must detect it."""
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
    planted = {"note": "see C:\\Users\\someone\\workspace for details"}
    assert find_absolute_path_leaks(planted), "host fragment in prose was not detected"


def test_eol_only_change_does_not_move_the_content_hash() -> None:
    """LF and CRLF normalize to the same frozen text content."""
    lf = b"alpha\nbeta\ngamma\n"
    crlf = b"alpha\r\nbeta\r\ngamma\r\n"
    assert content_hash(lf, TEXT_LF_CANONICAL) == content_hash(crlf, TEXT_LF_CANONICAL)


def test_lone_cr_normalizes_to_lf() -> None:
    assert normalize_line_endings_lf(b"a\rb\r") == b"a\nb\n"
    assert content_hash(b"a\rb\n", TEXT_LF_CANONICAL) == content_hash(b"a\nb\n", TEXT_LF_CANONICAL)


def test_one_ordinary_character_change_moves_the_hash() -> None:
    a = b"alpha\nbeta\ngamma\n"
    b = b"alpha\nbeta\ndelta\n"
    assert content_hash(a, TEXT_LF_CANONICAL) != content_hash(b, TEXT_LF_CANONICAL)


def test_trailing_space_and_tab_differences_are_not_ignored() -> None:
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
