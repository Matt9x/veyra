"""Layer 3 (R2) -- workspace namespace tests: LEXICAL path identity.

These were rewritten for the R2 ruling. The R1 suite asserted *merging* behaviour that the owner
rejected (NFC collapse); those assertions are gone and the inverse properties are asserted instead.

Evidence levels follow MC1 section 8:

* **A** -- a real filesystem symlink/junction test, run only where the host permits link creation.
  This host refuses it (WinError 1314, no Developer Mode), so that test SKIPS honestly.
* **B** -- lexical-path unit tests, independent of symlink creation. Always run.
* **C** -- structural proof that the identity path never calls a target-resolving API, in
  `tests/structural/test_namespace_no_target_resolution.py`. Always runs.

B and C are mandatory; A is opportunistic and never forced.
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path

import pytest

from zonghe_model_cache import (
    InvalidWorkspaceNamespaceInput,
    NAMESPACE_PATTERN,
    canonical_workspace_identity_bytes,
    canonical_workspace_path,
    is_valid_namespace,
    workspace_namespace,
)


# -- shape and frozen width (R1-E, unchanged by R2) -------------------------------------


def test_namespace_shape(synthetic_workspace: Path) -> None:
    namespace = workspace_namespace(synthetic_workspace)
    assert NAMESPACE_PATTERN.match(namespace)
    assert namespace.startswith("ws-")
    assert len(namespace) == 3 + 32, "R1-E: 32 hex chars = 16 bytes = 128 bits, never 16 chars"


def test_namespace_never_16_hex_chars(synthetic_workspace: Path) -> None:
    assert len(workspace_namespace(synthetic_workspace)[3:]) != 16


def test_namespace_never_contains_raw_path(synthetic_workspace: Path) -> None:
    namespace = workspace_namespace(synthetic_workspace)
    assert str(synthetic_workspace) not in namespace
    assert "Users" not in namespace


def test_namespace_is_exactly_the_frozen_recipe(synthetic_workspace: Path) -> None:
    """Recompute the R2 algorithm independently, from the contract text.

    Note the deliberate absence of any Unicode normalization: R1 had
    unicodedata.normalize("NFC", ...) at this point, and that call is exactly what the owner
    rejected.
    """
    canonical = canonical_workspace_path(synthetic_workspace)
    expected = "ws-" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:32]
    assert workspace_namespace(synthetic_workspace) == expected


def test_identity_bytes_are_plain_utf8(synthetic_workspace: Path) -> None:
    payload = canonical_workspace_identity_bytes(synthetic_workspace)
    assert payload == canonical_workspace_path(synthetic_workspace).encode("utf-8")


# -- section 6 SAME-path equivalences (frozen list; do not broaden) ---------------------


def test_trailing_separator_is_equivalent(synthetic_workspace: Path) -> None:
    assert workspace_namespace(str(synthetic_workspace) + "\\") == workspace_namespace(
        synthetic_workspace
    )


def test_forward_slash_variant_is_equivalent(synthetic_workspace: Path) -> None:
    forward = str(synthetic_workspace).replace("\\", "/")
    assert workspace_namespace(forward) == workspace_namespace(synthetic_workspace)


def test_dot_component_is_equivalent(synthetic_workspace: Path) -> None:
    assert workspace_namespace(os.sep.join((str(synthetic_workspace), "."))) == workspace_namespace(
        synthetic_workspace
    )


def test_inner_parent_component_resolves_lexically(synthetic_workspace: Path) -> None:
    """`child/..` collapses textually, with no filesystem lookup at all.

    The child directory deliberately does not exist: a lexical collapse succeeds anyway, which is
    itself evidence that no filesystem resolution is taking place.
    """
    lexical = os.sep.join((str(synthetic_workspace), "definitely-not-real", ".."))
    assert workspace_namespace(lexical) == workspace_namespace(synthetic_workspace)


def test_drive_letter_case_is_equivalent(synthetic_workspace: Path) -> None:
    """Section 17: drive-letter case normalization remains intentional."""
    text = str(synthetic_workspace)
    if len(text) >= 2 and text[1] == ":":
        flipped = text[0].lower() + text[1:]
        assert workspace_namespace(flipped) == workspace_namespace(synthetic_workspace)
        assert workspace_namespace(text[0].upper() + text[1:]) == workspace_namespace(
            synthetic_workspace
        )


def test_relative_input_matches_absolute(synthetic_workspace: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(synthetic_workspace)
    assert workspace_namespace(".") == workspace_namespace(synthetic_workspace)


def test_lexical_collapse_never_touches_the_filesystem(synthetic_workspace: Path) -> None:
    """A nonexistent path still canonicalizes, proving no resolution occurs.

    Under R1 (Path.resolve) on-disk existence could matter; under R2 the collapse is purely textual.
    If this ever starts raising, a filesystem call has crept back into the identity path.
    """
    ghost = synthetic_workspace / "a" / "b" / ".." / "c"
    assert workspace_namespace(ghost) == workspace_namespace(synthetic_workspace / "a" / "c")


# -- section 7 DISTINCT paths must remain DISTINCT --------------------------------------


def test_different_paths_give_different_namespaces(tmp_path: Path) -> None:
    one = tmp_path / "one"
    two = tmp_path / "two"
    one.mkdir()
    two.mkdir()
    assert workspace_namespace(one) != workspace_namespace(two)


def test_sibling_prefix_paths_differ(tmp_path: Path) -> None:
    a = tmp_path / "ws-a"
    ab = tmp_path / "ws-ab"
    a.mkdir()
    ab.mkdir()
    assert workspace_namespace(a) != workspace_namespace(ab)


def test_copy_of_a_workspace_at_another_path_differs(tmp_path: Path) -> None:
    """Contents equality is deliberately not exploited."""
    original = tmp_path / "original"
    copy = tmp_path / "copy"
    original.mkdir()
    copy.mkdir()
    (original / "same.txt").write_text("identical content", encoding="utf-8")
    (copy / "same.txt").write_text("identical content", encoding="utf-8")
    assert workspace_namespace(original) != workspace_namespace(copy)


def test_non_drive_component_case_differs(tmp_path: Path) -> None:
    """Section 18: component case is NOT folded. Different namespace, intentionally.

    On a case-insensitive filesystem both spellings reach the same directory. V1 still gives them
    different namespaces: the frozen preference is false MISS over cross-workspace false HIT.
    """
    lower = tmp_path / "workspace"
    lower.mkdir()
    upper = tmp_path / "WORKSPACE"
    assert workspace_namespace(lower) != workspace_namespace(upper)


def test_a_renamed_path_is_a_new_namespace(tmp_path: Path) -> None:
    before = tmp_path / "before"
    before.mkdir()
    ns_before = workspace_namespace(before)
    after = tmp_path / "after"
    before.rename(after)
    assert workspace_namespace(after) != ns_before


# -- section 10 Unicode adversarial matrix ----------------------------------------------


def test_mc1_r1_n1_nfc_and_nfd_directories_do_not_collapse(tmp_path: Path) -> None:
    """**THE DECISIVE REGRESSION TEST.**

    The owner rejected MC1 candidate 1 because these two directories, distinct on disk, produced one
    namespace. R1 applied unicodedata.normalize("NFC", ...) here; R2 does not.
    """
    nfc = tmp_path / "caf\u00e9"
    nfd = tmp_path / "cafe\u0301"
    nfc.mkdir()
    nfd.mkdir()

    # Precondition: two genuinely distinct filesystem paths.
    assert str(nfc) != str(nfd)
    assert os.path.exists(nfc) and os.path.exists(nfd)

    ns_nfc = workspace_namespace(nfc)
    ns_nfd = workspace_namespace(nfd)
    assert ns_nfc != ns_nfd, (
        "R2 violation: two distinct logical workspace roots collapsed to one namespace "
        "(this is the defect that rejected MC1 candidate 1)"
    )
    assert canonical_workspace_identity_bytes(nfc) != canonical_workspace_identity_bytes(nfd)


@pytest.mark.parametrize(
    "left,right,label",
    [
        ("caf\u00e9", "cafe\u0301", "NFC vs NFD"),
        ("a\u0301b", "a\u0301c", "differing combining marks"),
        # NOTE: a trailing space is deliberately NOT in this list. Windows forbids a trailing space
        # in a filename component, and `ntpath.normpath` strips it, so those two spellings cannot be
        # distinct directories on this host. Section 10 says not to invent unsupported Windows names
        # to satisfy the matrix; the host-dependent behaviour is asserted separately below.
        ("\u4e2d\u6587", "\u65e5\u672c", "Chinese vs Japanese"),
        ("\U0001f600", "\U0001f601", "emoji variants"),
        ("caf\u00e9", "cafe", "composed vs plain"),
        ("na\u00efve", "naive", "diaeresis vs plain"),
        ("\u00e9", "e\u0301", "single composed vs decomposed"),
        ("\u4e2d\u6587", "\u4e2d\u6587", "identical control (must match)"),
    ],
)
def test_unicode_names_stay_distinct(tmp_path: Path, left: str, right: str, label: str) -> None:
    """Each distinct Unicode name must keep a distinct identity.

    Compared on synthetic paths so no unsupported Windows filename is ever created; the assertion is
    about identity BYTES, which is where the R1 defect lived. The identical pair is a control proving
    this test does not simply assert that everything differs.
    """
    base = "C:/ws/matrix"
    left_bytes = canonical_workspace_identity_bytes(f"{base}/{left}")
    right_bytes = canonical_workspace_identity_bytes(f"{base}/{right}")
    if left == right:
        assert left_bytes == right_bytes, f"{label}: identical names must share identity"
    else:
        assert left_bytes != right_bytes, f"{label}: distinct names collapsed to one identity"


def test_trailing_space_component_follows_host_semantics() -> None:
    """A trailing space in a component is host-defined, and is asserted as such.

    On Windows a filename component may not end with a space, and `ntpath.normpath` strips it, so
    `"x"` and `"x "` are the SAME lexical path. On POSIX a trailing space is legal and is preserved,
    so they are DIFFERENT. Asserting one behaviour globally would be wrong on one of the hosts.

    This is the honest handling for an equivalence the frozen list neither grants nor forbids: the
    contract already forbids inventing unsupported Windows names to make a matrix green.
    """
    spaced = canonical_workspace_identity_bytes("C:/ws/matrix/name " if os.name == "nt" else "/ws/matrix/name ")
    plain = canonical_workspace_identity_bytes("C:/ws/matrix/name" if os.name == "nt" else "/ws/matrix/name")
    if os.name == "nt":
        assert spaced == plain, "Windows strips a trailing space component"
    else:
        assert spaced != plain, "POSIX preserves a trailing space component"


def test_non_ascii_sibling_names_differ_on_disk(tmp_path: Path) -> None:
    """Real directories with distinct non-ASCII names must get distinct namespaces."""
    first = tmp_path / "\u4e2d\u6587"
    second = tmp_path / "\u65e5\u672c"
    first.mkdir()
    second.mkdir()
    assert workspace_namespace(first) != workspace_namespace(second)


# -- evidence level A: real links where the host allows it ------------------------------


def _try_link(link: Path, target: Path) -> bool:
    try:
        link.symlink_to(target, target_is_directory=True)
        return True
    except (OSError, NotImplementedError):
        return False


def test_mc1_r1_n2_logical_link_path_differs_from_target(tmp_path: Path) -> None:
    """**Evidence level A.** A link and its target are DIFFERENT workspace identities.

    R1 resolved the target so both shared a namespace; R2 does not resolve, so the
    operator-selected logical path is the identity.

    This host refuses link creation without Developer Mode, so the test skips honestly rather than
    requiring a privilege change merely to go green (MC1 section 8). Levels B and C still cover the
    property on such a host.
    """
    real = tmp_path / "workspace-real"
    real.mkdir()
    link_a = tmp_path / "workspace-link-a"
    link_b = tmp_path / "workspace-link-b"
    if not _try_link(link_a, real):
        pytest.skip("host cannot create a directory symlink without elevated privilege (WinError 1314)")
    _try_link(link_b, real)

    ns_real = workspace_namespace(real)
    ns_a = workspace_namespace(link_a)
    ns_b = workspace_namespace(link_b)
    assert ns_real != ns_a, "logical link path collapsed onto its resolved target"
    assert ns_a != ns_b, "two distinct logical link paths collapsed onto one namespace"


# -- rejection paths --------------------------------------------------------------------


@pytest.mark.parametrize("bad", ["", "   ", None])
def test_red_empty_or_missing_root(bad: object) -> None:
    with pytest.raises(InvalidWorkspaceNamespaceInput):
        workspace_namespace(bad)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "value,expected",
    [
        ("ws-" + "a" * 32, True),
        ("ws-" + "a" * 16, False),
        ("ws-" + "A" * 32, False),
        ("ws-" + "a" * 31, False),
        ("ws-" + "a" * 33, False),
        ("C:/ws/x", False),
        ("", False),
        (123, False),
        (None, False),
    ],
)
def test_is_valid_namespace(value: object, expected: bool) -> None:
    assert is_valid_namespace(value) is expected


def test_root_forms_are_preserved() -> None:
    """Step 6 keeps a filesystem root from being stripped to nothing.

    Note the measured Windows distinction: `C:\\` is the drive ROOT, while bare `C:` is
    **drive-relative** and is resolved against that drive's current directory. That is standard
    Windows semantics rather than a property of this algorithm, and it is asserted explicitly so the
    behaviour is recorded rather than assumed.
    """
    if os.name == "nt":
        current_drive = Path.cwd().drive.upper()
        assert canonical_workspace_path(f"{current_drive}\\") == f"{current_drive}/"
        # Drive-relative: `<drive>:` anchors to the CWD on that drive and becomes a full absolute path,
        # so it is NOT the drive root and must differ from it.
        drive_relative = canonical_workspace_path(current_drive)
        assert drive_relative.startswith(f"{current_drive}/")
        assert drive_relative != f"{current_drive}/"
        assert not drive_relative.endswith("/")
    # On Windows `/` means "the root of the current drive", so it resolves to a drive root;
    # on POSIX it is the filesystem root. Both keep the root representation intact (step 6).
    if os.name == "nt":
        assert canonical_workspace_path("/") == f"{Path.cwd().drive.upper()}/"
    else:
        assert canonical_workspace_path("/") == "/"


def test_dotdot_escaping_the_root_is_a_different_path(tmp_path: Path) -> None:
    """A `..` that lexically escapes yields the parent, so a different namespace."""
    child = tmp_path / "child"
    child.mkdir()
    escaping = os.sep.join((str(child), ".", ".."))
    assert workspace_namespace(escaping) == workspace_namespace(tmp_path)
    assert workspace_namespace(escaping) != workspace_namespace(child)