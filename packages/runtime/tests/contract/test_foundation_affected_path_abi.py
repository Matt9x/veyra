"""Foundation -- the settlement ABI can name a file inside a directory.

A real user task almost always edits `src/<pkg>/<module>.py`, not `answer.txt` at the workspace
root. Before this control the `SettleEffectRequest.affected_paths` field reused the generic
`Opaque` constraint, whose pattern forbids `/` -- so the Runtime could dispatch a real
`apply_patch` on `src/ledger/money.py`, the file really changed, and then the settlement could
not even be CONSTRUCTED. Measured on the real entry path (Milestone B, 2026-10-20):

    pydantic_core ValidationError: affected_paths.0
      String should match pattern "^[A-Za-z0-9._:\\-]+$"
    -> CORE_SETTLEMENT_UNKNOWN_REQUIRES_REVIEW -> run BLOCKED

The fix is NOT "loosen validation": Core's own settlement seam normalizes each reported path with
`posixpath.normpath` and refuses backslashes, drive letters, a leading slash and traversal
(`veritas/settlement_seam.py:_portable_relative_path`). `AffectedPath` is exactly that set --
a workspace-relative POSIX path -- so the ABI refuses the same shapes Core would refuse, at the
point where they are written instead of halfway through a run.
"""
from __future__ import annotations

import pytest

from zonghe_runtime.abi.hypercalls import SettleEffectRequest

FIXED = dict(invocation_id="inv-1", tool="apply_patch", effect_class="RECONCILABLE_WRITE",
             args_digest="args", binding_digest="binding", outcome="SUCCEEDED")


def test_a_nested_workspace_relative_path_is_accepted():
    """The ordinary shape a real code edit produces: a path inside a directory."""
    request = SettleEffectRequest(**FIXED, affected_paths=("src/ledger/money.py",))
    assert request.affected_paths == ("src/ledger/money.py",)


def test_a_deeply_nested_path_is_accepted():
    request = SettleEffectRequest(**FIXED, affected_paths=("a/b/c/d/e.py",))
    assert request.affected_paths == ("a/b/c/d/e.py",)


def test_an_empty_affected_paths_tuple_is_still_allowed():
    """Reads settle with no affected path at all; the field is not required."""
    request = SettleEffectRequest(**{**FIXED, "effect_class": "PURE_READ"})
    assert request.affected_paths == ()


@pytest.mark.parametrize("bad", [
    "/absolute/path.py",        # absolute: not a statement about Core's workspace
    "C:\\temp\\x.py",        # drive letter
    "C:/temp/x.py",             # drive letter, POSIX spelling
    "a\\b.py",                  # backslash: not portable
    "../escape.py",             # traversal out of the workspace
    "a/../../escape.py",        # traversal in the middle
    "a/../b.py",                # normalizes outside its own prefix -- refused as non-canonical? no: it
                                # normalizes INSIDE the workspace, so it is accepted by Core; see below
])
def test_paths_core_would_refuse_are_refused_at_the_abi(bad):
    if bad == "a/../b.py":
        # Core normalizes this to "b.py", which IS inside the workspace, so the ABI accepts it and
        # leaves the canonical form to Core. This assertion records that intentional boundary.
        request = SettleEffectRequest(**FIXED, affected_paths=(bad,))
        assert request.affected_paths == (bad,)
        return
    with pytest.raises(Exception):
        SettleEffectRequest(**FIXED, affected_paths=(bad,))


def test_an_empty_string_is_refused():
    with pytest.raises(Exception):
        SettleEffectRequest(**FIXED, affected_paths=("",))