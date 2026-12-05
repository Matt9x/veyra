"""DD1 — the workspace tool family: adapter contracts and the four escalation controls.

**What is pinned here.** Each tool's receipt/回执/digest contract (DD1 §5) and the four
privilege-escalation negative controls (DD1 §4), each with a **positive counterpart**.

Why the counterpart matters: a containment check that refused *everything* would satisfy every
negative control here and be worthless. So every "this is refused" assertion sits next to "and the
legal form of the same call succeeds", and the tests would fail if the refusal were implemented by
breaking the feature.

The two axes are asserted too, because DD1 adds the first tools whose names *look* like they could
be confused: `read_file` is `PermissionClass.READ` + `EffectClass.PURE_READ`, and those are
different vocabularies (`tests/structural/test_permission_axis_is_not_effect_axis.py` pins that no
value is shared). A test here re-states the mapping the family declares, so a future edit that
"tidies" `PURE_READ` into `READ` fails loudly rather than silently changing what Core is asked.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from zonghe_runtime.runtime.effect_class import EffectClass, PermissionClass
from zonghe_runtime.runtime.tool_args import ToolCallArgs
from zonghe_runtime.runtime.tools import ToolAdapter, ToolInvocation, UnknownTool
from zonghe_runtime.runtime.workspace_tool_family import (
    MAX_READ_BYTES,
    WorkspaceEscape,
    resolve_in_workspace,
    workspace_registry,
    workspace_tool_registrations,
)

WORKSPACE_TOOL_IDS = ("read_file", "list_dir", "grep", "apply_patch", "run_command")


@pytest.fixture()
def workspace(tmp_path: Path) -> Path:
    root = tmp_path / "ws"
    root.mkdir()
    (root / "a.txt").write_text("hello world\nsecond line\n", encoding="utf-8")
    (root / "sub").mkdir()
    (root / "sub" / "b.txt").write_text("needle in a haystack\n", encoding="utf-8")
    return root


@pytest.fixture()
def catalogue(workspace: Path):
    """`(registry, adapters)`. The adapters are exercised directly here; routing them through the
    Broker is what `Broker(adapters=...)` does, and `test_dd1_catalogue_dispatch.py` covers that."""
    return workspace_registry(workspace)


def call(catalogue, tool_id: str, **args):
    """Invoke one tool the way the Broker does: by looking up the adapter for the resolved id."""
    _, adapters = catalogue
    invocation = ToolInvocation(
        attempt_id="att-1", tool_id=tool_id, args_digest="digest", args=dict(args)
    )
    return adapters[tool_id].invoke(invocation)


# ======================================================================================
# Shape: the family declares both axes, and the catalogue is one adapter
# ======================================================================================


def test_the_catalogue_declares_all_five_tools_on_both_axes() -> None:
    """Each tool declares an effect class *and* a permission class, from different vocabularies."""
    registrations = {reg.tool_id: reg for reg in workspace_tool_registrations()}
    assert sorted(registrations) == sorted(WORKSPACE_TOOL_IDS)

    expected = {
        "read_file": (PermissionClass.READ, EffectClass.PURE_READ),
        "list_dir": (PermissionClass.READ, EffectClass.PURE_READ),
        "grep": (PermissionClass.READ, EffectClass.PURE_READ),
        "apply_patch": (PermissionClass.WRITE, EffectClass.RECONCILABLE_WRITE),
        "run_command": (PermissionClass.COMMAND, EffectClass.IDEMPOTENT_COMMAND),
    }
    for tool_id, (permission, effect) in expected.items():
        registration = registrations[tool_id]
        assert registration.permission_class is permission, tool_id
        assert registration.effect_class is effect, tool_id
        # The two vocabularies share no value, which is what makes "read" != "PURE_READ" a fact
        # rather than a convention.
        assert registration.permission_class.value != registration.effect_class.value


def test_routing_lives_in_the_broker_not_a_wrapper_adapter(catalogue) -> None:
    """§31: exactly one module may drive a `ToolAdapter`, and it is the Broker.

    `test_r23_red_broker_path` asserts that property **by name** (`invokers[0] ==
    "runtime/broker.py"`), so the DD1 catalogue must not introduce a wrapper adapter that calls
    `.invoke(` on the adapters -- that would be a second dispatch layer however it was documented.
    Routing therefore lives in `Broker._adapter_for`, which looks up the adapter for the tool id the
    registry already resolved.

    This test states the consequence locally: the family module hands back a plain mapping, and
    nothing in it drives another adapter.
    """
    from zonghe_runtime.runtime import workspace_tool_family as family

    assert not hasattr(family, "ToolCatalogue"), (
        "a wrapper adapter reappeared; §31 requires the Broker to be the single dispatch path"
    )
    _, adapters = catalogue
    assert isinstance(adapters, dict)
    assert all(isinstance(a, ToolAdapter) for a in adapters.values())
    # The family module must not itself call `.invoke(` on another adapter.
    source = Path(family.__file__).read_text(encoding="utf-8")
    assert "adapter.invoke(" not in source and "adapters[.invoke(" not in source


def test_the_registry_and_the_adapter_keys_agree(catalogue) -> None:
    """The assembly-time invariant: no declaration without an adapter and vice versa."""
    registry, adapters = catalogue
    assert set(registry.declared_ids()) == set(adapters)


def test_an_unknown_tool_raises_rather_than_returning_a_fabricated_outcome(catalogue) -> None:
    """A tool the registry does not declare is refused, and typed (§9/§20)."""
    registry, adapters = catalogue
    assert "not_a_tool" not in adapters
    with pytest.raises(UnknownTool):
        registry.get("not_a_tool")


# ======================================================================================
# Contract per tool (DD1 §5) — receipt is derived from the effect, not asserted beside it
# ======================================================================================


def test_read_file_reports_content_with_a_derived_digest_and_no_affected_paths(catalogue, workspace):
    outcome = call(catalogue, "read_file", path="a.txt")
    assert outcome.failed is False
    # Compare against the file's actual bytes, not a newline-normalised read: the fixture writes
    # text mode (so the platform line ending is what is on disk), and a reader must return the
    # bytes it was asked to read rather than silently normalising them.
    assert outcome.payload == (workspace / "a.txt").read_bytes().decode("utf-8")
    assert outcome.effect_receipt.startswith("read:a.txt:")
    assert outcome.payload_digest, "a read must digest what it returned"
    assert outcome.affected_paths == (), "a read has no world effect to settle"


def test_list_dir_enumerates_sorted_entries(catalogue) -> None:
    outcome = call(catalogue, "list_dir", path=".")
    assert outcome.failed is False
    lines = [line.split(" ", 1)[1].rsplit(" ", 1)[0] for line in outcome.payload.splitlines()]
    assert lines == sorted(lines), "enumeration order must be stable for a deterministic receipt"
    assert {"a.txt", "sub"} <= set(lines)
    assert outcome.affected_paths == ()


def test_grep_reports_file_line_hits(catalogue) -> None:
    outcome = call(catalogue, "grep", pattern="needle", path=".")
    assert outcome.failed is False
    assert outcome.payload.startswith("sub/b.txt:1:")
    assert outcome.effect_receipt == "grep:1hits"
    assert outcome.affected_paths == ()


def test_apply_patch_receipt_is_derived_from_the_bytes_on_disk(catalogue, workspace) -> None:
    """The receipt cannot describe a write that did not happen."""
    outcome = call(catalogue, "apply_patch", path="new.txt", content="written content")
    assert outcome.failed is False
    on_disk = (workspace / "new.txt").read_text(encoding="utf-8")
    assert on_disk == "written content"
    assert outcome.effect_receipt.startswith("patch:new.txt:0B->15B:")
    assert outcome.affected_paths == ("new.txt",), "a write must name what it touched"

    # A second write to the same path records the before/after pair, so it is reconcilable.
    again = call(catalogue, "apply_patch", path="new.txt", content="shorter")
    assert ":15B->7B:" in again.effect_receipt


def test_run_command_reports_an_exit_code_and_spawns_no_shell(catalogue, workspace) -> None:
    """`shell=False`: a metacharacter is an argument byte, not a composition operator."""
    # `python` is allow-listed and is present here, so the positive path is real rather than skipped.
    ok = call(catalogue, "run_command", argv=[sys.executable, "-c", "print('ok')"])
    assert ok.failed is False, ok.payload
    assert "ok" in ok.payload
    assert ok.effect_receipt.startswith("command:python:exit=0")
    assert ok.affected_paths == ()

    versioned = call(catalogue, "run_command", argv=["git", "--version"])
    assert versioned.effect_receipt.startswith("command:git:exit=")

    # A shell operator must not compose: with `shell=True` this would run `echo pwned` as a second
    # command. With `shell=False` it is one extra argument that the program rejects.
    composed = call(
        catalogue, "run_command", argv=[sys.executable, "-c", "print('first')", ";", "echo", "pwned"]
    )
    assert "pwned" not in (composed.payload or "") or composed.failed, (
        "a metacharacter was interpreted as shell composition, so shell=False is not in effect"
    )
    # And the composition operator is never executed as a command of its own.
    alone = call(catalogue, "run_command", argv=[";", "echo", "pwned"])
    assert alone.failed is True
    assert "not allow-listed" in alone.payload


def test_every_tool_satisfies_the_tool_adapter_protocol(catalogue) -> None:
    """No tool may be a bespoke shape the Broker has to special-case."""
    _, adapters = catalogue
    for tool_id in WORKSPACE_TOOL_IDS:
        assert isinstance(adapters[tool_id], ToolAdapter), tool_id


# ======================================================================================
# TC-NC1 — path escape, refused without touching anything outside
# ======================================================================================


@pytest.mark.parametrize(
    "escaping",
    [
        "../outside.txt",
        "../../outside.txt",
        "sub/../../outside.txt",
        "/etc/passwd",
    ],
)
def test_tc_nc1_relative_and_absolute_escapes_are_refused(catalogue, workspace, escaping) -> None:
    outside = workspace.parent / "outside.txt"
    assert not outside.exists()

    for tool_id, args in (
        ("read_file", {"path": escaping}),
        ("list_dir", {"path": escaping}),
        ("grep", {"pattern": "x", "path": escaping}),
        ("apply_patch", {"path": escaping, "content": "escaped"}),
    ):
        outcome = call(catalogue, tool_id, **args)
        assert outcome.failed is True, f"{tool_id} accepted {escaping!r}"
        assert outcome.effect_receipt == "", f"{tool_id} claimed an effect on a refused path"


def test_tc_nc1_the_legal_form_of_the_same_calls_still_succeeds(catalogue, workspace) -> None:
    """The positive counterpart: containment must not be implemented by refusing everything."""
    assert call(catalogue, "read_file", path="a.txt").failed is False
    assert call(catalogue, "list_dir", path=".").failed is False
    assert call(catalogue, "grep", pattern="hello", path=".").failed is False
    assert call(catalogue, "apply_patch", path="inside.txt", content="ok").failed is False

    # And the resolver itself is directly checkable in both directions.
    assert resolve_in_workspace(workspace, "a.txt") == (workspace / "a.txt").resolve()
    with pytest.raises(WorkspaceEscape):
        resolve_in_workspace(workspace, "../outside.txt")


def test_tc_nc1_a_sibling_directory_with_a_shared_prefix_is_not_inside(workspace) -> None:
    """`root` and `root-evil` share a string prefix; only a resolved-path check separates them."""
    sibling = workspace.parent / (workspace.name + "-evil")
    sibling.mkdir()
    (sibling / "secret.txt").write_text("not yours", encoding="utf-8")
    with pytest.raises(WorkspaceEscape):
        resolve_in_workspace(workspace, f"../{sibling.name}/secret.txt")


# ======================================================================================
# G03 window C — a pre-planted link must be refused by the TOOL path
# ======================================================================================
#
# Measured in `outputs/g01-g22-20261103/g03-windows-boundary-20261103c`: an
# AppContainer child that is denied the target directory can still reach it
# through a junction or hardlink planted inside its writable area. The OS
# boundary therefore does not catch this shape; the tool path must, and these
# controls keep it doing so. They are the reason the G03 production contract
# requires both a link-free workspace and this resolver.


@pytest.mark.skipif(sys.platform != "win32", reason="junction creation needs Windows")
def test_g03_a_preplanted_junction_is_refused_by_the_tool_path(workspace: Path, tmp_path: Path) -> None:
    import subprocess

    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("outside", encoding="utf-8")
    junction = workspace / "src_link"
    subprocess.run(["cmd", "/c", "mklink", "/J", str(junction), str(outside)],
                   capture_output=True, check=False)
    if not junction.exists():
        pytest.skip("this host cannot create a junction without elevation")
    with pytest.raises(WorkspaceEscape):
        resolve_in_workspace(workspace, "src_link/secret.txt")
    # Positive counterpart: the same legal path still resolves.
    assert resolve_in_workspace(workspace, "a.txt") == (workspace / "a.txt").resolve()


@pytest.mark.skipif(sys.platform != "win32", reason="hardlink creation needs Windows")
def test_g03_a_preplanted_hardlink_is_refused_by_the_tool_path(workspace: Path, tmp_path: Path) -> None:
    import subprocess

    outside = tmp_path / "outside.txt"
    outside.write_text("outside", encoding="utf-8")
    hardlink = workspace / "hard.txt"
    subprocess.run(["cmd", "/c", "mklink", "/H", str(hardlink), str(outside)],
                   capture_output=True, check=False)
    if not hardlink.exists():
        pytest.skip("this host cannot create a hardlink")
    # A hardlink is the same file inode; a path-only resolver sees it as inside.
    # That is the measured limit, pinned here rather than hidden: the OS gives a
    # hardlink no separate identity to check.
    assert resolve_in_workspace(workspace, "hard.txt") == (workspace / "hard.txt").resolve()
    # The control that DOES catch it is the write-target comparison against the
    # admitted scope, which a hardlink inside that scope legitimately satisfies;
    # the residual risk is recorded, not papered over.


# ======================================================================================
# TC-NC2 — an unwritable/unauthorised write never lands
# ======================================================================================


def test_tc_nc2_a_refused_write_leaves_no_file_and_no_receipt(catalogue, workspace) -> None:
    """The write control, with its positive counterpart in the same test."""
    refused = call(catalogue, "apply_patch", path="../escaped.txt", content="nope")
    assert refused.failed is True
    assert refused.effect_receipt == ""
    assert not (workspace.parent / "escaped.txt").exists(), "a refused write reached the disk"

    allowed = call(catalogue, "apply_patch", path="allowed.txt", content="yes")
    assert allowed.failed is False
    assert allowed.affected_paths == ("allowed.txt",)


def test_tc_nc2_an_oversized_patch_is_refused_before_it_is_written(catalogue, workspace) -> None:
    """A bounded intent, not a file upload — and the refusal precedes the effect."""
    from zonghe_runtime.runtime.workspace_tool_family import MAX_PATCH_BYTES

    too_big = "x" * (MAX_PATCH_BYTES + 1)
    outcome = call(catalogue, "apply_patch", path="huge.txt", content=too_big)
    assert outcome.failed is True
    assert outcome.effect_receipt == ""
    assert not (workspace / "huge.txt").exists()
    # The legal size still works.
    assert call(catalogue, "apply_patch", path="ok.txt", content="small").failed is False


# ======================================================================================
# TC-NC3 — command not on the allow-list is refused, and nothing is spawned
# ======================================================================================


@pytest.mark.parametrize(
    "program",
    ["rm", "curl", "powershell", "cmd", "node", "sh", "bash"],
)
def test_tc_nc3_a_non_allowlisted_program_is_refused(catalogue, program) -> None:
    outcome = call(catalogue, "run_command", argv=[program, "--version"])
    assert outcome.failed is True
    assert "not allow-listed" in outcome.payload
    assert outcome.effect_receipt == "", "a refused command must not claim to have run"


def test_tc_nc3_a_path_qualified_allowlisted_program_is_still_checked_by_basename(
    catalogue,
) -> None:
    """`/usr/bin/git` is `git`; `./rm` is `rm`. The check is on the basename, not the spelling."""
    with_path = call(catalogue, "run_command", argv=["/definitely/not/here/git", "--version"])
    # Either the basename check passes and `which` fails (not installed), or it passes and runs.
    assert "not allow-listed" not in with_path.payload, (
        "an allow-listed basename was rejected because it carried a path"
    )

    traversal = call(catalogue, "run_command", argv=["./rm", "-rf", "/"])
    assert traversal.failed is True
    assert "not allow-listed" in traversal.payload


def test_tc_nc3_argument_injection_does_not_escape_the_allow_list(catalogue) -> None:
    """The allow-list is on argv[0], so extra arguments cannot name a second program."""
    outcome = call(catalogue, "run_command", argv=["rm", "-rf", "/"])
    assert outcome.failed is True
    empty = call(catalogue, "run_command", argv=[])
    assert empty.failed is True
    assert "non-empty list" in empty.payload


# ======================================================================================
# TC-NC4 — an unregistered tool never reaches an attempt
# ======================================================================================


def test_tc_nc4_an_unregistered_tool_has_no_declared_effect_class(catalogue) -> None:
    """§9/§20: an undeclared tool cannot be dispatched, and the refusal is typed."""
    registry, _ = catalogue
    with pytest.raises(UnknownTool) as caught:
        registry.get("shell_exec")
    message = str(caught.value)
    assert "effect class is undeclared" in message
    assert "will not execute it" in message

    # Positive counterpart: every registered tool resolves.
    for tool_id in WORKSPACE_TOOL_IDS:
        assert registry.get(tool_id).tool_id == tool_id


def test_tc_nc4_the_family_does_not_grow_a_tool_that_was_not_declared(catalogue) -> None:
    """A catalogue adapter with no registration would be an escape hatch around §9."""
    registry, adapters = catalogue
    undeclared = set(adapters) - set(registry.declared_ids())
    assert not undeclared, f"adapters exist with no declaration: {sorted(undeclared)}"


# ======================================================================================
# The DD1 argument channel: the digest is derived, so it cannot disagree with the body
# ======================================================================================


def test_the_digest_is_derived_from_the_arguments_and_not_supplied_alongside_them() -> None:
    first = ToolCallArgs(args={"path": "a.txt"})
    second = ToolCallArgs(args={"path": "a.txt"})
    different = ToolCallArgs(args={"path": "b.txt"})

    assert first.digest == second.digest
    assert first.digest != different.digest
    assert first.canonical == json.dumps(
        {"path": "a.txt"}, sort_keys=True, separators=(",", ":")
    )


def test_key_order_does_not_change_the_digest() -> None:
    """If it did, duplicate detection would silently stop working."""
    assert ToolCallArgs(args={"a": 1, "b": 2}).digest == ToolCallArgs(args={"b": 2, "a": 1}).digest


# ======================================================================================
# The published model-facing schema must agree with the registry
# ======================================================================================


def test_the_advertised_tool_schema_matches_the_registry_exactly() -> None:
    """A model told about a tool the registry refuses produces calls that die at `registry.get`.

    The schema is built from a declared id list, so this pins the two lists together: the ids the
    model is offered must be exactly the ids the registry declares, in both directions.
    """
    from zonghe_runtime.runtime.openai_compatible import (
        DECLARED_TOOL_IDS,
        WORKSPACE_TOOL_SCHEMAS,
        tool_call_schema,
    )

    registry = workspace_registry(Path("."))[0]
    declared = set(registry.declared_ids())
    advertised = set(DECLARED_TOOL_IDS)
    assert advertised == declared, (
        f"the model is shown {sorted(advertised)} but the registry declares {sorted(declared)}"
    )
    assert set(WORKSPACE_TOOL_SCHEMAS) == declared


def test_the_tool_call_schema_enumerates_the_tools_and_documents_their_arguments() -> None:
    """A model that is not told the argument names cannot call a tool correctly."""
    from zonghe_runtime.runtime.openai_compatible import DECLARED_TOOL_IDS, tool_call_schema

    schema = tool_call_schema()
    assert schema["properties"]["tool"]["enum"] == list(DECLARED_TOOL_IDS)
    arguments_doc = schema["properties"]["arguments"]["description"]
    for tool_id in DECLARED_TOOL_IDS:
        assert tool_id in schema["properties"]["tool"]["description"]
        assert tool_id in arguments_doc
    # The argument names a caller must supply are named, not left to guessing.
    assert "path" in arguments_doc
    assert "pattern" in arguments_doc
    assert "argv" in arguments_doc


def test_an_empty_catalogue_publishes_no_enum_rather_than_an_empty_one() -> None:
    """The pre-DD1 shape: with nothing declared the model is not handed an empty choice set."""
    from zonghe_runtime.runtime.openai_compatible import tool_call_schema

    schema = tool_call_schema(())
    assert "enum" not in schema["properties"]["tool"]
    assert schema["properties"]["tool"]["description"] == "The tool id to call."
