"""Foundation -- the Child allowance is spent on DURABLE, FAIL-CLOSED evidence.

The frozen contract is ONE level and at most three children per parent task. Core fixes the
level but has no cap on child *count*, so the count is the Runtime's to enforce -- and that makes
two questions load-bearing: what does the Runtime count, and what does it do when it cannot count?

Before this round the answers were "the *.sqlite files under <run_home>/children" and "return 0".
Both are wrong for the same reason: the evidence that an allowance was spent was created *after*
Core was asked to allocate it (native_child.py reserved the parent slot and called
allocate_child_budget at :227-:230, and only then built the child's durable log at :275-:276).
Two consequences followed, and each is measured here rather than argued:

  * READ FAILURE WAS FAIL-OPEN. A directory that can be written but not listed (a real Windows
    ACL state, and what a transient handle/AV lock looks like) made issued_child_count() return
    0, and the next invoke() went on to ask Core for one MORE child slice than the cap allows.
  * THE ISSUE WINDOW WAS UNGUARDED. If DurableExecutionLog(...) failed -- or the process died --
    after allocate_child_budget succeeded, the local record showed NOTHING spent while Core held
    a real child allocation. The next attempt was free to earn a fresh allowance, and the crashed
    child's slice could never be closed (close_child_budget needs a reservation the child never
    made), so the parent could never settle either.

The fix these controls pin: the spent allowance is ONE durable, fail-closed marker per child
identity, carrying the phase it reached (RESERVED / ALLOCATED / STARTED / ABANDONED), claimed
exclusively BEFORE Core is asked for anything. ABANDONED still counts, because Core may or may
not have issued the slice -- "unknown" is never "spent nothing". An unreadable record refuses
(REFUSED/UNKNOWN), it never re-opens the allowance, and nothing here ever replays an unknown
child.

Everything runs against a real Core peer and the real Runtime session; only fault injection is
synthetic, and every injection is undone before the session closes.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_upg1_session_v05_composition import bounds, native_files, CORE, RUNTIME
from test_upg2_native_model_v2 import Transport, reply
from zonghe_runtime.runtime.native_child import NativeChildAdapter, NativeChildConfig
from zonghe_runtime.runtime.native_model import NativeModelAdapter
from zonghe_runtime.runtime.providers import ProviderSpec, RateLimitProfile
from zonghe_runtime.runtime.real_core_client_v05 import ResourceBounds
from zonghe_runtime.runtime.session import RuntimeSession
from zonghe_runtime.runtime.tools import ToolInvocation

#: Suffix of the durable quota marker this round introduces. Tests read the directory rather
#: than importing a reader helper, so the evidence is the file that a restart would really see.
ISSUE_SUFFIX = ".issue.json"


class Rig:
    """One real session against a real Core peer, plus the bookkeeping a control needs."""

    def __init__(self, session, config, transports, constructed):
        self.session = session
        self.config = config
        self.transports = transports
        self.constructed = constructed
        self.adapter = NativeChildAdapter(session=session, config=config)

    @property
    def children_dir(self):
        return self.session.run_home / "children"

    def marker_names(self):
        directory = self.children_dir
        if not directory.is_dir():
            return []
        return sorted(p.name for p in directory.iterdir() if p.name.endswith(ISSUE_SUFFIX))

    def markers(self):
        """(name, parsed JSON) for every durable issue marker, read from the filesystem."""
        rows = []
        for name in self.marker_names():
            rows.append((name, json.loads((self.children_dir / name).read_text(encoding="utf-8"))))
        return rows

    def invoke(self, key, objective="inspect notes.txt"):
        return self.adapter.invoke(_inv(key, objective))

    def fresh_adapter(self):
        return NativeChildAdapter(session=self.session, config=self.config)


def _open(tmp_path, monkeypatch, *, max_children=2):
    monkeypatch.delenv("ZONGHE_RUN_HOME", raising=False)
    ws, host, profile = native_files(tmp_path)
    host_data = json.loads(host.read_text(encoding="utf-8"))
    host_data["tool_effects"]["delegate_subagent"] = "PURE_READ"
    host.write_text(json.dumps(host_data), encoding="utf-8")

    transports = []
    constructed = []

    def build(**_context):
        transport = Transport([
            reply("chat_completions", calls=(("read_file", {"path": "notes.txt"}),)),
            reply("chat_completions", text="child observation"),
        ])
        transports.append(transport)
        model = NativeModelAdapter(ProviderSpec(provider_id="child", model="offline",
            base_url="https://example.invalid/v1", api_key_env="UNUSED",
            rate_limit=RateLimitProfile(max_retries=0)), transport=transport,
            credential_resolver=lambda _: "")
        constructed.append(model)
        return model

    config = build_config(build, max_children=max_children)
    session = RuntimeSession(core_root=CORE, runtime_root=RUNTIME, workspace=ws,
        meta_root=tmp_path / "meta", run_home=tmp_path / "state", native_host_config=host,
        tool_call_bounds=bounds(), permission_profile=profile, use_workspace_catalogue=True,
        native_child_config=config)
    session.open(spec_ref="T-NATIVE-SESSION", idempotency_key="foundation-child-quota")
    return Rig(session, config, transports, constructed)


def build_config(factory, *, max_children=2):
    return NativeChildConfig(model_factory=factory,
        aggregate_bounds=ResourceBounds(requests=2, tool_calls=2, tokens=100,
            output_bytes=200000, wall_seconds=120),
        model_request_bounds=ResourceBounds(requests=1, tool_calls=0, tokens=50,
            output_bytes=8192, wall_seconds=30),
        tool_call_bounds=bounds(), max_children=max_children)


def _inv(key, objective="inspect notes.txt"):
    return ToolInvocation(attempt_id="fcq-" + key, tool_id="delegate_subagent",
        args_digest="d", args={"brief": {"objective": objective}})


def _document(outcome):
    return json.loads(outcome.payload)


def _explode(*_args, **_kwargs):
    raise OSError("the child durable log could not be created")


def _blind_children_dir(monkeypatch, rig):
    """Make the quota directory writable but not listable, the way a directory ACL can.

    "List folder contents" denied while "Write" is allowed is an ordinary Windows ACL state,
    and it is exactly the state that used to reset the allowance: the marker files are still
    there and still creatable, only their enumeration fails. The counting primitive must treat
    that as UNKNOWN, not as zero.

    Only the listing primitives are injected -- deliberately. Stat-and-create still work, so the
    old code does not merely become unable to create the child log: it goes on to issue a real
    extra child, which is what makes this a control about the count rather than about I/O errors.
    """
    directory = rig.children_dir
    real_listdir, real_scandir = os.listdir, os.scandir
    real_iterdir, real_is_dir = Path.iterdir, Path.is_dir

    def same_path(value):
        try:
            return Path(os.fspath(value)) == directory
        except Exception:
            return False

    def listdir(path=".", *args, **kwargs):
        if same_path(path):
            raise PermissionError("the child quota directory cannot be listed")
        return real_listdir(path, *args, **kwargs)

    def scandir(path=".", *args, **kwargs):
        if same_path(path):
            raise PermissionError("the child quota directory cannot be listed")
        return real_scandir(path, *args, **kwargs)

    def iterdir(self):
        if same_path(self):
            raise PermissionError("the child quota directory cannot be listed")
        return real_iterdir(self)

    def is_dir(self, *args, **kwargs):
        if same_path(self):
            raise PermissionError("the child quota directory cannot be listed")
        return real_is_dir(self, *args, **kwargs)

    monkeypatch.setattr(os, "listdir", listdir)
    monkeypatch.setattr(os, "scandir", scandir)
    monkeypatch.setattr(Path, "iterdir", iterdir)
    monkeypatch.setattr(Path, "is_dir", is_dir)
    return directory


def _record_allocations(rig):
    """Wrap Core's child allocation so a control can count what was really asked for."""
    core = rig.session.core
    calls = []
    real = core.allocate_child_budget

    def record(**kwargs):
        calls.append(dict(kwargs))
        return real(**kwargs)

    core.allocate_child_budget = record
    return calls, real


# =======================================================================================
# (a) An unreadable quota record must be fail-CLOSED, never "no children spent".
# =======================================================================================


def test_an_unreadable_quota_record_refuses_instead_of_issuing_another_child(
        tmp_path, monkeypatch):
    """A directory that cannot be listed is "unknown", not "zero".

    Two children are spent against a cap of two. The quota directory is then made
    writable-but-not-listable, and the Runtime must refuse the third request WITHOUT asking Core
    for a child slice. The proof is Core's own call log: a fail-open Runtime calls
    allocate_child_budget and goes on to construct a third child model, which is what this
    control measures.
    """
    rig = _open(tmp_path, monkeypatch, max_children=2)
    try:
        for index in (1, 2):
            outcome = rig.invoke("readable-%d" % index)
            assert not outcome.outcome_unknown, outcome.payload
        assert len(rig.constructed) == 2
        assert len(rig.marker_names()) == 2

        allocations, real = _record_allocations(rig)
        _blind_children_dir(monkeypatch, rig)

        refused = rig.invoke("unreadable-third")
        document = _document(refused)
        assert document["status"] in ("REFUSED", "UNKNOWN"), document
        assert "CHILD_" in document["reason"], document
        assert allocations == [], (
            "an unreadable quota record must not be turned into a new Core child allocation")
        assert len(rig.constructed) == 2, "a third child model was constructed"
        rig.session.core.allocate_child_budget = real
    finally:
        rig.session.close()


def test_issued_child_count_reports_unknown_when_the_record_cannot_be_read(
        tmp_path, monkeypatch):
    """The smallest statement of the invariant: unreadable => None, never a number.

    Kept separate from the control above so a regression cannot hide behind "the invoke was
    refused for some other reason". None is what makes the cap fail closed; 0 is what re-opened
    it.
    """
    rig = _open(tmp_path, monkeypatch, max_children=2)
    try:
        assert rig.invoke("first").outcome_unknown is False
        assert rig.adapter.issued_child_count() == 1
        _blind_children_dir(monkeypatch, rig)
        assert rig.adapter.issued_child_count() is None, (
            "an unreadable durable record must be reported as unknown, not as zero")
    finally:
        rig.session.close()


# =======================================================================================
# (b) Core allocated but the durable child record failed: the allowance is still spent.
# =======================================================================================


def test_a_crash_after_core_allocated_consumes_the_allowance(tmp_path, monkeypatch):
    """The exact window the old code left open, measured end to end.

    allocate_child_budget really succeeds and only THEN is the child's durable log constructed --
    which is made to fail. The old code recorded nothing local, so the next attempt looked free.
    This control asserts the opposite: the crash consumes the allowance, so a later, different
    invocation is REFUSED at the cap instead of becoming a second successful child.
    """
    import zonghe_runtime.runtime.native_child as native_child

    rig = _open(tmp_path, monkeypatch, max_children=2)
    try:
        assert not rig.invoke("before").outcome_unknown
        assert len(rig.constructed) == 1

        monkeypatch.setattr(native_child, "DurableExecutionLog", _explode)
        crashed = rig.invoke("crash")
        document = _document(crashed)
        assert crashed.outcome_unknown, document
        assert document["status"] == "UNKNOWN", document
        assert document["reason"].startswith("CHILD_UNKNOWN"), document
        monkeypatch.undo()

        # The crash is a spent allowance, not a free retry.
        assert rig.adapter.issued_child_count() == 2, rig.adapter.issued_child_count()

        refused = rig.fresh_adapter().invoke(_inv("after-crash"))
        assert "CHILD_LIMIT" in _document(refused)["reason"], _document(refused)
        assert len(rig.constructed) == 1, "the crashed window minted a second child"
    finally:
        rig.session.close()


def test_a_crash_before_core_allocated_is_unknown_and_still_counts(tmp_path, monkeypatch):
    """The wider window: the allowance is claimed, then Core itself fails.

    "Core may or may not have issued the slice" is UNKNOWN. The allowance is charged anyway
    (the marker is ABANDONED and still counts), the parent slot is never silently released, and
    a genuinely new invocation can only use what is left -- never more.
    """
    rig = _open(tmp_path, monkeypatch, max_children=2)
    try:
        real_allocate = rig.session.core.allocate_child_budget

        def explode(**_kwargs):
            raise RuntimeError("core peer died between reserve and allocate")

        rig.session.core.allocate_child_budget = explode
        try:
            crashed = rig.invoke("allocate-crash")
        finally:
            rig.session.core.allocate_child_budget = real_allocate

        document = _document(crashed)
        assert crashed.outcome_unknown and document["status"] == "UNKNOWN", document
        assert "CHILD_UNKNOWN" in document["reason"], document
        assert len(rig.constructed) == 0

        # One allowance is gone even though no child ever ran.
        assert rig.adapter.issued_child_count() == 1, rig.adapter.issued_child_count()
        phases = {name: payload.get("phase") for name, payload in rig.markers()}
        assert list(phases.values()) == ["ABANDONED"], phases

        # And the remaining allowance is what a new invocation may use -- one, not two.
        assert not rig.fresh_adapter().invoke(_inv("allocate-after")).outcome_unknown
        assert len(rig.constructed) == 1
        third = rig.fresh_adapter().invoke(_inv("allocate-third"))
        assert "CHILD_LIMIT" in _document(third)["reason"], _document(third)
    finally:
        rig.session.close()


# =======================================================================================
# (c) A restart / a second adapter on the same run_home sees the same spending.
# =======================================================================================


def test_a_restarted_session_sees_the_allowance_a_crash_consumed(tmp_path, monkeypatch):
    """Durable and restarted: the marker, not the object, is what remembers.

    What must survive a close/reopen of the SAME run is the crashed issue that never produced a
    log. A fresh adapter must start from that state rather than from zero.
    """
    import zonghe_runtime.runtime.native_child as native_child

    rig = _open(tmp_path, monkeypatch, max_children=2)
    session, config = rig.session, rig.config
    kwargs = dict(core_root=CORE, runtime_root=RUNTIME, workspace=session.workspace,
        meta_root=tmp_path / "meta", run_home=tmp_path / "state",
        native_host_config=session.native_host_config, tool_call_bounds=bounds(),
        permission_profile=session.permission_profile, use_workspace_catalogue=True,
        native_child_config=config)
    try:
        assert not rig.invoke("restart-one").outcome_unknown
        monkeypatch.setattr(native_child, "DurableExecutionLog", _explode)
        assert rig.invoke("restart-crash").outcome_unknown
        monkeypatch.undo()
        assert rig.adapter.issued_child_count() == 2
    finally:
        session.close()

    second = RuntimeSession(**kwargs)
    try:
        second.open(spec_ref="T-NATIVE-SESSION", idempotency_key="foundation-child-quota")
        adapter = NativeChildAdapter(session=second, config=config)
        assert adapter.issued_child_count() == 2, adapter.issued_child_count()
        refused = adapter.invoke(_inv("restart-after"))
        assert "CHILD_LIMIT" in _document(refused)["reason"], _document(refused)
        assert len(rig.constructed) == 1, "the restart minted another child"
    finally:
        second.close()


# =======================================================================================
# (d) A repeated requestId / a retry cannot earn extra allowance.
# =======================================================================================


def test_retrying_the_same_request_id_cannot_earn_an_extra_child(tmp_path, monkeypatch):
    """Idempotence of the allowance, stated as numbers: N retries, 1 child, 1 marker."""
    rig = _open(tmp_path, monkeypatch, max_children=3)
    try:
        first = rig.invoke("retry")
        assert not first.outcome_unknown, first.payload
        spent = rig.adapter.issued_child_count()
        assert spent == 1 and len(rig.constructed) == 1
        assert len(rig.marker_names()) == 1

        for _attempt in range(3):
            replay = rig.fresh_adapter().invoke(_inv("retry"))
            assert replay.outcome_unknown, replay.payload
            assert len(rig.constructed) == 1, "a retried requestId minted another child"
            assert rig.adapter.issued_child_count() == spent
            assert len(rig.marker_names()) == 1

        assert _document(first)["status"] == "RETURNED"
    finally:
        rig.session.close()


def test_a_crashed_issue_is_never_replayed_as_a_successful_child(tmp_path, monkeypatch):
    """The dangerous shape: a retry that "succeeds" would be a replayed unknown child.

    A crashed issue must not be silently re-run. The same attempt id stays UNKNOWN for every
    retry, no child model is ever constructed for it, and the parent is never told RETURNED.
    """
    import zonghe_runtime.runtime.native_child as native_child

    rig = _open(tmp_path, monkeypatch, max_children=3)
    try:
        monkeypatch.setattr(native_child, "DurableExecutionLog", _explode)
        crashed = rig.invoke("crash-retry")
        assert crashed.outcome_unknown
        monkeypatch.undo()

        for _attempt in range(2):
            retried = rig.fresh_adapter().invoke(_inv("crash-retry"))
            document = _document(retried)
            assert retried.outcome_unknown, document
            assert document["status"] != "RETURNED", document
        assert len(rig.constructed) == 0
    finally:
        rig.session.close()


# =======================================================================================
# (e) The failure path fakes nothing and releases nothing for free.
# =======================================================================================


def test_the_allowance_is_recorded_before_core_is_asked(tmp_path, monkeypatch):
    """Marker first, Core second -- the ordering the whole fix depends on.

    Measured at the call site, on the child* allocation itself: what does the children directory
    contain at the instant Core is asked to allocate a child slice? Pre-fix it contains nothing,
    because the only local evidence was the child's log, created afterwards. Post-fix it already
    contains the marker for this child identity, in its RESERVED/ALLOCATED phase.

    The parent envelope reserves are deliberately NOT used as the moment: the child's own model
    request also reserves through the same client, so "the first reserve" is not a child issue.
    """
    rig = _open(tmp_path, monkeypatch, max_children=2)
    core = rig.session.core
    observed = {"allocate": None}
    real_allocate = core.allocate_child_budget

    def snapshot():
        if not rig.children_dir.is_dir():
            return []
        return sorted(os.listdir(rig.children_dir))

    def allocate(**kwargs):
        observed["allocate"] = snapshot()
        return real_allocate(**kwargs)

    core.allocate_child_budget = allocate
    try:
        outcome = rig.invoke("ordered")
        assert not outcome.outcome_unknown, outcome.payload
        names = observed["allocate"]
        assert names is not None, "Core was never asked to allocate a child"
        assert any(name.endswith(ISSUE_SUFFIX) for name in names), (
            "no durable allowance marker existed when Core was asked to allocate the child: %r"
            % (names,))
    finally:
        core.allocate_child_budget = real_allocate
        rig.session.close()


def test_the_failure_path_makes_no_fake_allocation_and_no_free_release(tmp_path, monkeypatch):
    """Every Core call the failure path makes is recorded and checked.

    The dangerous repair -- the one this control forbids -- would "close" the crashed child by
    calling close_child_budget on an identity Core never allocated, or release the parent slot so
    the allowance became available again. So the calls are wrapped and inspected: what the failing
    path asks Core is recorded, a close is only ever attempted for a child Core really knows, the
    parent slot is never closed, and the crashed slice stays held.

    The fault is injected at the child log while Core is REAL, so the recorded answers are Core's.
    """
    import zonghe_runtime.runtime.native_child as native_child

    rig = _open(tmp_path, monkeypatch, max_children=3)
    core = rig.session.core
    real_allocate = core.allocate_child_budget
    real_close_child = core.close_child_budget
    real_close_parent = core.close_parent_budget
    calls = {"allocate": [], "close_child": [], "close_parent": []}
    results = {"close_child": [], "close_parent": []}
    allocated_ids = []

    def record_allocate(**kwargs):
        calls["allocate"].append(dict(kwargs))
        answer = real_allocate(**kwargs)
        allocated_ids.append(answer.child_session_id)
        return answer

    def record_close_child(child_session_id):
        calls["close_child"].append(child_session_id)
        try:
            receipt = real_close_child(child_session_id)
        except Exception as exc:
            results["close_child"].append(("raised", getattr(exc, "code", type(exc).__name__)))
            raise
        results["close_child"].append(("closed", receipt.closed))
        return receipt

    def record_close_parent(reservation_id):
        calls["close_parent"].append(reservation_id)
        try:
            receipt = real_close_parent(reservation_id)
        except Exception as exc:
            results["close_parent"].append(("raised", getattr(exc, "code", type(exc).__name__)))
            raise
        results["close_parent"].append(("closed", receipt.outcome_certainty))
        return receipt

    core.allocate_child_budget = record_allocate
    core.close_child_budget = record_close_child
    core.close_parent_budget = record_close_parent
    try:
        monkeypatch.setattr(native_child, "DurableExecutionLog", _explode)
        crashed = rig.invoke("free-release")
        assert crashed.outcome_unknown
        monkeypatch.undo()
        adapter = rig.adapter

        assert len(calls["allocate"]) == 1, calls["allocate"]
        assert allocated_ids, "Core never recorded a child allocation for this crash"
        # Any unwind that was attempted named a child Core really allocated -- no invented id.
        assert set(calls["close_child"]) <= set(allocated_ids), calls["close_child"]
        for outcome in results["close_child"]:
            assert outcome[0] in ("closed", "raised"), outcome
            if outcome[0] == "raised":
                assert outcome[1] in ("CHILD_IN_FLIGHT_OR_UNKNOWN", "CHILD_UNKNOWN"), outcome
        if adapter.last_child_close_error:
            assert adapter.last_child_close_error in (
                "CHILD_IN_FLIGHT_OR_UNKNOWN", "CHILD_UNKNOWN"), adapter.last_child_close_error
        # The parent slot is NOT released: releasing it would make the allowance free again.
        assert calls["close_parent"] == [], calls["close_parent"]
        assert adapter.last_parent_settlement is None
        assert rig.session.core.budget_view()["occupied"]["requests"] > 0, (
            "the crashed child's slice must still be held")
    finally:
        monkeypatch.undo()
        core.allocate_child_budget = real_allocate
        core.close_child_budget = real_close_child
        core.close_parent_budget = real_close_parent
        rig.session.close()


def test_an_unwritable_marker_refuses_before_core_is_called(tmp_path, monkeypatch):
    """If the durable record cannot be created, nothing is issued at all.

    The claim is the first step, so its failure is a refusal, not a half-issued child. This is
    checked from the outside: the marker file cannot be opened, and Core must not be asked to
    allocate anything. The old order (allocate first, log second) cannot pass this.
    """
    rig = _open(tmp_path, monkeypatch, max_children=2)
    allocations, real = _record_allocations(rig)
    real_open = Path.open

    def guarded_open(self, *args, **kwargs):
        if self.name.endswith(ISSUE_SUFFIX):
            raise OSError("the durable quota marker cannot be created")
        return real_open(self, *args, **kwargs)

    monkeypatch.setattr(Path, "open", guarded_open)
    try:
        refused = rig.invoke("unwritable-marker")
        document = _document(refused)
        assert refused.outcome_unknown, document
        assert document["status"] == "UNKNOWN", document
        assert "CHILD_" in document["reason"], document
        assert allocations == [], (
            "Core must not be asked to allocate a child the Runtime cannot record")
        assert len(rig.constructed) == 0
    finally:
        monkeypatch.undo()
        rig.session.core.allocate_child_budget = real
        rig.session.close()