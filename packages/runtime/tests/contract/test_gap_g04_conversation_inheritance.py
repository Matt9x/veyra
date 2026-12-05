"""G04 RED matrix -- follow_up/fork children inherit the parent's PUBLIC conversation.

Plan §G04 (authoritative, `docs/superpowers/plans/2026-11-03-g01-g22-closure-plan.md`):

    G04.1 follow_up and fork construct the child context from a VERIFIABLE checkpoint; the child
           reads the source content, and hashes are identity checks only.
    G04.2 after a restart the SAME checkpoint is recovered; cross-project, missing, expired or
           tampered parent material is refused or explicitly degraded -- no history is fabricated
           from a hash.
    G04.3 after a fork, editing the child does not affect the parent branch; approvals, authority
           and already-settled effects are NOT inherited as new execution permission, and UNKNOWN
           effects are not replayed.

**What was missing.** The desktop already records lineage metadata (`parentTaskId/RunId/EventId/
HistoryDigest`) on a related start, but the child run is a from-scratch task: nothing parent-
related reaches `facade.start`, `RuntimeSession`, the compiled frame, or Core. A follow-up such
as "continue with point two from before" gives the model no parent material at all.

**The matrix, one class per row:**

    C1 checkpoint   build/digest determinism, tail caps with stated truncation, atomic write,
                    typed refusals (missing/malformed/format/tamper/workspace), history digest
                    equals the desktop lineage formula.
    C2 frame        inheritance joins Z3 as OBSERVATION material through `_working_material`;
                    Z0+Z1 (the protected prefix) is byte-identical with and without it; a session
                    with no checkpoint renders byte-identically to pre-G04.
    C3 session      the child's first REAL model request carries the parent interactions plus the
                    no-authority boundary statement; a reopen recovers the SAME checkpoint digest;
                    a tampered/missing/cross-project checkpoint is refused by name BEFORE the Core
                    run is created; settled parent effects are not replayed into the child budget.

Fixtures are synthetic and disposable (no real profile, credential, private data, or GUI). C3
starts one real Core subprocess per test -- the standing serial-window discipline applies.
"""

from __future__ import annotations

import json
import pathlib
import sys
import tempfile
import unittest

import pytest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "src"))

G04_NAMES = (
    "CHECKPOINT_FORMAT_VERSION",
    "CHECKPOINT_SIDECAR_NAME",
    "MAX_INTERACTIONS",
    "MAX_INTERACTION_TEXT_BYTES",
    "MAX_CHECKPOINT_TOTAL_BYTES",
    "CheckpointRefused",
    "ParentInteraction",
    "ConversationCheckpoint",
    "history_digest",
    "build_conversation_checkpoint",
    "write_checkpoint",
    "load_checkpoint",
    "render_inheritance_material",
)


def seam():
    try:
        from zonghe_runtime.runtime import conversation_checkpoint as module
    except ImportError as exc:  # pragma: no cover - RED phase marker only
        raise AssertionError(
            "G04 SEAM ABSENT: runtime/conversation_checkpoint.py is not implemented yet"
        ) from exc
    missing = [name for name in G04_NAMES if not hasattr(module, name)]
    assert not missing, "G04 SEAM INCOMPLETE: conversation_checkpoint is missing " + ", ".join(missing)
    return module


def _rows():
    """A parent conversation as the Host's projection rows carry it."""
    return [
        dict(eventId="1", kind="USER_INTENT", summary="Fix the login bug", source="runtime", timestamp=None),
        dict(eventId="2", kind="assistant_stream", summary="The bug is in auth.py, the token check", source="presentation", timestamp=None),
        dict(eventId="3", kind="INBOX_STEER", summary="Use the v2 endpoint, not v1", source="user", timestamp=None),
        dict(eventId="4", kind="RAW_ERROR", summary="", source="runtime", timestamp=None),
    ]


def _checkpoint(ws, *, rows=None, parent_task_id="desktop-parent", interactions_cap=None):
    module = seam()
    kwargs = dict(
        parent_task_id=parent_task_id,
        parent_run_id=f"{parent_task_id}:native",
        parent_anchor_event_id="2",
        workspace_path=str(ws),
        rows=_rows() if rows is None else rows,
    )
    return module.build_conversation_checkpoint(**kwargs)


# ======================================================================================
# C1 -- the checkpoint itself
# ======================================================================================


class TestCheckpointBuildAndIdentity(unittest.TestCase):
    def test_build_records_only_non_empty_summaries_with_digest(self):
        import hashlib

        cp = _checkpoint(pathlib.Path(".").resolve())
        assert [i.text for i in cp.interactions] == [
            "Fix the login bug", "The bug is in auth.py, the token check", "Use the v2 endpoint, not v1",
        ]
        assert [i.kind for i in cp.interactions] == ["USER_INTENT", "assistant_stream", "INBOX_STEER"]
        # The parent-history digest is the SAME formula the desktop lineage record uses.
        assert cp.parent_history_digest == hashlib.sha256(
            json.dumps(_rows(), ensure_ascii=False, sort_keys=True).encode("utf-8")
        ).hexdigest()
        # Identity only: the digest is over the canonical body and reproducible.
        assert cp.digest == _checkpoint(pathlib.Path(".").resolve()).digest

    def test_empty_rows_are_allowed_and_stated(self):
        cp = _checkpoint(pathlib.Path(".").resolve(), rows=[])
        assert cp.interactions == ()
        material = seam().render_inheritance_material(cp)
        assert len(material) == 1 and "0 recorded interactions" in material[0].text

    def test_interactions_cap_keeps_the_tail_and_states_the_overflow(self):
        module = seam()
        rows = [
            dict(eventId=str(n), kind="assistant_stream", summary=f"turn {n}", source="presentation", timestamp=None)
            for n in range(module.MAX_INTERACTIONS + 3)
        ]
        cp = _checkpoint(pathlib.Path(".").resolve(), rows=rows)
        assert len(cp.interactions) == module.MAX_INTERACTIONS
        assert cp.interactions[-1].text == f"turn {module.MAX_INTERACTIONS + 2}"
        assert cp.interactions[0].text == "turn 3"
        assert cp.omitted_older_count == 3

    def test_text_truncation_is_measured_in_bytes_and_flagged(self):
        module = seam()
        long_text = "x" * (module.MAX_INTERACTION_TEXT_BYTES + 100)
        rows = [dict(eventId="1", kind="assistant_stream", summary=long_text, source="presentation", timestamp=None)]
        cp = _checkpoint(pathlib.Path(".").resolve(), rows=rows)
        assert cp.interactions[0].truncated is True
        assert len(cp.interactions[0].text.encode("utf-8")) <= module.MAX_INTERACTION_TEXT_BYTES

    def test_total_bytes_cap_drops_the_oldest_interactions(self):
        module = seam()
        per = module.MAX_INTERACTION_TEXT_BYTES
        rows = [
            dict(eventId=str(n), kind="assistant_stream", summary="y" * (per - 64), source="presentation", timestamp=None)
            for n in range(module.MAX_INTERACTIONS + 6)
        ]
        cp = _checkpoint(pathlib.Path(".").resolve(), rows=rows)
        body = cp.to_dict()
        body.pop("digest")
        assert len(json.dumps(body, ensure_ascii=False, sort_keys=True).encode("utf-8")) <= module.MAX_CHECKPOINT_TOTAL_BYTES
        assert cp.omitted_older_count >= 1

    def test_write_is_atomic_and_load_round_trips_the_digest(self):
        module = seam()
        import tempfile

        root = pathlib.Path(tempfile.mkdtemp())
        path = root / module.CHECKPOINT_SIDECAR_NAME
        cp = _checkpoint(str(root))
        module.write_checkpoint(cp, path)
        loaded = module.load_checkpoint(path, expected_workspace=str(root))
        assert loaded == cp

    def test_load_refusals_are_typed(self):
        module = seam()
        import tempfile

        root = pathlib.Path(tempfile.mkdtemp())
        path = root / module.CHECKPOINT_SIDECAR_NAME
        with pytest.raises(module.CheckpointRefused) as missing:
            module.load_checkpoint(path)
        assert missing.value.code == "INHERITANCE_MISSING"

        path.write_text("{not json", encoding="utf-8")
        with pytest.raises(module.CheckpointRefused) as malformed:
            module.load_checkpoint(path)
        assert malformed.value.code == "INHERITANCE_MALFORMED"

        cp = _checkpoint(str(root))
        module.write_checkpoint(cp, path)
        forged = json.loads(path.read_text(encoding="utf-8"))
        forged["interactions"][0]["text"] = "forged parent text"
        path.write_text(json.dumps(forged), encoding="utf-8")
        with pytest.raises(module.CheckpointRefused) as tampered:
            module.load_checkpoint(path)
        assert tampered.value.code == "INHERITANCE_DIGEST_MISMATCH"

        other = _checkpoint(str(root / "elsewhere"), parent_task_id="desktop-other")
        module.write_checkpoint(other, path)
        with pytest.raises(module.CheckpointRefused) as crossed:
            module.load_checkpoint(path, expected_workspace=str(root))
        assert crossed.value.code == "INHERITANCE_WORKSPACE_MISMATCH"

        version_flipped = cp.to_dict()
        version_flipped["format_version"] = 2
        module.write_checkpoint(_checkpoint(str(root)), path)  # restore a digest-valid file first
        raw = json.loads(path.read_text(encoding="utf-8"))
        raw["format_version"] = 99
        path.write_text(json.dumps(raw), encoding="utf-8")
        with pytest.raises(module.CheckpointRefused) as unsupported:
            module.load_checkpoint(path)
        assert unsupported.value.code == "INHERITANCE_FORMAT_UNSUPPORTED"

    def test_from_dict_refuses_a_dict_tamper(self):
        module = seam()
        cp = _checkpoint(pathlib.Path(".").resolve())
        forged = cp.to_dict()
        forged["interactions"][0]["text"] = "rewritten history"
        with pytest.raises(module.CheckpointRefused) as tampered:
            module.ConversationCheckpoint.from_dict(forged)
        assert tampered.value.code == "INHERITANCE_DIGEST_MISMATCH"


# ======================================================================================
# C2 -- the frame: Z3 material, protected prefix untouched
# ======================================================================================


def _loop(ws, checkpoint):
    from fakecore import FakeCore

    from zonghe_runtime.runtime.adapter import ScriptedModelAdapter
    from zonghe_runtime.runtime.authorizer import ActionAuthorizer
    from zonghe_runtime.runtime.broker import Broker
    from zonghe_runtime.runtime.context import TaskAuthoritySnapshot
    from zonghe_runtime.runtime.loop import RuntimeLoop
    from zonghe_runtime.runtime.workspace_tool_family import workspace_registry

    registry, catalogue = workspace_registry(ws)
    core = FakeCore.accepting_after(set(), permit_every_binding=True)
    authority = TaskAuthoritySnapshot(
        spec_ref="T-G04", spec_version=2, authority_revision="rev-1", criteria=(),
        allowed_paths=(".",), must_not_modify=(),
    )
    return RuntimeLoop(
        core=core, adapter=ScriptedModelAdapter([]),
        broker=Broker(registry=registry, authorizer=ActionAuthorizer(core=core),
                      adapter=catalogue["read_file"], adapters=catalogue),
        task_authority=authority,
        conversation_checkpoint=checkpoint,
    )


def _frame(loop):
    from zonghe_runtime.runtime.context import ContextEpoch, compile_context
    from zonghe_runtime.runtime.frontier import Frontier
    from zonghe_runtime.runtime.log import ExecutionLog

    log = ExecutionLog(run_id="g04-frame", start_wall_time=0.0)
    frontier = Frontier(run_id="g04-frame", terms=(), derived_under_authority_epoch=0)
    return compile_context(
        task=loop.task_authority, frontier=frontier, scheduled_step=None, motivated_by=None,
        epoch=ContextEpoch(), material=loop._working_material(log), budget=loop.context_budget,
    )


def _material(loop):
    from zonghe_runtime.runtime.log import ExecutionLog

    return loop._working_material(ExecutionLog(run_id="g04-material", start_wall_time=0.0))


class TestInheritanceJoinsZ3(unittest.TestCase):
    def test_parent_interactions_render_as_z3_observation_material(self):
        from zonghe_runtime.runtime.context import ZoneId

        ws = pathlib.Path(tempfile.mkdtemp())
        cp = _checkpoint(str(ws))
        loop = _loop(ws, cp)
        material = _material(loop)
        keys = [item.key for item in material]
        assert keys[0] == f"inheritance:parent:{cp.digest[:16]}"
        assert "inheritance:2:" in " ".join(keys), "anchor interaction must be keyed by its event id"
        joined = "\n".join(item.text for item in material)
        assert "Fix the login bug" in joined and "Use the v2 endpoint, not v1" in joined
        assert "no approval, permission, budget or settled effect is inherited" in joined
        frame = _frame(loop)
        z3 = frame.zone(ZoneId.Z3)
        assert "Fix the login bug" in z3.text
        assert '"trust":"OBSERVED_UNTRUSTED"' in z3.text, "inherited conversation is untrusted material"

    def test_protected_prefix_is_byte_identical_with_and_without_inheritance(self):
        from zonghe_runtime.runtime.context import ZoneId

        ws = pathlib.Path(tempfile.mkdtemp())
        loop_with = _loop(ws, _checkpoint(str(ws)))
        loop_without = _loop(ws, None)
        with_z = _frame(loop_with)
        without_z = _frame(loop_without)
        assert with_z.zone(ZoneId.Z0).hash == without_z.zone(ZoneId.Z0).hash
        assert with_z.zone(ZoneId.Z1).hash == without_z.zone(ZoneId.Z1).hash
        assert with_z.zone(ZoneId.Z3).hash != without_z.zone(ZoneId.Z3).hash

    def test_session_without_checkpoint_renders_no_inheritance_keys(self):
        ws = pathlib.Path(tempfile.mkdtemp())
        loop = _loop(ws, None)
        assert not [key for key in (item.key for item in _material(loop)) if key.startswith("inheritance:")]


# ======================================================================================
# C3 -- the real session: inheritance, restart recovery, refusal, isolation
# ======================================================================================


def _session(tmp_path, transport, checkpoint_path=None, *, build_checkpoint=False):
    """One child session against real Core. When `build_checkpoint`, a checkpoint for THIS
    session's workspace is built, written beside the test root, and passed by constructor."""
    from test_upg1_session_v05_composition import CORE, RUNTIME, bounds, native_files

    from zonghe_runtime.runtime.native_model import NativeModelAdapter
    from zonghe_runtime.runtime.providers import ProviderSpec, RateLimitProfile
    from zonghe_runtime.runtime.real_core_client_v05 import ResourceBounds
    from zonghe_runtime.runtime.session import RuntimeSession

    ws, host, profile = native_files(tmp_path)
    checkpoint_file = None
    checkpoint = None
    if build_checkpoint:
        module = seam()
        checkpoint = _checkpoint(str(ws))
        checkpoint_file = tmp_path / module.CHECKPOINT_SIDECAR_NAME
        module.write_checkpoint(checkpoint, checkpoint_file)
    spec = ProviderSpec(provider_id="native-v2", model="offline", base_url="https://example.invalid/v1",
                        api_key_env="UNUSED", streaming=False, rate_limit=RateLimitProfile(max_retries=0))
    model = NativeModelAdapter(spec, protocol="chat_completions", transport=transport,
                               credential_resolver=lambda _spec: "")
    session = RuntimeSession(
        core_root=CORE, runtime_root=RUNTIME, workspace=ws, meta_root=tmp_path / "meta",
        run_home=tmp_path / "state", native_host_config=host, tool_call_bounds=bounds(),
        model_request_bounds=ResourceBounds(requests=1, tool_calls=0, tokens=50, output_bytes=8192, wall_seconds=30),
        model=model, permission_profile=profile, use_workspace_catalogue=True,
        conversation_checkpoint_path=str(checkpoint_file) if checkpoint_file else (str(checkpoint_path) if checkpoint_path else None),
    )
    return session, ws, checkpoint, checkpoint_file


def _wire(replies, text="child done"):
    class _T:
        def __init__(self, replies):
            self.replies = list(replies)
            self.requests = []
            self.bodies = []

        def send(self, request, *, timeout_s):
            self.requests.append(request)
            self.bodies.append(request.body.decode("utf-8"))
            return _wire_response(self.replies.pop(0) if self.replies else text)
    return _T(replies)


def _wire_response(text):
    from zonghe_runtime.runtime.provider_transport import HttpResponse

    return HttpResponse(200, {}, json.dumps(
        {"choices": [{"message": {"role": "assistant", "content": text}, "finish_reason": "stop"}],
         "usage": {"prompt_tokens": 7, "completion_tokens": 3}}).encode())


class TestChildSessionInherits(unittest.TestCase):
    def test_followup_child_first_request_carries_parent_conversation_and_boundary(self):
        module = seam()
        tmp = pathlib.Path(tempfile.mkdtemp())
        wire = _wire(["child done"])
        session, _, cp, path = _session(tmp, wire, build_checkpoint=True)
        try:
            session.open(spec_ref="T-NATIVE-SESSION", idempotency_key="g04-inherit")
            occupied = session.core.budget_view()["occupied"]
            assert occupied["requests"] == 0 and occupied["tool_calls"] == 0, (
                "a freshly opened child starts with an EMPTY budget: nothing settled by the parent "
                "may be replayed into it"
            )
            result = session.execute_loop()
            assert result.outcome.value == "RESPONSE_ENDED"
            request_text = wire.bodies[0]
            assert "Fix the login bug" in request_text
            assert "Use the v2 endpoint, not v1" in request_text, "the correction must be inherited"
            assert "no approval, permission, budget or settled effect is inherited" in request_text
            # G04.3: the checkpoint is read-only material -- the child run changed nothing.
            assert module.load_checkpoint(path).digest == cp.digest
        finally:
            session.close()

    def test_restart_recovers_the_same_checkpoint_identity(self):
        tmp = pathlib.Path(tempfile.mkdtemp())
        wire = _wire(["child done"])
        session, ws, cp, path = _session(tmp, wire, build_checkpoint=True)
        try:
            session.open(spec_ref="T-NATIVE-SESSION", idempotency_key="g04-restart")
            result = session.execute_loop()
            assert result.outcome.value == "RESPONSE_ENDED"
        finally:
            session.close()
        from test_upg1_session_v05_composition import CORE, RUNTIME, bounds

        from zonghe_runtime.runtime.native_model import NativeModelAdapter
        from zonghe_runtime.runtime.providers import ProviderSpec, RateLimitProfile
        from zonghe_runtime.runtime.real_core_client_v05 import ResourceBounds
        from zonghe_runtime.runtime.session import RuntimeSession

        spec = ProviderSpec(provider_id="native-v2", model="offline", base_url="https://example.invalid/v1",
                            api_key_env="UNUSED", streaming=False, rate_limit=RateLimitProfile(max_retries=0))
        wire2 = _wire(["again done"])
        model2 = NativeModelAdapter(spec, protocol="chat_completions", transport=wire2,
                                    credential_resolver=lambda _spec: "")
        reopened = RuntimeSession(
            core_root=CORE, runtime_root=RUNTIME, workspace=ws, meta_root=tmp / "meta",
            run_home=tmp / "state", native_host_config=tmp / "host.json", tool_call_bounds=bounds(),
            model_request_bounds=ResourceBounds(requests=1, tool_calls=0, tokens=50, output_bytes=8192, wall_seconds=30),
            model=model2, use_workspace_catalogue=True,
            conversation_checkpoint_path=str(path),
        )
        try:
            reopened.open(spec_ref="T-NATIVE-SESSION", idempotency_key="g04-restart")
            assert reopened.conversation_checkpoint is not None
            assert reopened.conversation_checkpoint.digest == cp.digest, (
                "the reopened run must recover the SAME checkpoint identity, not a rebuilt one"
            )
            # The recovered checkpoint renders byte-identically to the original build.
            from zonghe_runtime.runtime.conversation_checkpoint import (
                render_inheritance_material,
            )

            assert (render_inheritance_material(reopened.conversation_checkpoint)
                    == render_inheritance_material(cp))
            # The run already reached its durable terminal state, so the reopen correctly makes
            # no model request; the inheritance identity is what the restart had to recover.
            result = reopened.execute_loop()
            assert result.outcome.value == "RESPONSE_ENDED"
        finally:
            reopened.close()

    def test_tampered_checkpoint_refuses_before_the_core_run_exists(self):
        tmp = pathlib.Path(tempfile.mkdtemp())
        wire = _wire(["never called"])
        # Only for fixtures: the workspace/host the refusal test reuses. Never opened.
        _, ws, cp, path = _session(tmp, wire, build_checkpoint=True)
        forged = cp.to_dict()
        forged["interactions"][0]["text"] = "forged parent instruction"
        path.write_text(json.dumps(forged), encoding="utf-8")
        from test_upg1_session_v05_composition import CORE, RUNTIME, bounds

        from zonghe_runtime.runtime.real_core_client_v05 import ResourceBounds
        from zonghe_runtime.runtime.session import RuntimeSession, SessionRefused

        reforged = RuntimeSession(
            core_root=CORE, runtime_root=RUNTIME, workspace=ws, meta_root=tmp / "meta",
            run_home=tmp / "state", native_host_config=None, tool_call_bounds=bounds(),
            model_request_bounds=ResourceBounds(requests=1, tool_calls=0, tokens=50, output_bytes=8192, wall_seconds=30),
            model=None, use_workspace_catalogue=True,
            conversation_checkpoint_path=str(path),
        )
        try:
            with pytest.raises(SessionRefused) as refused:
                reforged.open(spec_ref="T-NATIVE-SESSION", idempotency_key="g04-tamper")
            assert "INHERITANCE_DIGEST_MISMATCH" in str(refused.value)
            assert reforged.run_id == "", "the refusal must happen BEFORE Core creates the run"
        finally:
            reforged.close()

    def test_missing_and_cross_project_checkpoints_refuse_by_name(self):
        module = seam()
        from zonghe_runtime.runtime.session import SessionRefused

        tmp = pathlib.Path(tempfile.mkdtemp())
        wire = _wire(["never called"])
        session, _, _, _ = _session(tmp, wire, checkpoint_path=str(tmp / "absent" / seam().CHECKPOINT_SIDECAR_NAME))
        try:
            with pytest.raises(SessionRefused) as missing:
                session.open(spec_ref="T-NATIVE-SESSION", idempotency_key="g04-missing")
            assert "INHERITANCE_MISSING" in str(missing.value)
        finally:
            session.close()

        tmp2 = pathlib.Path(tempfile.mkdtemp())
        wire2 = _wire(["never called either"])
        # Only for fixtures; never opened.
        _, ws2, _, _ = _session(tmp2, wire2)
        path2 = tmp2 / module.CHECKPOINT_SIDECAR_NAME
        # A checkpoint written for a DIFFERENT workspace must not admit this child.
        module.write_checkpoint(
            seam().build_conversation_checkpoint(
                parent_task_id="desktop-elsewhere", parent_run_id="desktop-elsewhere:native",
                parent_anchor_event_id="1", workspace_path=str(tmp2 / "another-project"),
                rows=_rows()),
            path2,
        )
        from test_upg1_session_v05_composition import CORE, RUNTIME, bounds

        from zonghe_runtime.runtime.real_core_client_v05 import ResourceBounds
        from zonghe_runtime.runtime.session import RuntimeSession

        crossed = RuntimeSession(
            core_root=CORE, runtime_root=RUNTIME, workspace=ws2, meta_root=tmp2 / "meta",
            run_home=tmp2 / "state", native_host_config=None, tool_call_bounds=bounds(),
            model_request_bounds=ResourceBounds(requests=1, tool_calls=0, tokens=50, output_bytes=8192, wall_seconds=30),
            model=None, use_workspace_catalogue=True,
            conversation_checkpoint_path=str(path2),
        )
        try:
            with pytest.raises(SessionRefused) as refused:
                crossed.open(spec_ref="T-NATIVE-SESSION", idempotency_key="g04-cross")
            assert "INHERITANCE_WORKSPACE_MISMATCH" in str(refused.value)
        finally:
            crossed.close()


if __name__ == "__main__":  # pragma: no cover
    unittest.main()


# ======================================================================================
# G04 v2 structured sections / compatibility / expiry / trust-anchor binding
# ======================================================================================


class TestV2StructuredSections(unittest.TestCase):
    def test_v2_sections_are_digest_bound_and_render_as_advisory(self):
        module = seam()
        ws = pathlib.Path(tempfile.mkdtemp())
        cp = module.build_conversation_checkpoint(
            parent_task_id="T-P", parent_run_id="T-P:native", parent_anchor_event_id="1",
            workspace_path=str(ws), rows=_rows(),
            decisions=[dict(eventId="1", text="use v2 endpoint")],
            corrections=[dict(eventId="3", kind="INBOX_APPLIED", text="use v2, not v1")],
            pending_items=[dict(kind="question", identity="q1", state="PENDING")],
            artifact_refs=[dict(artifactId="artifact:resp", sizeBytes=8, sha256="sha256:abc")],
            source_refs=[dict(kind="history_digest", identity="deadbeef")],
            expires_at="2999-01-01T00:00:00Z")
        assert cp.format_version == 2
        body = cp.to_dict()
        assert body["decisions"] and body["artifact_refs"] and body["expires_at"]
        # Re-loading verifies the SAME digest (the sections are bound into it).
        loaded = module.ConversationCheckpoint.from_dict(body)
        assert loaded == cp
        text = "\n".join(m.text for m in module.render_inheritance_material(loaded))
        assert "parent decision" in text and "parent correction" in text
        assert "parent pending item" in text and "parent artifact ref" in text
        assert "ADVISORY" in text and "referencing an artifact does NOT grant read access" in text
        # A tampered section is refused by digest, never silently accepted.
        forged = dict(body)
        forged["decisions"] = [dict(eventId="1", text="forged decision")]
        with pytest.raises(module.CheckpointRefused) as refused:
            module.ConversationCheckpoint.from_dict(forged)
        assert refused.value.code == "INHERITANCE_DIGEST_MISMATCH"

    def test_v1_checkpoint_is_explicitly_degraded_never_silently_upgraded(self):
        module = seam()
        ws = pathlib.Path(tempfile.mkdtemp())
        v1 = module.build_conversation_checkpoint(
            parent_task_id="T-P", parent_run_id="T-P:native", parent_anchor_event_id=None,
            workspace_path=str(ws), rows=_rows(), format_version=1)
        assert v1.format_version == 1
        assert not any(key in v1.to_dict() for key in
                       ("decisions", "corrections", "pending_items", "artifact_refs", "expires_at"))
        loaded = module.ConversationCheckpoint.from_dict(v1.to_dict())
        assert loaded.format_version == 1, "v1 is NOT rewritten to v2"
        text = "\n".join(m.text for m in module.render_inheritance_material(loaded))
        assert "DEGRADED v2" in text and "structured sections UNAVAILABLE" in text
        assert "parent decision" not in text

    def test_expired_checkpoint_is_refused_by_name(self):
        module = seam()
        import tempfile as tf
        ws = pathlib.Path(tf.mkdtemp())
        cp = module.build_conversation_checkpoint(
            parent_task_id="T-P", parent_run_id="T-P:native", parent_anchor_event_id=None,
            workspace_path=str(ws), rows=_rows(), expires_at="2000-01-01T00:00:00Z")
        path = pathlib.Path(tf.mkdtemp()) / module.CHECKPOINT_SIDECAR_NAME
        module.write_checkpoint(cp, path)
        with pytest.raises(module.CheckpointRefused) as expired:
            module.load_checkpoint(path, expected_workspace=str(ws))
        assert expired.value.code == "INHERITANCE_EXPIRED"
        # A v1 checkpoint with no expiry stays UNKNOWN (no field guessed as valid forever).
        v1 = module.build_conversation_checkpoint(
            parent_task_id="T-P", parent_run_id="T-P:native", parent_anchor_event_id=None,
            workspace_path=str(ws), rows=_rows(), format_version=1)
        path2 = path.parent / "v1.json"
        module.write_checkpoint(v1, path2)
        assert module.load_checkpoint(path2, expected_workspace=str(ws)).format_version == 1


class TestNoEffectReplayOrPermissionTightening(unittest.TestCase):
    def test_checkpoint_never_carries_effect_approval_or_budget_state(self):
        module = seam()
        import tempfile as tf
        ws = pathlib.Path(tf.mkdtemp())
        cp = module.build_conversation_checkpoint(
            parent_task_id="T-P", parent_run_id="T-P:native", parent_anchor_event_id=None,
            workspace_path=str(ws), rows=_rows(),
            decisions=[dict(eventId="1", text="user decision")],
            corrections=[dict(eventId="3", kind="INBOX_APPLIED", text="correction")])
        blob = json.dumps(cp.to_dict())
        for forbidden in ("approval", "permission", "budget", "settled", "UNKNOWN_EFFECT",
                          "effect_receipt", "authority_revision", "confirmed_by_user"):
            assert forbidden not in blob, (
                f"{forbidden} must never be carried by an inheritance checkpoint")
        # Permission tightening: a checkpoint bound to a DIFFERENT workspace is refused
        # (the child's Core scope is narrower, never widened by inherited material).
        other = pathlib.Path(tf.mkdtemp())
        path = pathlib.Path(tf.mkdtemp()) / module.CHECKPOINT_SIDECAR_NAME
        module.write_checkpoint(cp, path)
        with pytest.raises(module.CheckpointRefused) as refused:
            module.load_checkpoint(path, expected_workspace=str(other))
        assert refused.value.code == "INHERITANCE_WORKSPACE_MISMATCH"


class TestV2SectionBounds(unittest.TestCase):
    def test_oversized_structured_sections_refuse_by_name(self):
        module = seam()
        import tempfile as tf
        ws = pathlib.Path(tf.mkdtemp())
        huge = [dict(eventId=str(i), text="x" * 512) for i in range(40)]
        with pytest.raises(module.CheckpointRefused) as refused:
            module.build_conversation_checkpoint(
                parent_task_id="T-P", parent_run_id="T-P:native", parent_anchor_event_id=None,
                workspace_path=str(ws), rows=_rows(), decisions=huge)
        assert refused.value.code == "CHECKPOINT_SECTIONS_TOO_LARGE"


def test_independent_cli_restores_api_created_lineage_without_reexecution(tmp_path):
    import hashlib
    import os
    import subprocess

    from test_gap_g02_confirmation_flow import _chat, _fixture_server
    from test_upg6_native_backend import wait_snapshot
    from test_upg6_native_config import config_value, save_config
    from zonghe_runtime.desktop.local_channel import LocalChannelServer
    from zonghe_runtime.desktop.native_config import load_native_backend
    from zonghe_runtime.desktop.service import DesktopService

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    server, requests = _fixture_server([
        _chat(text="parent public response"), _chat(text="child public response")])
    state = tmp_path / "service"
    native = tmp_path / "native"
    configuration = save_config(tmp_path, config_value(workspace, f"http://127.0.0.1:{server.server_port}/v1"))
    operations = []
    evidence = pathlib.Path(os.environ.get("G01_G22_EVIDENCE_DIR", str(tmp_path)))
    environment = dict(os.environ, PYTHONPATH=str(REPO_ROOT / "src"), PYTHONUTF8="1", PYTHONIOENCODING="utf-8")

    def cli(tag, *arguments, code=0):
        argv = [sys.executable, "-B", "-m", "zonghe_runtime.runtime.native_cli",
                "--state-root", str(state), "--request-id", "history-cli-" + tag, *arguments]
        completed = subprocess.run(argv, cwd=REPO_ROOT, env=environment, capture_output=True, timeout=20)
        (evidence / ("G04H-" + tag + ".stdout")).write_bytes(completed.stdout)
        (evidence / ("G04H-" + tag + ".stderr")).write_bytes(completed.stderr)
        response = json.loads(completed.stdout)
        operations.append(dict(argv=argv, cwd=str(REPO_ROOT), exit_code=completed.returncode,
            response=response, stdout_sha256=hashlib.sha256(completed.stdout).hexdigest(),
            stderr_sha256=hashlib.sha256(completed.stderr).hexdigest()))
        assert completed.returncode == code, response
        return response

    try:
        with DesktopService(state_root=state, backend=load_native_backend(configuration, native)) as first:
            started = first.handle(dict(requestId="history-parent", method="workbench.start",
                payload=dict(workspacePath=str(workspace), prompt="read-only: parent history goal")))
            assert started["ok"], started
            parent = wait_snapshot(first, lambda s: s["header"]["responseEnded"])
            parent_id = parent["activeSessionId"]
            parent_artifact = parent["artifacts"][0]["artifactId"]
            child_start = first.handle(dict(requestId="history-child", method="workbench.submitMessage",
                payload=dict(kind="follow_up", content="read-only: continue parent point two")))
            assert child_start["ok"], child_start
            child_id = child_start["result"]["taskId"]
            child = wait_snapshot(first, lambda s: s["activeSessionId"] == child_id and s["header"]["responseEnded"])
            assert child["lineage"]["parentTaskId"] == parent_id
            frame = json.dumps(requests[1], ensure_ascii=False)
            assert "parent history goal" in frame and "parent public response" in frame
            checkpoint_path = native / "tasks" / child_id.removeprefix("desktop-") / seam().CHECKPOINT_SIDECAR_NAME
            checkpoint_bytes = checkpoint_path.read_bytes()
            checkpoint = json.loads(checkpoint_bytes)
            assert checkpoint["digest"] == child["lineage"]["checkpointDigest"]
            assert checkpoint["parent_run_id"] == parent["header"]["runId"]
            assert len(requests) == 2
        authority_before = {path.relative_to(native).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in native.glob("tasks/*/authority-v05.sqlite3")}
        assert len(authority_before) == 2
        with DesktopService(state_root=state, backend=load_native_backend(configuration, native)) as reopened:
            with LocalChannelServer(reopened):
                restored = cli("status", "status")["result"]
                assert restored["activeSessionId"] == child_id and restored["lineage"] == child["lineage"]
                assert checkpoint_path.read_bytes() == checkpoint_bytes
                assert cli("parent", "select", parent_id)["ok"]
                historical = cli("parent-status", "status")["result"]
                assert historical["header"]["runId"] == parent["header"]["runId"]
                assert historical["timeline"]["rows"] == parent["timeline"]["rows"]
                read = cli("artifact", "artifact", parent_artifact)
                assert read["ok"] and read["result"]["content"] == "parent public response"
                assert cli("unknown", "select", "../../foreign", code=2)["error"]["code"] == "UNKNOWN_SESSION"
                assert cli("bad-anchor", "fork", "--from-event", "unknown-anchor", code=2)["error"]["code"] == "UNKNOWN_HISTORY_EVENT"
                assert cli("ended", "resume", code=2)["error"]["code"] == "TASK_ENDED_NEW_ADMISSION_REQUIRED"
                after_refusals = cli("after-refusals", "status")["result"]
                assert after_refusals["timeline"]["rows"] == parent["timeline"]["rows"]
                assert checkpoint_path.read_bytes() == checkpoint_bytes
                assert len(requests) == 2
                assert len(list(native.glob("tasks/*/authority-v05.sqlite3"))) == 2
        assert {path.relative_to(native).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in native.glob("tasks/*/authority-v05.sqlite3")} == authority_before
    finally:
        (evidence / "G04-CLI-HISTORY.json").write_text(json.dumps(dict(
            scope="API-created baseline, independent CLI history/restart/refusals only; NOT CLI creating follow_up/fork acceptance",
            operations=operations), ensure_ascii=False, indent=2), encoding="utf-8")
        server.shutdown()
        server.server_close()
