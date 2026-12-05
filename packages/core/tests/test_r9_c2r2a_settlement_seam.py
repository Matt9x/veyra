"""R9 C2-R2A — the external settlement seam: extraction equivalence, security bindings,
and the FileWriteAdapter end-to-end case.

**What this suite proves.**

1. *Extraction equivalence.* The seam shares the internal path's semantics — the moved
   `settlement_outcome_for` (one owner for what a result means as a settlement) and the
   `file_locator` grammar (one owner for `file:<rel>#<hash>`) — and an externally settled
   write carries the same settlement/Observation semantics an internal `apply_patch` write
   produces for the same facts. Where provenance honestly differs (the tool that executed),
   the comparison is normalized, not blind.

2. *Security bindings.* Every load-bearing identity Core can validate, it does validate:
   unknown invocation, wrong run, wrong tool/args/effect-class/binding, refused
   authorization, permission re-evaluation, path portability. The hard rule is
   constructive: `settle` can only reach `record_observation` through a row Core itself
   recorded at authorize time, so an invocation Core never authorized has no row and no
   route in.

3. *Replay.* Same invocation + same facts + unchanged world -> the SAME settlement,
   idempotent, no second Observation. A conflicting result or a changed world fails closed.
   A crash between the settled row and the observation append also fails closed (the row
   is written first, so a replay refuses rather than duplicating evidence).

4. *The FileWriteAdapter end-to-end case.* Authorize (recorded) -> effect executes once in
   the workspace -> settle -> Core Observation -> Core-derived canonical locator ->
   `evidence_resolution` matches it with the verifier's own locator semantics ->
   `bind_evidence` mints the canonical `EvidenceRecord` -> the record is admissible and
   reaches `RuleVerifier`. The verdict's remaining gates are Core's business; what may NOT
   happen is MORE_EVIDENCE-because-no-observation-exists.
"""

from __future__ import annotations

import hashlib
import pathlib

import pytest

from veritas import evidence_resolution, settlement as core_settlement
from veritas import settlement_seam as seam
from veritas import verifier as core_verifier
from veritas.contracts import (
    Capability,
    Observation,
    ObservationStatus,
    PermissionProfileV2,
    PermissionRule,
    SideEffectOutcome,
    TaskSpec,
)
from veritas.evidence_validity import EvidenceContext
from veritas.settlement import EffectClass, SettlementState
from veritas.settlement_seam import (
    EffectSettlement,
    SettledEffect,
    SettlementRefused,
    expected_binding_digest,
)
from veritas.state import RunState
from veritas.store import StateStore
from veritas.tools import ToolRuntime


# ======================================================================================
# Fixtures
# ======================================================================================


ALLOW_WRITE_PROFILE = PermissionProfileV2(
    rules=[PermissionRule(capabilities=[Capability("write")], authorization="allow")]
)


def _digest(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def _world(tmp_path: pathlib.Path, *, profile=ALLOW_WRITE_PROFILE, run_id="run-1"):
    """One run's world: store + run state + spec + seam over a shared workspace."""
    workspace = tmp_path / "workspace"
    workspace.mkdir(parents=True)
    store = StateStore(tmp_path / "state.sqlite3")
    state = RunState(run_id=run_id, task_id="T-C2R2A", current_goal="settle effects")
    store.create_run(state)
    spec = TaskSpec.model_validate(
        {
            "task_id": "T-C2R2A",
            "spec_version": 2,
            "repo_root": str(workspace),
            "request": "settle effects",
            "success_conditions": [
                {
                    "criterion_id": "C-1",
                    "description": "the file exists with the agreed content",
                    "evidence_method": "read_file",
                    "evidence_paths": ["effect.txt"],
                }
            ],
        }
    )
    seam_service = EffectSettlement(
        store=store, spec=spec, state=state, workspace_root=workspace,
        profile=profile, correlation_id="corr",
    )
    return workspace, store, state, spec, seam_service


def _authorize(
    service: EffectSettlement, *, invocation_id="inv-1", tool="file_writer",
    effect_class="RECONCILABLE_WRITE", args_digest="args-A", decision="allow",
):
    binding = expected_binding_digest(tool, args_digest)
    service.record_authorized_invocation(
        invocation_id=invocation_id, tool=tool, effect_class=effect_class,
        args_digest=args_digest, binding_digest=binding, decision=decision,
    )
    return binding


def _settle(
    service: EffectSettlement, workspace: pathlib.Path, *, content=b"effect body\n",
    invocation_id="inv-1", tool="file_writer", effect_class="RECONCILABLE_WRITE",
    args_digest="args-A", outcome="SUCCEEDED", paths=("effect.txt",), write=True,
    error_class=None,
):
    if write:
        for relative in paths:
            target = workspace / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(content)
    request = SettledEffect(
        invocation_id=invocation_id, tool=tool, effect_class=effect_class,
        args_digest=args_digest,
        binding_digest=expected_binding_digest(tool, args_digest),
        outcome=outcome, affected_paths=list(paths), error_class=error_class,
    )
    return service.settle(request, authority_epoch=0)


def _observations(store: StateStore, run_id: str) -> list[Observation]:
    return evidence_resolution.observations_from(store, run_id)


# ======================================================================================
# 1. Extraction equivalence
# ======================================================================================


class TestExtractionEquivalence:
    def test_settlement_outcome_table_is_unchanged_at_one_owner(self):
        """The full decision table, at the moved owner, with the words the runner used."""
        observation = lambda status, side: Observation(  # noqa: E731
            invocation_id="i", tool="t", status=status, side_effect_outcome=side
        )
        assert core_settlement.settlement_outcome_for(
            EffectClass.RECONCILABLE_WRITE,
            observation(ObservationStatus.DENIED, SideEffectOutcome.NONE),
        ) == ("not_applied", "authorisation refused, so nothing was executed")
        assert core_settlement.settlement_outcome_for(
            EffectClass.PURE_READ,
            observation(ObservationStatus.OUTCOME_UNKNOWN, SideEffectOutcome.UNKNOWN),
        )[0] == "OUTCOME_UNKNOWN"
        assert core_settlement.settlement_outcome_for(
            EffectClass.NON_IDEMPOTENT_COMMAND,
            observation(ObservationStatus.FAILED, SideEffectOutcome.NONE),
        )[0] == "OUTCOME_UNKNOWN"
        assert core_settlement.settlement_outcome_for(
            EffectClass.RECONCILABLE_WRITE,
            observation(ObservationStatus.SUCCEEDED, SideEffectOutcome.NONE),
        )[0] == "applied"
        assert core_settlement.settlement_outcome_for(
            EffectClass.RECONCILABLE_WRITE,
            observation(ObservationStatus.FAILED, SideEffectOutcome.PARTIAL),
        )[0] == "OUTCOME_UNKNOWN"
        assert core_settlement.settlement_outcome_for(
            EffectClass.RECONCILABLE_WRITE,
            observation(ObservationStatus.FAILED, SideEffectOutcome.NONE),
        )[0] == "not_applied"

    def test_runner_delegates_to_the_owner(self):
        """The runner keeps its call sites; its answer IS the owner's answer."""
        from veritas import runner

        observation = Observation(
            invocation_id="i", tool="t", status=ObservationStatus.SUCCEEDED,
            side_effect_outcome=SideEffectOutcome.APPLIED,
        )
        assert runner._settlement_outcome(
            EffectClass.RECONCILABLE_WRITE, observation
        ) == core_settlement.settlement_outcome_for(EffectClass.RECONCILABLE_WRITE, observation)

    def test_internal_write_and_seam_settle_produce_the_same_settlement_semantics(self, tmp_path):
        """The load-bearing equivalence: an internal apply_patch write and an external
        settlement of the same effect agree on every settlement-bearing field -- status,
        side effect, locator grammar, content hash of the actual bytes, affected files,
        and the changes row keyed by path."""
        internal_ws = tmp_path / "internal"
        internal_ws.mkdir()
        runtime = ToolRuntime(internal_ws, allow_writes=True)
        content = "effect body\n"
        internal = runtime.call(
            "apply_patch", {"changes": [{"op": "create", "path": "effect.txt", "content": content}]}
        )
        assert internal.status is ObservationStatus.SUCCEEDED

        workspace, store, state, spec, service = _world(tmp_path / "external")
        _authorize(service)
        result = _settle(service, workspace, content=content.encode("utf-8"))
        external = _observations(store, state.run_id)[0]

        assert result.outcome == "applied"
        assert result.settlement_state == "SETTLED"
        # Status and side effect: the same words for the same fact.
        assert external.status is ObservationStatus.SUCCEEDED
        assert internal.status is external.status
        assert external.side_effect_outcome is SideEffectOutcome.APPLIED
        assert internal.side_effect_outcome is external.side_effect_outcome
        # Locator grammar and content identity: same spelling, same hash of the same bytes.
        expected_hash = _digest(content.encode("utf-8"))
        assert external.evidence_refs == [f"file:effect.txt#{expected_hash}"]
        # The internal patch also carries a `patch:` ref -- an artifact only a patch
        # produces. The FILE locators, which evidence binding consumes, must agree.
        assert [ref for ref in internal.evidence_refs if ref.startswith("file:")] == external.evidence_refs
        assert external.affected_files == ["effect.txt"] == internal.affected_files
        # Changes rows keyed by path carry the same after-hash (provenance fields an
        # internal patch legitimately has and an external create does not are excluded).
        internal_by_path = {row["path"]: row for row in internal.data["changes"]}
        external_by_path = {row["path"]: row for row in external.data["changes"]}
        assert internal_by_path["effect.txt"]["after_hash"] == external_by_path["effect.txt"]["after_hash"]
        # And the settlement conclusion is answered by the ONE owner for both.
        assert core_settlement.settlement_outcome_for(
            EffectClass.RECONCILABLE_WRITE, internal
        ) == core_settlement.settlement_outcome_for(EffectClass.RECONCILABLE_WRITE, external)

    def test_capability_table_is_single_sourced(self):
        from veritas import zr_abi

        assert zr_abi.CAPABILITY_BY_EFFECT is seam.CAPABILITY_BY_EFFECT


# ======================================================================================
# 2. Security bindings (S1-S6 at the seam)
# ======================================================================================


class TestSecurityBindings:
    def test_s1_unknown_invocation_is_refused(self, tmp_path):
        workspace, store, state, spec, service = _world(tmp_path)
        request = SettledEffect(
            invocation_id="inv-never-authorized", tool="file_writer",
            effect_class="RECONCILABLE_WRITE", args_digest="args-A",
            binding_digest=expected_binding_digest("file_writer", "args-A"),
            outcome="SUCCEEDED", affected_paths=["effect.txt"],
        )
        with pytest.raises(SettlementRefused) as excinfo:
            service.settle(request, authority_epoch=0)
        assert excinfo.value.code == "UNKNOWN_INVOCATION"
        assert _observations(store, state.run_id) == []

    def test_s2_settlement_is_bound_to_its_own_run(self, tmp_path):
        """A row recorded in one run's store is invisible to another run's seam."""
        _, store_a, state_a, _, service_a = _world(tmp_path / "a")
        _authorize(service_a)
        workspace_b, store_b, state_b, _, service_b = _world(tmp_path / "b")
        request = SettledEffect(
            invocation_id="inv-1", tool="file_writer",
            effect_class="RECONCILABLE_WRITE", args_digest="args-A",
            binding_digest=expected_binding_digest("file_writer", "args-A"),
            outcome="SUCCEEDED", affected_paths=["effect.txt"],
        )
        (workspace_b / "effect.txt").write_bytes(b"effect body\n")
        with pytest.raises(SettlementRefused) as excinfo:
            service_b.settle(request, authority_epoch=0)
        assert excinfo.value.code == "UNKNOWN_INVOCATION"
        assert _observations(store_a, state_a.run_id) == []
        assert _observations(store_b, state_b.run_id) == []

    def test_s3_identity_disagreement_with_the_recorded_authorization_is_refused(self, tmp_path):
        workspace, store, state, spec, service = _world(tmp_path)
        _authorize(service)
        base = {
            "invocation_id": "inv-1", "effect_class": "RECONCILABLE_WRITE",
            "outcome": "SUCCEEDED", "affected_paths": ["effect.txt"],
        }
        (workspace / "effect.txt").write_bytes(b"effect body\n")
        for field, value in [
            ("tool", "other_tool"),
            ("args_digest", "args-B"),
            ("effect_class", "PURE_READ"),
        ]:
            fields = {
                "tool": "file_writer", "args_digest": "args-A",
                "binding_digest": expected_binding_digest("file_writer", "args-A"),
                **base, field: value,
            }
            request = SettledEffect(**fields)
            with pytest.raises(SettlementRefused) as excinfo:
                service.settle(request, authority_epoch=0)
            assert excinfo.value.code == "SETTLEMENT_CONFLICT", field
        assert _observations(store, state.run_id) == []

    def test_s4_tampered_binding_digest_is_refused(self, tmp_path):
        workspace, store, state, spec, service = _world(tmp_path)
        _authorize(service)
        (workspace / "effect.txt").write_bytes(b"effect body\n")
        request = SettledEffect(
            invocation_id="inv-1", tool="file_writer", effect_class="RECONCILABLE_WRITE",
            args_digest="args-A", binding_digest="0" * 32,
            outcome="SUCCEEDED", affected_paths=["effect.txt"],
        )
        with pytest.raises(SettlementRefused) as excinfo:
            service.settle(request, authority_epoch=0)
        assert excinfo.value.code == "SETTLEMENT_CONFLICT"
        # ...and the same tamper cannot even enter the authorization memory.
        service_two = _world(tmp_path / "two")[4]
        with pytest.raises(SettlementRefused):
            service_two.record_authorized_invocation(
                invocation_id="inv-9", tool="file_writer",
                effect_class="RECONCILABLE_WRITE", args_digest="args-A",
                binding_digest="f" * 32, decision="allow",
            )
        assert _observations(store, state.run_id) == []

    def test_s5_a_criterion_id_cannot_enter_the_request_shape(self):
        with pytest.raises(Exception):
            SettledEffect.model_validate(
                {
                    "invocation_id": "inv-1", "tool": "file_writer",
                    "effect_class": "RECONCILABLE_WRITE", "args_digest": "args-A",
                    "binding_digest": expected_binding_digest("file_writer", "args-A"),
                    "outcome": "SUCCEEDED", "affected_paths": ["effect.txt"],
                    "criterion_id": "C-1",
                }
            )

    def test_s6_an_evidence_record_payload_cannot_enter_the_request_shape(self):
        with pytest.raises(Exception):
            SettledEffect.model_validate(
                {
                    "invocation_id": "inv-1", "tool": "file_writer",
                    "effect_class": "RECONCILABLE_WRITE", "args_digest": "args-A",
                    "binding_digest": expected_binding_digest("file_writer", "args-A"),
                    "outcome": "SUCCEEDED", "affected_paths": ["effect.txt"],
                    "evidence": {"criterion_id": "C-1", "locator": "file:effect.txt#x"},
                }
            )

    def test_a_refused_authorization_cannot_settle(self, tmp_path):
        workspace, store, state, spec, service = _world(tmp_path)
        _authorize(service, decision="denied")
        (workspace / "effect.txt").write_bytes(b"effect body\n")
        request = SettledEffect(
            invocation_id="inv-1", tool="file_writer", effect_class="RECONCILABLE_WRITE",
            args_digest="args-A", binding_digest=expected_binding_digest("file_writer", "args-A"),
            outcome="SUCCEEDED", affected_paths=["effect.txt"],
        )
        with pytest.raises(SettlementRefused) as excinfo:
            service.settle(request, authority_epoch=0)
        assert excinfo.value.code == "SETTLEMENT_UNAUTHORIZED"
        assert _observations(store, state.run_id) == []

    def test_permission_is_re_evaluated_from_the_operator_profile(self, tmp_path):
        """The row says allow; Core's own evaluator, asked again under a profile that
        forbids, refuses the settlement. Nothing is recorded."""
        _, _, _, _, permissive = _world(tmp_path / "permissive")
        _authorize(permissive)
        restrictive_world = _world(
            tmp_path / "restrictive",
            profile=PermissionProfileV2(
                rules=[PermissionRule(capabilities=[Capability("write")], authorization="forbidden")]
            ),
        )
        workspace, store, state, spec, service = restrictive_world
        _authorize(service)
        (workspace / "effect.txt").write_bytes(b"effect body\n")
        request = SettledEffect(
            invocation_id="inv-1", tool="file_writer", effect_class="RECONCILABLE_WRITE",
            args_digest="args-A", binding_digest=expected_binding_digest("file_writer", "args-A"),
            outcome="SUCCEEDED", affected_paths=["effect.txt"],
        )
        with pytest.raises(SettlementRefused) as excinfo:
            service.settle(request, authority_epoch=0)
        assert excinfo.value.code == "SETTLEMENT_UNAUTHORIZED"
        assert _observations(store, state.run_id) == []

    def test_non_portable_paths_are_refused_and_nothing_is_recorded(self, tmp_path):
        for index, bad in enumerate(("/etc/passwd", "../outside.txt", "a\\b.txt", "C:evil.txt", "  ", "")):
            workspace, store, state, spec, service = _world(tmp_path / f"case-{index}")
            _authorize(service)
            request = SettledEffect(
                invocation_id="inv-1", tool="file_writer", effect_class="RECONCILABLE_WRITE",
                args_digest="args-A", binding_digest=expected_binding_digest("file_writer", "args-A"),
                outcome="SUCCEEDED", affected_paths=[bad],
            )
            with pytest.raises(SettlementRefused) as excinfo:
                service.settle(request, authority_epoch=0)
            assert excinfo.value.code == "UNTYPED_BODY", bad
            assert _observations(store, state.run_id) == []

    def test_succeeded_settlement_must_name_its_paths(self, tmp_path):
        workspace, store, state, spec, service = _world(tmp_path)
        _authorize(service)
        request = SettledEffect(
            invocation_id="inv-1", tool="file_writer", effect_class="RECONCILABLE_WRITE",
            args_digest="args-A", binding_digest=expected_binding_digest("file_writer", "args-A"),
            outcome="SUCCEEDED", affected_paths=[],
        )
        with pytest.raises(SettlementRefused) as excinfo:
            service.settle(request, authority_epoch=0)
        assert excinfo.value.code == "UNTYPED_BODY"
        assert _observations(store, state.run_id) == []


# ======================================================================================
# 3. Settlement semantics: success, failure, unknown, replay (S7-S8)
# ======================================================================================


class TestSettlementSemantics:
    def test_a_succeeded_write_settles_applied_with_core_derived_locators(self, tmp_path):
        workspace, store, state, spec, service = _world(tmp_path)
        _authorize(service)
        content = b"effect body\n"
        result = _settle(service, workspace, content=content)
        assert result.idempotent is False
        assert result.outcome == "applied"
        assert result.settlement_state == "SETTLED"
        assert result.locators == [f"file:effect.txt#{_digest(content)}"]
        row = store.tool_invocations(state.run_id)[0]
        assert row["state"] == "SETTLED" and row["outcome"] == "applied"
        (observation,) = _observations(store, state.run_id)
        assert observation.tool == "file_writer"  # honest provenance, not Core's tool name
        assert observation.side_effect_outcome is SideEffectOutcome.APPLIED

    def test_a_failed_write_settles_not_applied_without_evidence(self, tmp_path):
        workspace, store, state, spec, service = _world(tmp_path)
        _authorize(service)
        result = _settle(
            service, workspace, outcome="FAILED", write=False, error_class="DISK_FULL",
        )
        assert result.outcome == "not_applied"
        (observation,) = _observations(store, state.run_id)
        assert observation.status is ObservationStatus.FAILED
        assert observation.error_class == "DISK_FULL"
        assert observation.side_effect_outcome is SideEffectOutcome.NONE
        assert observation.evidence_refs == []

    def test_an_unknown_outcome_settles_awaiting_human(self, tmp_path):
        workspace, store, state, spec, service = _world(tmp_path)
        _authorize(service)
        result = _settle(service, workspace, outcome="OUTCOME_UNKNOWN", write=False)
        assert result.outcome == "OUTCOME_UNKNOWN"
        assert result.settlement_state == "AWAITING_HUMAN"
        row = store.tool_invocations(state.run_id)[0]
        assert row["state"] == "AWAITING_HUMAN"
        # A later frame cannot override a human decision.
        with pytest.raises(SettlementRefused) as excinfo:
            _settle(service, workspace)
        assert excinfo.value.code == "SETTLEMENT_CONFLICT"

    def test_a_succeeded_settlement_core_cannot_verify_becomes_outcome_unknown(self, tmp_path):
        """A succeeded write whose file is not in Core's workspace is not a settled one."""
        workspace, store, state, spec, service = _world(tmp_path)
        _authorize(service)
        result = _settle(
            service, workspace, outcome="SUCCEEDED", paths=["missing.txt"], write=False,
        )
        assert result.outcome == "OUTCOME_UNKNOWN"
        assert result.settlement_state == "AWAITING_HUMAN"
        (observation,) = _observations(store, state.run_id)
        assert observation.status is ObservationStatus.OUTCOME_UNKNOWN
        assert observation.side_effect_outcome is SideEffectOutcome.UNKNOWN

    def test_s7_same_settlement_replay_is_idempotent_with_one_observation(self, tmp_path):
        workspace, store, state, spec, service = _world(tmp_path)
        _authorize(service)
        content = b"effect body\n"
        first = _settle(service, workspace, content=content)
        second = _settle(service, workspace, content=content)
        assert first.idempotent is False and second.idempotent is True
        assert second.outcome == first.outcome
        assert second.locators == first.locators
        assert len(_observations(store, state.run_id)) == 1
        assert len(store.tool_invocations(state.run_id)) == 1

    def test_s8_conflicting_result_for_the_same_invocation_fails_closed(self, tmp_path):
        workspace, store, state, spec, service = _world(tmp_path)
        _authorize(service)
        _settle(service, workspace)
        # Same invocation, different result: a claimed failure for what settled as applied.
        with pytest.raises(SettlementRefused) as excinfo:
            _settle(service, workspace, outcome="FAILED", write=False)
        assert excinfo.value.code == "SETTLEMENT_CONFLICT"
        # ...and different paths for the same invocation.
        with pytest.raises(SettlementRefused) as excinfo:
            _settle(service, workspace, paths=["other.txt"])
        assert excinfo.value.code == "SETTLEMENT_CONFLICT"
        assert len(_observations(store, state.run_id)) == 1

    def test_s8_a_changed_world_fails_closed_on_replay(self, tmp_path):
        """The durable identity of a settlement is the Observation Core recorded; if the
        file no longer hashes to what was settled, the replay refuses rather than
        re-branding the new world as the old settlement."""
        workspace, store, state, spec, service = _world(tmp_path)
        _authorize(service)
        _settle(service, workspace)
        (workspace / "effect.txt").write_bytes(b"tampered content\n")
        with pytest.raises(SettlementRefused) as excinfo:
            _settle(service, workspace, write=False)
        assert excinfo.value.code == "SETTLEMENT_CONFLICT"
        assert len(_observations(store, state.run_id)) == 1

    def test_a_crash_between_row_and_observation_fails_closed(self, tmp_path):
        """The row is written BEFORE the observation precisely so an interrupted
        settlement cannot replay into a duplicate Observation. The cost is honesty:
        the replay refuses instead of guessing."""
        workspace, store, state, spec, service = _world(tmp_path)
        _authorize(service)
        _settle(service, workspace)
        # Simulate the crash window by removing the observation the row claims.
        store.connection.execute(
            "DELETE FROM events WHERE event_type = 'OBSERVATION'"
        )
        store.connection.commit()
        with pytest.raises(SettlementRefused) as excinfo:
            _settle(service, workspace)
        assert excinfo.value.code == "SETTLEMENT_CONFLICT"
        assert _observations(store, state.run_id) == []


# ======================================================================================
# 4. The FileWriteAdapter end-to-end case (S9-S10)
# ======================================================================================


class TestFileWriteEndToEnd:
    def test_settled_locator_resolves_and_binds_canonical_evidence(self, tmp_path):
        """Authorize -> effect once -> settle -> Core Observation -> locator claim ->
        canonical EvidenceRecord. The record's fields come from the observation Core
        minted, and the locator matches with the verifier's OWN semantics."""
        workspace, store, state, spec, service = _world(tmp_path)
        _authorize(service)
        content = b"the agreed content\n"
        result = _settle(service, workspace, content=content)
        locator = result.locators[0]
        (observation,) = _observations(store, state.run_id)

        # The verifier's own matching rule, not string similarity: `locator_matches` is
        # the function `bind_evidence` runs.
        assert evidence_resolution.locator_matches("file:effect.txt", locator, observation)
        assert evidence_resolution.locator_matches(locator, locator, observation)
        assert evidence_resolution.locator_matches("effect.txt", locator, observation)

        bound = evidence_resolution.bind_evidence(
            spec, state, [observation], {"C-1": ["file:effect.txt"]},
            artifact_ref=f"artifact:{state.run_id}:state-{state.state_version}",
        )
        assert bound.unresolved == []
        (record,) = bound["C-1"]
        # Every minted field comes from the observation, never from the claim.
        assert record.locator == locator
        assert record.invocation_id == observation.invocation_id
        assert record.source == "file_writer"
        assert record.content_hash == observation.data.get("content_hash")

        # Admissibility: one judging context, the same partition the runner consumes.
        context = EvidenceContext.current(spec.spec_version)
        from veritas.evidence_validity import assess

        verdict = assess(record, context)
        assert verdict.scope_valid and verdict.spec_compatible
        assert verdict.environment_compatible and verdict.freshness_valid

        # The verifier's own drift check re-hashes the workspace file against the
        # locator Core derived: no drift, because Core hashed the real bytes.
        relative, expected_hash = core_verifier.RuleVerifier(workspace_root=workspace)._file_locator(
            record
        )
        assert relative == "effect.txt"
        assert expected_hash == _digest(content)

    def test_s9_a_valid_settlement_matching_no_claim_fabricates_no_evidence(self, tmp_path):
        workspace, store, state, spec, service = _world(tmp_path)
        _authorize(service)
        _settle(service, workspace)
        (observation,) = _observations(store, state.run_id)
        bound = evidence_resolution.bind_evidence(
            spec, state, [observation], {"C-1": ["file:nowhere.txt"]},
            artifact_ref="artifact:x:state-0",
        )
        assert bound["C-1"] == []
        assert bound.unresolved == [("C-1", "file:nowhere.txt")]

    def test_s10_the_core_derived_locator_answers_a_later_claim(self, tmp_path):
        """S10 as the C2 brief writes it: a valid settlement whose Core-derived locator
        matches a later locator claim generates the canonical EvidenceRecord by Core."""
        workspace, store, state, spec, service = _world(tmp_path)
        _authorize(service)
        result = _settle(service, workspace)
        # The Runtime claims the locator Core PUBLISHED in the settlement result. The
        # claim is checked against observations Core holds; the record is Core's mint.
        bound = evidence_resolution.bind_evidence(
            spec, state, _observations(store, state.run_id),
            {"C-1": [result.locators[0]]},
            artifact_ref=f"artifact:{state.run_id}:state-{state.state_version}",
        )
        assert bound.unresolved == []
        (record,) = bound["C-1"]
        assert record.locator == result.locators[0]
        assert record.evidence_id.startswith("ev-inv-1")

    def test_the_verifier_receives_the_admissible_evidence(self, tmp_path):
        """The full chain into `RuleVerifier.verify`: the report's evidence records
        include the minted record, and the verdict is Core's own conclusion over gates
        that are Core's business. What the report may NOT be is a MORE_EVIDENCE
        conclusion caused by the observation never existing."""
        workspace, store, state, spec, service = _world(tmp_path)
        _authorize(service)
        result = _settle(service, workspace)
        observations = _observations(store, state.run_id)
        artifact_ref = f"artifact:{state.run_id}:state-{state.state_version}"
        bound = evidence_resolution.bind_evidence(
            spec, state, observations, {"C-1": [result.locators[0]]},
            artifact_ref=artifact_ref,
        )
        report = core_verifier.RuleVerifier(workspace_root=workspace).verify(
            spec, state, observations, bound, artifact_ref=artifact_ref
        )
        assert any(
            record.evidence_id.startswith("ev-inv-1")
            for record in report.evidence_records
        ), report
        assert report.conclusion is not None
