"""Semantic-lock unit tests: CONTESTED/BLOCKED separation (J, K, L), structural
conflict proof (D, E), counterevidence leads, CANDIDATES_EXHAUSTED, and public
API composition."""

from veritas_retrieval_policy import (
    BlockedReason,
    CandidateProvenance,
    EvidenceNeed,
    EvidenceState,
    NeedPriority,
    NeedStatus,
    RetrievalBundle,
    RetrievalRequest,
    Scope,
    StopState,
    compute_content_hash,
    retrieve,
    should_continue,
    update_state,
)
from veritas_retrieval_policy.evidence import blocked_reason_for, needs_by_id
from veritas_retrieval_policy.provider import candidate_from_fixture


def cand(cid, content, **kw):
    data = {
        "candidate_id": cid,
        "content": content,
        "source_type": kw.pop("source_type", "configuration"),
        "source_ref": kw.pop("source_ref", f"config/{cid}.ini"),
        "scope": kw.pop("scope", {"path_prefixes": [f"config/{cid}.ini"]}),
        "created_at": 1,
        "updated_at": kw.pop("updated_at", 290),
    }
    data.update(kw)
    c = candidate_from_fixture(data)
    return c.model_copy(
        update={
            "provenance": CandidateProvenance(provider_id="provider", query="q", retrieved_at=300, candidate_rank=0)
        }
    )


def need(nid, terms, kind="CONFIGURATION", **kw):
    data = {
        "need_id": nid,
        "kind": kind,
        "description": f"need {nid}",
        "query_terms": terms,
        "priority": kw.pop("priority", NeedPriority.P0),
    }
    data.update(kw)
    return EvidenceNeed(**data)


def request(needs, state, scope_prefixes=("config/",)):
    return RetrievalRequest(
        request_id="T",
        query="config query",
        current_goal="test",
        evidence_state=state,
        scope=Scope(path_prefixes=scope_prefixes),
        budget=state.budget,
        query_time=300,
    )


class TestJOwnConflictIsContestedNeverBlocked:
    def test_own_contradictory_evidence_contested(self):
        state = EvidenceState(needs=(need("N1", ["timeout", "seconds"]),))
        bundle = retrieve(
            request([state.needs[0]], state),
            [
                cand("c-t30", "connection timeout seconds set to 30", metadata={"subject_key": "config/timeout.seconds", "value_summary": "30"}),
                cand("c-t60", "timeout seconds configured as 60 in the backup", metadata={"subject_key": "config/timeout.seconds", "value_summary": "60"}),
            ],
        )
        new_state = update_state(state, bundle)
        n1 = needs_by_id(new_state)["N1"]
        assert n1.status is NeedStatus.CONTESTED
        assert blocked_reason_for(n1, needs_by_id(new_state)) is None

    def test_contested_never_conflated_with_blocked(self):
        state = EvidenceState(needs=(need("N1", ["timeout", "seconds"]),))
        bundle = retrieve(
            request([state.needs[0]], state),
            [
                cand("c-t30", "connection timeout seconds set to 30", metadata={"subject_key": "config/timeout.seconds", "value_summary": "30"}),
                cand("c-t60", "timeout seconds configured as 60 in the backup", metadata={"subject_key": "config/timeout.seconds", "value_summary": "60"}),
            ],
        )
        new_state = update_state(state, bundle)
        assert bundle.stop_decision.state is StopState.ENOUGH_EVIDENCE_CONTESTED
        assert not bundle.stop_decision.blocked_summary
        assert blocked_reason_for(needs_by_id(new_state)["N1"], needs_by_id(new_state)) is None


class TestKDependentOfContestedPrerequisite:
    def test_dependent_blocked_with_conflict_reason(self):
        state = EvidenceState(
            needs=(
                need("N1", ["timeout", "seconds"]),
                need("N2", ["retry"], kind="FACT", priority=NeedPriority.P1, blocked_by=("N1",)),
            )
        )
        bundle = retrieve(
            request([state.needs[0], state.needs[1]], state),
            [
                cand("c-t30", "connection timeout seconds set to 30", metadata={"subject_key": "config/timeout.seconds", "value_summary": "30"}),
                cand("c-t60", "timeout seconds configured as 60 in the backup", metadata={"subject_key": "config/timeout.seconds", "value_summary": "60"}),
            ],
        )
        new_state = update_state(state, bundle)
        by_id = needs_by_id(new_state)
        assert by_id["N1"].status is NeedStatus.CONTESTED
        assert by_id["N2"].status is NeedStatus.BLOCKED
        assert blocked_reason_for(by_id["N2"], by_id) is BlockedReason.CONFLICT
        assert bundle.stop_decision.state is StopState.NEEDS_BLOCKED


class TestLBlockedReasonPrecedence:
    def make_by_id(self, **statuses):
        needs = []
        for nid, status in statuses.items():
            needs.append(need(nid, [nid], status=NeedStatus[status]))
        state = EvidenceState(needs=tuple(needs))
        return needs_by_id(state)

    def test_conflict_outranks_dependency(self):
        by_id = self.make_by_id(P1="CONTESTED", P2="OPEN")
        target = need("T", ["t"], blocked_by=("P1", "P2"))
        assert blocked_reason_for(target, by_id) is BlockedReason.CONFLICT

    def test_dependency_when_prerequisite_open_or_blocked(self):
        by_id = self.make_by_id(P1="OPEN", P2="BLOCKED")
        target = need("T", ["t"], blocked_by=("P1", "P2"))
        assert blocked_reason_for(target, by_id) is BlockedReason.DEPENDENCY

    def test_host_overrides_conflict(self):
        by_id = self.make_by_id(P1="CONTESTED")
        target = need("T", ["t"], blocked_by=("P1",), host_blocked=True)
        assert blocked_reason_for(target, by_id) is BlockedReason.HOST

    def test_no_recursive_root_cause(self):
        by_id = self.make_by_id(ROOT="OPEN")
        middle = need("MID", ["m"], blocked_by=("ROOT",))
        by_id = dict(by_id)
        by_id["MID"] = middle
        bottom = need("BOT", ["b"], blocked_by=("MID",))
        assert blocked_reason_for(bottom, by_id) is BlockedReason.DEPENDENCY

    def test_unblocked_when_prerequisite_covered(self):
        by_id = self.make_by_id(P1="COVERED")
        target = need("T", ["t"], blocked_by=("P1",))
        assert blocked_reason_for(target, by_id) is None


class TestDStructuralConflictProof:
    def test_same_subject_missing_value_no_conflict(self):
        state = EvidenceState(
            needs=(need("N1", ["timeout", "seconds"]),),
            evidence_items=(),
        )
        held = cand(
            "c-held",
            "held timeout seconds doc",
            metadata={"subject_key": "config/timeout.seconds", "value_summary": "30"},
        )
        from veritas_retrieval_policy import EvidenceItem, Novelty

        state = state.model_copy(
            update={
                "evidence_items": (
                    EvidenceItem(candidate=held, cycle_id=0, need_ids=(), novelty=Novelty.NOVEL),
                )
            }
        )
        incoming = cand(
            "c-incoming",
            "incoming timeout seconds doc",
            metadata={"subject_key": "config/timeout.seconds"},
        )
        bundle = retrieve(request([state.needs[0]], state), [incoming])
        new_state = update_state(state, bundle)
        assert not bundle.attached_conflicts
        assert needs_by_id(new_state)["N1"].status is NeedStatus.COVERED

    def test_unavailable_only_from_declared_edge(self):
        state = EvidenceState(needs=(need("N1", ["auth", "token"], kind="FACT"),))
        incoming = cand(
            "c-decl",
            "auth token flow described here",
            source_type="first_party_file",
            source_ref="config/auth.py",
            scope={"path_prefixes": ["config/auth.py"]},
            metadata={"conflicts_with": ["ghost-1"]},
        )
        bundle = retrieve(
            request([state.needs[0]], state, scope_prefixes=("config/",)), [incoming]
        )
        assert len(bundle.attached_conflicts) == 1
        record = bundle.attached_conflicts[0]
        assert record.basis.value == "DECLARED"
        assert record.availability.value == "UNAVAILABLE"


class TestCounterevidenceLeads:
    def test_lead_leaves_need_open(self):
        state = EvidenceState(
            needs=(need("NC", ["config", "mode"], kind="COUNTEREVIDENCE"),)
        )
        topical = cand(
            "c-topical",
            "notes about config mode behavior",
            source_type="first_party_file",
            source_ref="config/mode-notes.md",
            scope={"path_prefixes": ["config/mode-notes.md"]},
        )
        bundle = retrieve(request([state.needs[0]], state), [topical])
        new_state = update_state(state, bundle)
        assert len(bundle.selected_items) == 1
        assert bundle.selected_items[0].reason_codes[0].value == "COUNTEREVIDENCE_LEAD"
        assert needs_by_id(new_state)["NC"].status is NeedStatus.OPEN
        assert not bundle.attached_conflicts


class TestCandidatesExhausted:
    def test_empty_provider_result(self):
        state = EvidenceState(needs=(need("N1", ["timeout", "seconds"]),))
        bundle = retrieve(request([state.needs[0]], state), [])
        assert bundle.stop_decision.state is StopState.CANDIDATES_EXHAUSTED
        assert bundle.selected_items == ()


class TestPublicApiComposition:
    def test_should_continue_after_update_state_matches_bundle(self):
        from benchmarks.harness import build_initial_state, build_request, load_scenario
        from veritas_retrieval_policy import InMemoryProvider, ScopeFilters, to_audit_record

        for name in ("R05", "R08", "R10", "R13", "R17"):
            scenario = load_scenario(name)
            state = build_initial_state(scenario["request"])
            request = build_request(scenario["request"], state)
            candidates = InMemoryProvider(scenario["corpus"]).search(
                request.query, ScopeFilters(), None, request.query_time
            )
            bundle = retrieve(request, candidates)
            new_state = update_state(state, bundle)
            assert should_continue(new_state).state == bundle.stop_decision.state, name
            assert to_audit_record(bundle).stop_decision == bundle.stop_decision


class TestZeroNeeds:
    def test_zero_needs_stop_no_open_needs(self):
        state = EvidenceState()
        bundle = retrieve(request((), state), [])
        assert bundle.stop_decision.state is StopState.NO_OPEN_NEEDS
        assert bundle.selected_items == ()


class TestRefreshExceptions:
    def test_same_ref_changed_content_selected_as_refreshed(self):
        from veritas_retrieval_policy import EvidenceItem, Novelty

        held = cand("c-old", "the old timeout value was 20", updated_at=100)
        state = EvidenceState(
            needs=(need("N1", ["timeout", "value"], kind="FACT"),),
            evidence_items=(
                EvidenceItem(candidate=held, cycle_id=0, need_ids=("N1",), novelty=Novelty.NOVEL),
            ),
        )
        incoming = cand("c-new", "the timeout value changed to 45", updated_at=290, source_ref="config/c-old.ini", source_type="first_party_file")
        bundle = retrieve(request((need("N1", ["timeout", "value"], kind="FACT"),), state), [incoming])
        assert len(bundle.selected_items) == 1
        item = bundle.selected_items[0]
        assert item.novelty is Novelty.REFRESHED
        assert any(rc.value == "REFRESHED_CONTENT" for rc in item.reason_codes)
        assert any(rc.value == "OPEN_NEED_MATCH" for rc in item.reason_codes)

    def test_requires_fresh_check_bypasses_known_hash(self):
        from veritas_retrieval_policy import EvidenceItem, Novelty

        held = cand("c-old", "the timeout value doc", updated_at=290)
        state = EvidenceState(
            needs=(
                need(
                    "N1",
                    ["timeout", "value"],
                    kind="FACT",
                    metadata={"requires_fresh_check": True},
                ),
            ),
            evidence_items=(
                EvidenceItem(candidate=held, cycle_id=0, need_ids=("N1",), novelty=Novelty.NOVEL),
            ),
        )
        same = cand("c-again", "the timeout value doc", updated_at=291, source_ref="config/c-old.ini", source_type="first_party_file")
        bundle = retrieve(request((need("N1", ["timeout", "value"], kind="FACT", metadata={"requires_fresh_check": True}),), state), [same])
        assert len(bundle.selected_items) == 1
        assert bundle.selected_items[0].novelty is Novelty.REFRESHED
