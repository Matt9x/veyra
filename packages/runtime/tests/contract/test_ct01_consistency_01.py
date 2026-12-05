"""CT01-CONSISTENCY-01: saved display cannot authorize a different host draft.

The first six cases preserve the independent gate's counterexample in the formal
suite. Every store is synthetic and independent of the original RED evidence.
"""
import copy
import json

import pytest

from test_confirmation_trust_01 import (
    make_backend, prompt_with_assertion, start_and_wait, workspace_with_read_scope,
)
from zonghe_runtime.desktop.service import DesktopService
from zonghe_runtime.desktop.task_drafts import draft_digest
from zonghe_runtime.desktop.task_drafts import build_task_draft, presentation_error


@pytest.mark.parametrize("change", ["intent", "assertion", "verification", "permission"])
def test_each_host_change_independently_invalidates_confirmation(tmp_path, change):
    workspace = workspace_with_read_scope(tmp_path)
    backend = make_backend(tmp_path, workspace)
    with DesktopService(state_root=tmp_path / "service", backend=backend) as service:
        shown = start_and_wait(service, workspace, prompt_with_assertion())["pendingDraft"]
        record = backend._tasks[shown["draftId"]]
        original = copy.deepcopy(record["host"]["draft"])
        changed = copy.deepcopy(original)
        if change == "intent":
            changed["user_intent"] += "\nChanged goal."
        elif change == "assertion":
            changed["intent_assertions"][0]["value"]["params"]["pattern"] = "CHANGED"
        elif change == "verification":
            changed["verification_plan"][0]["value"]["expected_exit"] = 1
        elif change == "permission":
            changed["allowed_paths"].append(
                dict(value="extra.py", origin="user", source_text="changed scope"))
        assert draft_digest(original) == shown["digest"]
        assert draft_digest(changed) != shown["digest"]
        with backend._lock:
            record["host"]["draft"] = changed
            reply = service.handle(dict(requestId="stale-" + change,
                method="workbench.confirmDraft", payload=dict(
                    draftId=shown["draftId"], digest=shown["digest"],
                    displayBinding=shown["confirmationBinding"], decision="accept")))
            assert reply["error"]["code"] == "DRAFT_CONFIRMATION_STALE"
            assert "confirmation" not in record["host"]
            assert record["state"] == "WAITING_DRAFT"
            assert backend._facade is None


def test_legacy_missing_permission_presentation_still_allows_safe_rejection(tmp_path):
    workspace = workspace_with_read_scope(tmp_path)
    backend = make_backend(tmp_path, workspace)
    with DesktopService(state_root=tmp_path / "service", backend=backend) as service:
        shown = start_and_wait(service, workspace, prompt_with_assertion())["pendingDraft"]
        record = backend._tasks[shown["draftId"]]
        for key in ("writePaths", "readOnlyPaths", "mustNotModify", "provenance"):
            record["candidate"].pop(key, None)
        backend._write_start_locked(record)
    backend = make_backend(tmp_path, workspace)
    with DesktopService(state_root=tmp_path / "service", backend=backend) as service:
        shown = service.handle(dict(requestId="snapshot-legacy", method="workbench.snapshot",
                                    payload={}))["result"]["pendingDraft"]
        assert "writePaths" not in shown and "provenance" not in shown
        reply = service.handle(dict(requestId="reject-legacy", method="workbench.confirmDraft",
            payload=dict(draftId=shown["draftId"], digest=shown["digest"], decision="reject")))
        assert reply["ok"]
        record = backend._tasks[shown["draftId"]]
        assert record["state"] == "DRAFT_REJECTED"
        assert "confirmation" not in record["host"]
        assert backend._facade is None


def test_saved_presentation_cannot_hide_host_assertions_and_still_be_accepted(tmp_path):
    workspace = workspace_with_read_scope(tmp_path)
    backend = make_backend(tmp_path, workspace)
    with DesktopService(state_root=tmp_path / "service", backend=backend) as service:
        shown = start_and_wait(service, workspace, prompt_with_assertion())["pendingDraft"]
        record = backend._tasks[shown["draftId"]]
        assert len(record["host"]["draft"]["intent_assertions"]) == 1
        # A saved presentation can diverge without changing either digest string.
        record["candidate"]["assertions"] = []
        backend._write_start_locked(record)
    backend = make_backend(tmp_path, workspace)
    with DesktopService(state_root=tmp_path / "service", backend=backend) as service:
        shown = service.handle(dict(requestId="snapshot-reloaded", method="workbench.snapshot",
                                    payload={}))["result"]["pendingDraft"]
        with backend._lock:
            record = backend._tasks[shown["draftId"]]
            assert shown["assertions"] == []
            assert len(record["host"]["draft"]["intent_assertions"]) == 1
            assert shown["digest"] == record["candidate"]["digest"] == draft_digest(record["host"]["draft"])
            reply = service.handle(dict(requestId="accept-divergent-presentation",
                method="workbench.confirmDraft", payload=dict(
                    draftId=shown["draftId"], digest=shown["digest"],
                    displayBinding=shown["confirmationBinding"], decision="accept")))
            print(json.dumps(dict(
                scenario="saved candidate hides host assertion, then restart",
                displayedAssertions=len(shown["assertions"]),
                hostAssertions=len(record["host"]["draft"]["intent_assertions"]),
                digestStillMatches=True, reply=reply,
                confirmationPersisted=bool(record["host"].get("confirmation")),
                state=record["state"], coreFacadeCreated=backend._facade is not None,
            ), sort_keys=True))
            assert reply["ok"] is False, "Divergent saved presentation must block acceptance"
            assert reply["error"]["code"] == "DRAFT_PRESENTATION_MISMATCH"
            assert "confirmation" not in record["host"]


def change_candidate(candidate, change):
    if change == "assertion_deleted":
        candidate["assertions"] = []
    elif change == "assertion_replaced":
        candidate["assertions"][0]["params"]["pattern"] = "DIFFERENT"
    elif change == "permission":
        candidate["writePaths"].append("tests")
    elif change == "read_scope":
        candidate["paths"] = ["."]
    elif change == "read_only":
        candidate["readOnlyPaths"] = []
    elif change == "protection":
        candidate["mustNotModify"] = []
    elif change == "criterion":
        candidate["criteria"][0]["description"] = "a different condition"
    elif change == "verification":
        candidate["checks"][0]["expected_exit"] = 1
    elif change == "goal":
        candidate["userIntent"] = "a different goal"
    elif change == "source":
        candidate["provenance"]["intent"]["origin"] = "model"
    elif change == "source_text":
        candidate["provenance"]["checks"][0]["sourceText"] = "invented source"
    elif change == "missing_permission":
        candidate.pop("writePaths")


CHANGES = ["assertion_deleted", "assertion_replaced", "permission", "read_scope",
           "read_only", "protection", "criterion", "verification", "goal", "source",
           "source_text", "missing_permission"]


@pytest.mark.parametrize("change", CHANGES)
def test_saved_divergence_blocks_acceptance_and_stays_safely_rejectable(tmp_path, change):
    workspace = workspace_with_read_scope(tmp_path)
    backend = make_backend(tmp_path, workspace)
    with DesktopService(state_root=tmp_path / "service", backend=backend) as service:
        shown = start_and_wait(service, workspace, prompt_with_assertion())["pendingDraft"]
        with backend._lock:
            record = backend._tasks[shown["draftId"]]
            change_candidate(record["candidate"], change)
            saved = copy.deepcopy(record["candidate"])
            backend._write_start_locked(record)
    backend = make_backend(tmp_path, workspace)
    with DesktopService(state_root=tmp_path / "service", backend=backend) as service:
        shown = service.handle(dict(requestId="snapshot", method="workbench.snapshot", payload={}))["result"]["pendingDraft"]
        code = "DRAFT_PRESENTATION_INCOMPLETE" if change == "missing_permission" else "DRAFT_PRESENTATION_MISMATCH"
        assert shown.get("presentationError") == code
        with backend._lock:
            record = backend._tasks[shown["draftId"]]
            reply = service.handle(dict(requestId="accept", method="workbench.confirmDraft", payload=dict(
                draftId=shown["draftId"], digest=shown["digest"],
                    displayBinding=shown["confirmationBinding"], decision="accept")))
            assert reply.get("error", {}).get("code") == code
            assert record["candidate"] == saved, "never repair the display and reuse consent"
            assert record["state"] == "WAITING_DRAFT"
            assert "confirmation" not in record["host"]
            assert backend._facade is None
        rejected = service.handle(dict(requestId="reject", method="workbench.confirmDraft", payload=dict(
            draftId=shown["draftId"], digest=shown["digest"], decision="reject")))
        assert rejected["ok"]
        assert record["state"] == "DRAFT_REJECTED"
        assert "confirmation" not in record["host"]
        assert backend._facade is None
        persisted = json.loads((backend._queue_root / (record["task_id"] + ".json")).read_text(encoding="utf-8"))
        assert persisted["state"] == "DRAFT_REJECTED"
        assert "confirmation" not in persisted["host"]


@pytest.mark.parametrize("legacy", [False, True])
def test_consistent_saved_draft_can_be_confirmed_without_inventing_legacy_provenance(tmp_path, legacy):
    workspace = workspace_with_read_scope(tmp_path)
    backend = make_backend(tmp_path, workspace)
    with DesktopService(state_root=tmp_path / "service", backend=backend) as service:
        shown = start_and_wait(service, workspace, prompt_with_assertion())["pendingDraft"]
        with backend._lock:
            record = backend._tasks[shown["draftId"]]
            if legacy:
                record["candidate"].pop("provenance")
                record["candidate"].pop("confirmationRequired")
            backend._write_start_locked(record)
    backend = make_backend(tmp_path, workspace)
    with DesktopService(state_root=tmp_path / "service", backend=backend) as service:
        with backend._lock:
            shown = service.handle(dict(requestId="snapshot", method="workbench.snapshot", payload={}))["result"]["pendingDraft"]
            assert not shown.get("presentationError")
            if legacy:
                assert "provenance" not in shown
            record = backend._tasks[shown["draftId"]]
            reply = service.handle(dict(requestId="accept", method="workbench.confirmDraft", payload=dict(
                draftId=shown["draftId"], digest=shown["digest"],
                    displayBinding=shown["confirmationBinding"], decision="accept")))
            assert reply["ok"]
            assert record["state"] == "QUEUED"
            assert record["host"]["confirmation"]["draft_digest"] == shown["digest"]
            assert backend._facade is None


def test_snapshot_rechecks_live_candidate_and_accept_does_not_trust_an_old_snapshot(tmp_path):
    workspace = workspace_with_read_scope(tmp_path)
    backend = make_backend(tmp_path, workspace)
    with DesktopService(state_root=tmp_path / "service", backend=backend) as service:
        shown = start_and_wait(service, workspace, prompt_with_assertion())["pendingDraft"]
        with backend._lock:
            record = backend._tasks[shown["draftId"]]
            record["candidate"]["assertions"] = []
            fresh = service.handle(dict(requestId="fresh", method="workbench.snapshot", payload={}))["result"]["pendingDraft"]
            assert fresh.get("presentationError") == "DRAFT_PRESENTATION_MISMATCH"
            reply = service.handle(dict(requestId="accept", method="workbench.confirmDraft", payload=dict(
                draftId=shown["draftId"], digest=shown["digest"],
                    displayBinding=shown["confirmationBinding"], decision="accept")))
            assert reply.get("error", {}).get("code") == "DRAFT_PRESENTATION_MISMATCH"
            assert record["state"] == "WAITING_DRAFT"
            assert "confirmation" not in record["host"]


@pytest.mark.parametrize("group", ["intent", "criteria", "checks", "paths", "writePaths",
                                   "readOnlyPaths", "mustNotModify", "assertions"])
@pytest.mark.parametrize("field", ["origin", "sourceText"])
def test_every_supplied_provenance_field_is_checked(tmp_path, group, field):
    workspace = workspace_with_read_scope(tmp_path)
    candidate = build_task_draft(task_id="sources", workspace=workspace,
        prompt=prompt_with_assertion(), core_content_assertions=True)
    saved = copy.deepcopy(candidate.presentation())
    row = saved["provenance"][group]
    if isinstance(row, list):
        row = row[0]
    row[field] = "invented"
    assert presentation_error(candidate.draft, saved, needs_confirmation=True) == "DRAFT_PRESENTATION_MISMATCH"


@pytest.mark.parametrize("change", ["null_source_row", "bool_exit", "null_criterion", "mapping"])
def test_malformed_or_mistyped_display_is_never_consistent(tmp_path, change):
    workspace = workspace_with_read_scope(tmp_path)
    candidate = build_task_draft(task_id="types", workspace=workspace,
        prompt=prompt_with_assertion(), core_content_assertions=True)
    saved = copy.deepcopy(candidate.presentation())
    if change == "null_source_row":
        saved["provenance"]["criteria"][0] = None
    elif change == "bool_exit":
        saved["checks"][0]["expected_exit"] = False
    elif change == "null_criterion":
        saved["criteria"] = [None]
    elif change == "mapping":
        saved["mapping"] = "exact_user_template"
    assert presentation_error(candidate.draft, saved, needs_confirmation=True) == "DRAFT_PRESENTATION_MISMATCH"


def test_partial_unknown_sources_remain_compatible_and_object_key_order_is_irrelevant(tmp_path):
    workspace = workspace_with_read_scope(tmp_path)
    candidate = build_task_draft(task_id="partial", workspace=workspace,
        prompt=prompt_with_assertion(), core_content_assertions=True)
    saved = copy.deepcopy(candidate.presentation())
    saved.pop("confirmationRequired")
    saved["provenance"].pop("checks")
    saved["provenance"]["intent"].pop("sourceText")
    saved["provenance"]["intent"]["origin"] = None
    saved["checks"][0] = dict(reversed(list(saved["checks"][0].items())))
    assert presentation_error(candidate.draft, saved, needs_confirmation=True) is None
    assert "checks" not in saved["provenance"]
    assert saved["provenance"]["intent"]["origin"] is None


@pytest.mark.parametrize("version", [3, 4, 5])
def test_supported_historical_schemas_without_new_source_metadata(tmp_path, version):
    workspace = workspace_with_read_scope(tmp_path)
    prompt = prompt_with_assertion()
    if version < 5:
        prompt = prompt.replace("先只读查看 tests。\n", "")
    if version == 3:
        prompt = prompt.split("内容断言：")[0]
    candidate = build_task_draft(task_id="history", workspace=workspace, prompt=prompt,
        core_content_assertions=True)
    assert candidate.draft["schema_version"] == version
    saved = copy.deepcopy(candidate.presentation())
    saved.pop("provenance")
    saved.pop("confirmationRequired")
    assert presentation_error(candidate.draft, saved, needs_confirmation=candidate.needs_confirmation) is None
    assert "provenance" not in saved


@pytest.mark.parametrize("field", ["request", "criterion"])
def test_unreadable_host_projection_returns_a_typed_block(tmp_path, field):
    workspace = workspace_with_read_scope(tmp_path)
    candidate = build_task_draft(task_id="unreadable", workspace=workspace,
        prompt=prompt_with_assertion(), core_content_assertions=True)
    saved = copy.deepcopy(candidate.presentation())
    broken = copy.deepcopy(candidate.draft)
    if field == "request":
        broken["request"] = None
    else:
        broken["success_conditions"][0]["value"] = None
    assert presentation_error(broken, saved, needs_confirmation=True) == "DRAFT_PRESENTATION_MISMATCH"
