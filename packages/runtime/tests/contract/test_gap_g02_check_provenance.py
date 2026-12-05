"""G02 check-command provenance -- attributed by real author, not by outer wrapper.

R16 closure item 3. `apply_proposal_to_draft` used to stamp the whole check DraftField
`origin="trusted_template"` because the Host minted the ids and filled the defaults, even
though `argv` and `expected_exit` are the MODEL's proposal. That is laundering: the user
confirming the draft would be told a Host template wrote the command it actually runs.

The matrix:

    P1 authorship      every key of a proposal check is attributed to whoever really
                       supplies it, pinned to the producer's own declared constants
                       (`MODEL_CHECK_CONTENT_KEYS`, `HOST_CHECK_DEFAULTS`).
    P2 binding         changing ONLY the command content (argv, or expected_exit alone)
                       changes Core's draft digest and the Host's confirmation binding,
                       with the rest of the draft held byte-identical.
    P3 Core rules      the old confirmation is refused CONFIRMATION_STALE; the exact new
                       version admits; admission rewrites no origin.
    P4 display         the presentation splits the authors per key, and a USER-declared
                       check is never relabelled model.
    P5 real chain      discovery -> proposal A -> ingest -> discovery -> proposal B (only
                       the command differs) -> ingest -> the A digest is refused on B ->
                       the B digest admits on real Core with the model origin intact.

P1-P4 are in-process (Core imported as a library, no subprocess). P5 starts real Core
subprocesses through the real Python host with a scripted HTTP provider: the standing
serial-window discipline applies. P5 is NOT L3 and NOT human acceptance.
"""

from __future__ import annotations

import copy
import json
import pathlib
import sys
import tempfile
import unittest

import pytest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "src"))

# Core is a sibling checkout, not an installed dependency; the established bootstrap puts
# its src on the path so `veritas.authority` is the REAL admission authority, not a double.
from test_upg1_session_v05_composition import CORE  # noqa: E402,F401

from zonghe_runtime.desktop.task_drafts import TaskDraftCandidate, build_task_draft, draft_digest
from zonghe_runtime.runtime import draft_proposals as proposals

MAPPING = "candidate_requires_human_confirmation"


def _ws():
    root = pathlib.Path(tempfile.mkdtemp())
    (root / "notes.txt").write_text("the redirect bug lives here\n", encoding="utf-8")
    (root / "checks.py").write_text("print('ok')\n", encoding="utf-8")
    return root


def _base(ws, *, draft_id="T-W"):
    """The Host skeleton the ingest path really builds: user intent, one human criterion."""
    return {"draft_id": draft_id, "schema_version": 3, "user_intent": "fix the redirect",
            "request": {"value": "fix the redirect", "origin": "user", "source_text": "fix"},
            "success_conditions": [{"value": {"criterion_id": "HUMAN-REVIEW",
                                              "description": "owner review",
                                              "evidence_method": "human_review"},
                                    "origin": "user", "source_text": "owner"}],
            "allowed_paths": [{"value": ".", "origin": "trusted_template", "source_text": "x"}],
            "verification_plan": [], "repo_root": str(ws), "supersedes_revision": None}


def _proposal(ws, argv, *, expected_exit=0, summary="one file, one check"):
    return proposals.build_proposal(
        task_id="T-DISC", created_from_run_id="T-DISC:native", files=["notes.txt"],
        checks=[{"argv": list(argv), "expected_exit": expected_exit}],
        summary=summary, workspace=ws)


def _apply(ws, argv, *, expected_exit=0, draft_id="T-W"):
    return proposals.apply_proposal_to_draft(
        _base(ws, draft_id=draft_id), _proposal(ws, argv, expected_exit=expected_exit),
        workspace=ws, protected=())


# ======================================================================================
# P1 -- authorship, pinned to the producer's own constants
# ======================================================================================


class TestCheckAuthorship(unittest.TestCase):
    def test_model_supplies_the_content_keys_and_the_host_supplies_its_defaults(self):
        ws = _ws()
        argv = ["python", "-c", "print(1)"]
        proposal = _proposal(ws, argv, expected_exit=3)
        draft = proposals.apply_proposal_to_draft(_base(ws), proposal, workspace=ws, protected=())
        field = draft["verification_plan"][0]
        assert field["origin"] == "model", (
            "the check runs the MODEL's argv; a Host-generated wrapper does not make the "
            "command trusted-template content")
        assert field["source_text"] == proposal.summary
        value = field["value"]
        # Both directions are pinned: the model keys really carry the proposal's content,
        # and the Host keys really carry the Host's declared defaults. A future producer
        # that fills a "host" key from the model (or vice versa) reddens here.
        assert proposals.MODEL_CHECK_CONTENT_KEYS == ("argv", "expected_exit")
        assert value["argv"] == argv and value["expected_exit"] == 3
        for key, default in proposals.HOST_CHECK_DEFAULTS.items():
            assert value[key] == default, (key, value[key], default)
        assert value["check_id"] == "CHECK-1" and value["criterion_ids"] == ["CHECK-1"]
        assert set(value) == {"check_id", "criterion_ids", *proposals.MODEL_CHECK_CONTENT_KEYS,
                              *proposals.HOST_CHECK_DEFAULTS}, (
            "an unattributed key would be displayed with no author at all")
        # The defaults are not shared mutable state between drafts.
        other = _apply(ws, argv)
        other["verification_plan"][0]["value"]["result_match"]["injected"] = True
        assert value["result_match"] == {}

    def test_the_paired_criterion_is_host_wording_and_the_human_criterion_survives(self):
        ws = _ws()
        draft = _apply(ws, ["python", "-c", "print(1)"])
        criteria = {c["value"]["criterion_id"]: c for c in draft["success_conditions"]}
        assert criteria["CHECK-1"]["origin"] == "trusted_template", (
            "the criterion's description and evidence_method really are the Host template's")
        assert criteria["CHECK-1"]["value"]["description"] == "The declared check CHECK-1 passes"
        assert criteria["HUMAN-REVIEW"]["origin"] == "user"
        assert all(c["origin"] != "model" for c in draft["success_conditions"]), (
            "Core MODEL_AUTHORED_CONDITION: criteria are never model-authored")
        assert [f["origin"] for f in draft["allowed_paths"]] == ["model"]


# ======================================================================================
# P2 -- command content is inside the bound bytes
# ======================================================================================


class TestCommandContentIsBound(unittest.TestCase):
    def test_changing_only_argv_or_only_expected_exit_changes_both_digests(self):
        from veritas.authority import TaskDraft

        ws = _ws()
        a = _apply(ws, ["python", "-c", "print(1)"])
        b = _apply(ws, ["python", "-c", "print(2)"])
        c = _apply(ws, ["python", "-c", "print(1)"], expected_exit=1)
        # Everything outside the verification plan is held identical, so a digest
        # difference can only be attributed to the command content.
        for left, right in ((a, b), (a, c)):
            stripped_left = {k: v for k, v in left.items() if k != "verification_plan"}
            stripped_right = {k: v for k, v in right.items() if k != "verification_plan"}
            assert stripped_left == stripped_right
        core = [TaskDraft.model_validate(d).digest() for d in (a, b, c)]
        host = [draft_digest(d) for d in (a, b, c)]
        assert len(set(core)) == 3, ("Core's draft digest must cover the command content", core)
        assert len(set(host)) == 3, ("the Host mirror must agree", host)
        assert core == host, "Host and Core digests diverged on the same draft"
        assert all(d["verification_plan"][0]["origin"] == "model" for d in (a, b, c)), (
            "a command change must not change the author")

    def test_the_whole_display_binding_moves_with_the_command(self):
        from zonghe_runtime.desktop.backend import NativeDesktopBackend

        ws = _ws()
        draft_a = _apply(ws, ["python", "-c", "print(1)"])
        draft_b = _apply(ws, ["python", "-c", "print(2)"])

        def record():
            return {"candidate": {"digest": draft_digest(draft_a)},
                    "host": {"budget": {"requests": 20}, "capabilities": ["read", "write"],
                             "draft": draft_a},
                    "payload": {"workspacePath": str(ws)},
                    "proposal_source": {"proposalDigest": "sha256:" + "a" * 64}}

        before = NativeDesktopBackend._confirmation_binding_locked(record())
        changed_draft = record()
        changed_draft["host"]["draft"] = draft_b
        assert NativeDesktopBackend._confirmation_binding_locked(changed_draft) != before, (
            "the confirmation binding must cover the authoritative draft bytes")
        # The saved DISPLAY digest is not authoritative: corrupting it alone must not
        # move the binding, or the CT01 presentation gate would be pre-empted by STALE.
        corrupted_display = record()
        corrupted_display["candidate"]["digest"] = "corrupt"
        assert NativeDesktopBackend._confirmation_binding_locked(corrupted_display) == before
        # And each non-draft member of the displayed scope is covered too.
        for mutate in (lambda r: r["host"]["budget"].update(requests=21),
                       lambda r: r["host"].__setitem__("capabilities", ["read"]),
                       lambda r: r["payload"].__setitem__("workspacePath", str(ws / "elsewhere")),
                       lambda r: r["proposal_source"].__setitem__("proposalDigest", "sha256:" + "b" * 64)):
            changed = record()
            mutate(changed)
            assert NativeDesktopBackend._confirmation_binding_locked(changed) != before


# ======================================================================================
# P3 -- Core's existing admission rules, unchanged
# ======================================================================================


class TestCoreAdmissionRules(unittest.TestCase):
    def test_old_confirmation_is_refused_and_the_exact_new_version_admits(self):
        from veritas.authority import HumanConfirmation, TaskDraft, admit_task

        ws = _ws()
        old = TaskDraft.model_validate(_apply(ws, ["python", "-c", "print(1)"]))
        new = TaskDraft.model_validate(_apply(ws, ["python", "-c", "print(2)"]))
        stale = HumanConfirmation(confirmation_id="c-old", draft_digest=old.digest(),
                                  confirmed_by="fixture-operator", confirmed_by_user=True)
        refused = admit_task(new, stale, task_id="T-W", admission_id="a-1")
        assert refused.admitted is False
        assert refused.refusal == "CONFIRMATION_STALE", refused.refusal
        exact = HumanConfirmation(confirmation_id="c-new", draft_digest=new.digest(),
                                  confirmed_by="fixture-operator", confirmed_by_user=True)
        admitted = admit_task(new, exact, task_id="T-W", admission_id="a-2")
        assert admitted.admitted is True, admitted
        # Admission is a decision, not a rewrite: the model authorship survives it, and
        # the compiled check really carries the model's command.
        assert new.verification_plan[0].origin == "model"
        assert admitted.authority.spec.verification_plan[0].argv == ["python", "-c", "print(2)"]
        assert exact.draft_digest == new.digest()

    def test_core_confirmation_fence_covers_criteria_not_check_origin(self):
        """MEASURED boundary, not an assumed one.

        Core's `model_authored` fence (authority.py:328) reads `success_conditions` only;
        `_build_spec` compiles `field.value` and discards a check's `origin`. So labeling a
        proposal check `origin="model"` is honest AND does not by itself make Core demand a
        confirmation. The user's yes on a proposal draft is demanded by the HOST
        (`needs_confirmation=True` -> WAITING_DRAFT -> `confirmDraft`), which P5 exercises
        end to end. This control pins the real division so nobody later reads the check
        origin as a Core admission gate -- or "fixes" the label back to trusted_template to
        make an imagined gate pass.
        """
        from veritas.authority import TaskDraft, admit_task

        ws = _ws()
        raw = _apply(ws, ["python", "-c", "print(1)"])
        draft = TaskDraft.model_validate(raw)
        outcome = admit_task(draft, None, task_id="T-W", admission_id="a-3")
        assert outcome.admitted is True, (
            "Core admits human-authored criteria without a confirmation; the check origin is "
            "not one of its fences")
        assert TaskDraftCandidate(raw, True, MAPPING).presentation()["confirmationRequired"] is True
        # The fence that DOES exist: a model-authored criterion is a candidate until a human
        # confirms the exact draft.
        authored = copy.deepcopy(draft.model_dump(mode="json"))
        authored["success_conditions"][0]["origin"] = "model"
        refused = admit_task(TaskDraft.model_validate(authored), None, task_id="T-W", admission_id="a-4")
        assert refused.admitted is False and refused.refusal == "CONFIRMATION_MISSING", refused


# ======================================================================================
# P4 -- the display projection
# ======================================================================================


class TestDisplayProvenance(unittest.TestCase):
    def test_presentation_attributes_each_key_of_a_model_check(self):
        ws = _ws()
        draft = _apply(ws, ["python", "-c", "print(1)"])
        shown = TaskDraftCandidate(draft, True, MAPPING).presentation()
        check = shown["provenance"]["checks"][0]
        assert check["origin"] == "model" and check["checkId"] == "CHECK-1"
        origins = check["fieldOrigins"]
        value = shown["checks"][0]
        assert set(origins) == set(value), "every displayed key needs an author"
        for key in proposals.MODEL_CHECK_CONTENT_KEYS:
            assert origins[key] == "model", key
        for key in ("check_id", "criterion_ids", *proposals.HOST_CHECK_DEFAULTS):
            assert origins[key] == "trusted_template", key
        assert shown["provenance"]["paths"][0]["origin"] == "model"
        assert all(c["origin"] != "model" for c in shown["provenance"]["criteria"])
        # The projection is display-only: it is not part of the bound draft bytes.
        assert "fieldOrigins" not in json.dumps(draft)
        assert shown["digest"] == draft_digest(draft)

    def test_a_user_declared_command_is_not_relabelled_model(self):
        ws = _ws()
        prompt = ('修改 notes.txt。\n文件范围：["notes.txt"]\n'
                  '验收命令：["python","-I","checks.py"]\n预期退出码：0')
        candidate = build_task_draft(task_id="T-U", workspace=ws, prompt=prompt,
                                     core_content_assertions=False)
        shown = candidate.presentation()
        assert shown["checks"], "the user's declared command must be displayed"
        check = shown["provenance"]["checks"][0]
        assert check["origin"] != "model", check
        assert "fieldOrigins" not in check, (
            "the per-key split is a proposal-check projection; a user-declared check keeps "
            "its own single origin and must not acquire model attribution")


# ======================================================================================
# P5 -- the real chain: proposal A, then proposal B, then the exact-version confirmation
# ======================================================================================


def _pending(service, task_id, *, timeout=20.0):
    import time

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        snap = service.handle(dict(requestId="poll", method="workbench.snapshot", payload={}))["result"]
        pending = snap.get("pendingDraft")
        if pending and pending["draftId"] == task_id:
            return pending
        time.sleep(0.05)
    raise AssertionError(f"pendingDraft for {task_id} never published")


def _confirm(service, request_id, task_id, digest, *, decision="accept", display_binding=None, timeout=20.0):
    import time

    payload = dict(draftId=task_id, digest=digest, decision=decision)
    if display_binding is not None:
        payload["displayBinding"] = display_binding
    deadline = time.monotonic() + timeout
    while True:
        answer = service.handle(dict(requestId=request_id, method="workbench.confirmDraft",
                                     payload=payload))
        if answer["ok"] or answer["error"]["code"] != "SESSION_IN_USE":
            return answer
        if time.monotonic() >= deadline:
            return answer
        time.sleep(0.05)


def test_model_command_change_invalidates_the_old_confirmation_and_the_new_version_admits(tmp_path):
    from test_gap_g02_confirmation_flow import _chat, _fixture_server
    from test_upg6_native_backend import wait_snapshot
    from test_upg6_native_config import config_value, save_config
    from zonghe_runtime.desktop.native_config import load_native_backend
    from zonghe_runtime.desktop.service import DesktopService

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "notes.txt").write_text("the redirect bug lives here", encoding="utf-8")
    command_a = ["python", "-c", "print(1)"]
    command_b = ["python", "-c", "print(2)"]
    server, requests = _fixture_server([
        _chat(tool_calls=[("propose_scope", {"files": ["notes.txt"],
              "checks": [{"argv": command_a, "expected_exit": 0}], "summary": "version A"})]),
        _chat(text="proposed A"),
        _chat(tool_calls=[("propose_scope", {"files": ["notes.txt"],
              "checks": [{"argv": command_b, "expected_exit": 0}], "summary": "version B"})]),
        _chat(text="proposed B"),
        _chat(text="write task ran"),
    ])
    try:
        config = config_value(workspace, f"http://127.0.0.1:{server.server_port}/v1")
        config["capabilities"] = ["read", "write"]
        configuration = save_config(tmp_path, config)
        with DesktopService(state_root=tmp_path / "service",
                            backend=load_native_backend(configuration, tmp_path / "native")) as service:
            def discovery(request_id, prompt):
                started = service.handle(dict(requestId=request_id, method="workbench.startDiscovery",
                                              payload=dict(workspacePath=str(workspace), prompt=prompt)))
                assert started["ok"], started
                done = wait_snapshot(service, lambda s: s["header"]["responseEnded"])
                task_id = done["activeSessionId"]
                assert "write" not in service.backend._tasks[task_id]["host"]["capabilities"], (
                    "exploration never holds write capability")
                return task_id

            def ingest(request_id, discovery_id):
                answer = service.handle(dict(requestId=request_id, method="workbench.ingestProposal",
                                             payload=dict(discoveryTaskId=discovery_id)))
                assert answer["ok"], answer
                task_id = answer["result"]["taskId"]
                assert task_id != discovery_id
                return task_id, _pending(service, task_id)

            first_id, pending_a = ingest("ing-a", discovery("disc-a", "the redirect is wrong; fix it"))
            second_id, pending_b = ingest("ing-b", discovery("disc-b", "the redirect is wrong; fix it"))
            assert first_id != second_id
            assert pending_a["digest"] != pending_b["digest"]
            assert pending_a["confirmationBinding"] != pending_b["confirmationBinding"]
            # The displayed command and its authorship are the NEW model content.
            assert pending_b["checks"][0]["argv"] == command_b
            shown_check = pending_b["provenance"]["checks"][0]
            assert shown_check["origin"] == "model"
            assert shown_check["fieldOrigins"]["argv"] == "model"
            assert shown_check["fieldOrigins"]["timeout_s"] == "trusted_template"
            assert pending_b["proposalSource"]["summary"] == "version B"
            assert pending_b["budgets"] and pending_b["capabilities"] and pending_b["workspacePath"]

            calls_before = len(requests)
            stale = _confirm(service, "conf-stale", second_id, pending_a["digest"],
                             display_binding=pending_a["confirmationBinding"])
            assert stale["ok"] is False and stale["error"]["code"] == "DRAFT_CONFIRMATION_STALE", stale
            assert service.backend._tasks[second_id].get("run_id") is None, (
                "a refused confirmation must not reach a Core admission")
            assert len(requests) == calls_before, "no write-run model call after a stale click"
            # The refusal republished the current view, so the user can confirm the exact
            # version they are now looking at instead of being stranded in STALE.
            refreshed = _pending(service, second_id)
            assert refreshed["digest"] == pending_b["digest"]
            assert refreshed["confirmationBinding"] == pending_b["confirmationBinding"]

            good = _confirm(service, "conf-ok", second_id, refreshed["digest"],
                            display_binding=refreshed["confirmationBinding"])
            assert good["ok"], good
            final = wait_snapshot(service, lambda s: s["header"]["responseEnded"]
                                  and s["activeSessionId"] == second_id)
            assert final["header"]["taskId"] == second_id
            record = service.backend._tasks[second_id]
            assert record.get("run_id"), "the confirmed write task has its own Core run"
            assert record["host"]["confirmation"]["draft_digest"] == refreshed["digest"]
            assert record["host"]["confirmation"]["confirmed_by_user"] is True
            plan = record["host"]["draft"]["verification_plan"]
            assert plan[0]["value"]["argv"] == command_b
            assert plan[0]["origin"] == "model", "confirming did not rewrite the proposal's author"
            assert record["proposal_source"]["summary"] == "version B"
            assert record["confirmation_binding"] == refreshed["confirmationBinding"]
            assert "write" in record["host"]["capabilities"]
            # The never-confirmed version A left no admission behind.
            assert service.backend._tasks[first_id].get("run_id") is None
            assert len(requests) == 5, len(requests)
    finally:
        server.shutdown()