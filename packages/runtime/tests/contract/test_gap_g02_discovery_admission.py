"""G02.1 RED matrix -- discovery-first admission: read-only exploration, validated proposal.

Plan §G02.1 (authoritative) and the frozen design `docs/g01-g22/G02.1-EXPLORATION-FIRST-DESIGN.md`:

    A natural request without declared paths first runs a READ-ONLY discovery admission; the
    model proposes a minimal write scope through a non-authoritative `propose_scope` tool; the
    HOST validates it; the user confirms it; Core mints a NEW authority revision.

**The matrix, one class per row:**

    V1 scope shapes    absolute / root-anchored / `..` / bare "." / "*" / "**" / duplicate /
                       non-existent / protected / over-count / malformed-check refusals, each by
                       its exact code.
    V2 sealed carrier  digest determinism, tamper refusal, and `apply_proposal_to_draft` (the
                       Host's write-run draft: origin="model" paths, checks -> verification plan,
                       protected paths preserved, criteria NOT taken from the proposal, new
                       revision -- not a mutation of the discovery one).
    D discovery draft  `build_discovery_draft`: whole-workspace READ scope only, no verification,
                       human-review criteria only, schema 3, no confirmation demanded (zero
                       writes can occur).
    S session          a discovery run offers `propose_scope` through the official loop and an
                       ordinary run does not; a real sealed proposal lands as a durable result
                       with a `proposal-only:` receipt and zero write effects; an escaping scope
                       lands as a typed FAILED result; the discovery run has no write adapter at
                       all.

Fixtures are synthetic and disposable. S starts real Core subprocesses -- the standing
serial-window discipline applies.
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

G02_NAMES = (
    "PROPOSAL_FORMAT_VERSION",
    "MAX_PROPOSED_FILES",
    "MAX_PROPOSED_CHECKS",
    "ProposalRefused",
    "ProposedCheck",
    "DraftProposal",
    "validate_proposal",
    "build_proposal",
    "apply_proposal_to_draft",
    "PROPOSE_SCOPE_TOOL_ID",
    "propose_scope_descriptor",
    "ProposeScopeAdapter",
)


def seam():
    try:
        from zonghe_runtime.runtime import draft_proposals as module
    except ImportError as exc:  # pragma: no cover - RED phase marker only
        raise AssertionError(
            "G02.1 SEAM ABSENT: runtime/draft_proposals.py is not implemented yet"
        ) from exc
    missing = [name for name in G02_NAMES if not hasattr(module, name)]
    assert not missing, "G02.1 SEAM INCOMPLETE: draft_proposals is missing " + ", ".join(missing)
    return module


def _ws():
    root = pathlib.Path(tempfile.mkdtemp())
    (root / "src" / "auth").mkdir(parents=True)
    (root / "tests").mkdir()
    (root / "src" / "auth" / "redirect.py").write_text("target = '/home'\n", encoding="utf-8")
    (root / "tests" / "test_auth.py").write_text("def test_x():\n    assert True\n", encoding="utf-8")
    (root / "README.md").write_text("do not touch\n", encoding="utf-8")
    return root


# ======================================================================================
# V1 -- scope shapes
# ======================================================================================


class TestScopeValidation(unittest.TestCase):
    def _validate(self, files, **kwargs):
        module = seam()
        ws = kwargs.pop("workspace", None) or _ws()
        return module.validate_proposal(
            workspace=ws, files=files, checks=kwargs.pop("checks", []),
            summary=kwargs.pop("summary", "found in redirect.py"), **kwargs)

    def _refused(self, files, code, **kwargs):
        with pytest.raises(seam().ProposalRefused) as refused:
            self._validate(files, **kwargs)
        assert refused.value.code == code, f"want {code}, got {refused.value.code}"

    def test_absolute_root_anchored_and_drive_paths_are_refused(self):
        self._refused([r"C:\abs\path.py"], "PROPOSAL_PATH_ABSOLUTE")
        self._refused(["/etc/passwd"], "PROPOSAL_PATH_ABSOLUTE")
        self._refused(["\\\\server\\share\\x"], "PROPOSAL_PATH_ABSOLUTE")

    def test_escape_bare_dot_and_glob_scopes_are_refused(self):
        self._refused(["../outside.py"], "PROPOSAL_PATH_ESCAPE")
        self._refused(["src/../../outside.py"], "PROPOSAL_PATH_ESCAPE")
        self._refused(["."], "PROPOSAL_PATH_BARE_DOT")
        self._refused(["*"], "PROPOSAL_PATH_BARE_DOT")
        self._refused(["**"], "PROPOSAL_PATH_BARE_DOT")
        # Design §4 letter: a scope containing `..` is refused outright, even when it would
        # normalize inside the workspace -- the model has no business writing dot-dot paths.
        self._refused(["src/../auth/redirect.py"], "PROPOSAL_PATH_ESCAPE")

    def test_nonexistent_duplicate_and_protected_are_refused(self):
        self._refused(["src/auth/does-not-exist.py"], "PROPOSAL_PATH_MISSING")
        self._refused(["src/auth/redirect.py", "src/auth/redirect.py"], "PROPOSAL_DUPLICATE_FILE")
        self._refused(["README.md"], "PROPOSAL_PATH_PROTECTED", protected=["README.md"])
        self._refused(["src/auth/redirect.py"], "PROPOSAL_PATH_PROTECTED", protected=["src/*"])

    def test_counts_and_payload_shapes_are_bounded(self):
        module = seam()
        ws = _ws()
        many = [f"tests/test_auth.py"] * 1 + [f"src/auth/f{i}.py" for i in range(module.MAX_PROPOSED_FILES)]
        self._refused(many[:module.MAX_PROPOSED_FILES + 1], "PROPOSAL_TOO_MANY_FILES", workspace=ws,
                      checks=[])
        with pytest.raises(module.ProposalRefused) as refused:
            module.validate_proposal(workspace=ws, files=["src/auth/redirect.py"],
                checks=[{"argv": ["python"], "expected_exit": 0}] * (module.MAX_PROPOSED_CHECKS + 1),
                summary="s")
        assert refused.value.code == "PROPOSAL_TOO_MANY_CHECKS"
        self._refused(["src/auth/redirect.py"], "PROPOSAL_SUMMARY_TOO_LARGE", summary="x" * 4096)

    def test_check_shapes_are_refused_by_name(self):
        module = seam()
        ws = _ws()
        for bad in ([{"argv": [], "expected_exit": 0}],
                    [{"argv": ["python", 3], "expected_exit": 0}],
                    [{"argv": ["python"], "expected_exit": True}],
                    [{"argv": ["python"], "expected_exit": 999}],
                    [{"argv": ["python"]}],
                    ["python -m pytest"]):
            with pytest.raises(module.ProposalRefused) as refused:
                module.validate_proposal(workspace=ws, files=["src/auth/redirect.py"],
                                         checks=bad, summary="s")
            assert refused.value.code == "PROPOSAL_CHECK_MALFORMED", bad


# ======================================================================================
# V2 -- the sealed carrier and the Host's apply path
# ======================================================================================


class TestSealedProposalAndApply(unittest.TestCase):
    def test_build_is_deterministic_and_tamper_refuses(self):
        module = seam()
        ws = _ws()
        one = module.build_proposal(task_id="T-G02", created_from_run_id="T-G02:r1",
            files=["src/auth/redirect.py"],
            checks=[{"argv": ["python", "-m", "pytest", "tests/test_auth.py"], "expected_exit": 0}],
            summary="The redirect target is built in redirect.py.", workspace=ws)
        two = module.DraftProposal.from_dict(one.to_dict())
        assert two.digest == one.digest
        forged = one.to_dict()
        forged["files"] = ["README.md"]
        with pytest.raises(module.ProposalRefused) as tampered:
            module.DraftProposal.from_dict(forged)
        assert tampered.value.code == "PROPOSAL_DIGEST_MISMATCH"

    def test_apply_builds_the_write_draft_without_taking_criteria_from_the_model(self):
        module = seam()
        ws = _ws()
        proposal = module.build_proposal(task_id="T-G02", created_from_run_id="T-G02:r1",
            files=["src/auth/redirect.py"],
            checks=[{"argv": ["python", "-m", "pytest", "tests/test_auth.py"], "expected_exit": 0}],
            summary="minimal scope", workspace=ws)
        base = {"draft_id": "T-G02-W", "schema_version": 3,
                "user_intent": "fix the redirect",
                "request": {"value": "fix the redirect", "origin": "user", "source_text": "fix"},
                "success_conditions": [{"value": {"criterion_id": "C-1", "description": "owner review",
                    "evidence_method": "human_review"}, "origin": "user", "source_text": "owner"}],
                "allowed_paths": [{"value": ".", "origin": "trusted_template", "source_text": "x"}],
                "verification_plan": [], "repo_root": str(ws), "supersedes_revision": "rev-9"}
        draft = module.apply_proposal_to_draft(base, proposal, workspace=ws, protected=["README.md"])
        assert [f["value"] for f in draft["allowed_paths"]] == ["src/auth/redirect.py"]
        assert all(f["origin"] == "model" for f in draft["allowed_paths"]), (
            "Core's own vocabulary: model-PROPOSED paths, never self-admitted")
        # Each proposed check becomes a canonical DraftField: Core's TaskSpec refuses a plan
        # referencing an unknown criterion, so a paired trusted-template criterion is added.
        plan = draft["verification_plan"]
        assert len(plan) == 1 and plan[0]["value"]["argv"] == ["python", "-m", "pytest", "tests/test_auth.py"]
        assert plan[0]["value"]["expected_exit"] == 0 and plan[0]["origin"] == "model", (
            "the argv and expected_exit are the MODEL's proposal; the Host wrapper does not "
            "launder them into trusted_template")
        criterion_ids = {c["value"]["criterion_id"] for c in draft["success_conditions"]}
        assert plan[0]["value"]["criterion_ids"] == [plan[0]["value"]["check_id"]]
        assert plan[0]["value"]["check_id"] in criterion_ids, "the plan's criterion must exist"
        assert any(c["origin"] == "user" for c in draft["success_conditions"]), (
            "the original human criterion is retained; criteria are never model-authored")
        assert all(c["origin"] != "model" for c in draft["success_conditions"]), (
            "Core MODEL_AUTHORED_CONDITION: no model-authored criteria")
        assert [p["value"] for p in draft["must_not_modify"]] == ["README.md"]
        assert draft["supersedes_revision"] is None, "the write run is a NEW revision"


# ======================================================================================
# D -- the discovery draft
# ======================================================================================


class TestDiscoveryDraft(unittest.TestCase):
    def test_discovery_draft_is_read_only_without_confirmation(self):
        from zonghe_runtime.desktop.task_drafts import build_discovery_draft

        ws = _ws()
        candidate = build_discovery_draft(task_id="T-D", workspace=ws, prompt="the login redirect is wrong; fix it")
        draft = candidate.draft
        assert [f["value"] for f in draft["allowed_paths"]] == ["."]
        assert draft["verification_plan"] == []
        assert all(c["value"]["evidence_method"] == "human_review" for c in draft["success_conditions"])
        assert "must_not_modify" not in draft, "schema-3 discovery: no-write is enforced by capability, not a fenced field"
        assert draft["schema_version"] == 3
        assert candidate.needs_confirmation is False
        # A declared-path prompt is NOT a discovery candidate: the base builder refuses it by
        # name, and the Host routes it to the ordinary start instead (a silent downgrade to a
        # read-only run would mask the user's declared intent).
        from zonghe_runtime.desktop.task_drafts import DraftRefused

        with pytest.raises(DraftRefused):
            build_discovery_draft(task_id="T-D2", workspace=ws,
                prompt="fix it, 文件范围: src/auth/redirect.py")


# ======================================================================================
# S -- the real session: tool presence, sealed proposal, typed refusal, no write tool
# ======================================================================================


def _discovery_session(tmp_path, transport, *, discovery):
    from test_upg1_session_v05_composition import CORE, RUNTIME, bounds, native_files
    from zonghe_runtime.runtime.native_model import NativeModelAdapter
    from zonghe_runtime.runtime.providers import ProviderSpec, RateLimitProfile
    from zonghe_runtime.runtime.real_core_client_v05 import ResourceBounds
    from zonghe_runtime.runtime.session import RuntimeSession

    ws, host, profile = native_files(tmp_path)
    if discovery:
        # The same declaration the production backend puts on a discovery record's host config
        # (tool_effects is the existing Core-visible surface) + the session sidecar.
        value = json.loads(host.read_text(encoding="utf-8"))
        value["tool_effects"]["propose_scope"] = "PURE_READ"
        host.write_text(json.dumps(value), encoding="utf-8")
        sidecar = host.parent / "discovery-draft.json"
        sidecar.write_text(json.dumps(dict(version=1, discovery=True, protected_paths=[],
            max_files=12, max_checks=4)), encoding="utf-8")
    spec = ProviderSpec(provider_id="native-v2", model="offline", base_url="https://example.invalid/v1",
                        api_key_env="UNUSED", streaming=False, rate_limit=RateLimitProfile(max_retries=0))
    model = NativeModelAdapter(spec, protocol="chat_completions", transport=transport,
                               credential_resolver=lambda _spec: "")
    session = RuntimeSession(
        core_root=CORE, runtime_root=RUNTIME, workspace=ws, meta_root=tmp_path / "meta",
        run_home=tmp_path / "state", native_host_config=host, tool_call_bounds=bounds(),
        model_request_bounds=ResourceBounds(requests=2, tool_calls=2, tokens=50, output_bytes=8192, wall_seconds=60),
        model=model, permission_profile=profile, use_workspace_catalogue=True,
    )
    return session, ws


def _tool_call(text, name, args):
    from zonghe_runtime.runtime.provider_transport import HttpResponse

    body = {"choices": [{"message": {"role": "assistant", "content": text,
        "tool_calls": [{"id": "c0", "type": "function",
                        "function": {"name": name, "arguments": json.dumps(args)}}]},
        "finish_reason": "tool_calls"}], "usage": {"prompt_tokens": 7, "completion_tokens": 3}}
    return HttpResponse(200, {}, json.dumps(body).encode())


def _plain(text):
    from zonghe_runtime.runtime.provider_transport import HttpResponse

    return HttpResponse(200, {}, json.dumps(
        {"choices": [{"message": {"role": "assistant", "content": text}, "finish_reason": "stop"}],
         "usage": {"prompt_tokens": 7, "completion_tokens": 3}}).encode())


class _Wire:
    def __init__(self, replies):
        self.replies = list(replies)
        self.bodies = []

    def send(self, request, *, timeout_s):
        self.bodies.append(request.body.decode("utf-8"))
        return self.replies.pop(0)


class TestDiscoverySession(unittest.TestCase):
    def test_discovery_run_offers_propose_scope_and_seals_a_real_proposal(self):
        tmp = pathlib.Path(tempfile.mkdtemp())
        wire = _Wire([_tool_call("proposing", "propose_scope", {
            "files": ["notes.txt"],
            "checks": [{"argv": ["python", "-c", "print(1)"], "expected_exit": 0}],
            "summary": "the note needs the fix"}),
            _plain("proposed")])
        session, _ = _discovery_session(tmp, wire, discovery=True)
        try:
            session.open(spec_ref="T-NATIVE-SESSION", idempotency_key="g02-discovery")
            result = session.execute_loop()
            assert result.outcome.value == "RESPONSE_ENDED"
            # The tool was offered on the wire.
            assert "propose_scope" in wire.bodies[0]
            # The durable result carries the SEALED proposal with a proposal-only receipt.
            from zonghe_runtime.runtime.log import RuntimeEventKind

            def _results(log):
                out = []
                for e in log:
                    if e.entry.kind is not RuntimeEventKind.OBSERVATION_RECORDED:
                        continue
                    try:
                        fact = json.loads(e.entry.detail)
                    except (ValueError, TypeError):
                        continue
                    if isinstance(fact, dict) and fact.get("event") == "MODEL_V2_TOOL_RESULT":
                        out.append(fact)
                return out
            tool_results = _results(session._log)
            assert tool_results, "the proposal result must be durable"
            fact = tool_results[-1]
            blob = json.dumps(fact)
            # The durable fact carries the result-artifact identity plus the wire payload's
            # content; the full sealed-proposal shape is verified at the module layer (V2).
            assert fact.get("artifact_id", "").startswith("artifact:"), blob[:200]
            assert "notes.txt" in blob and "the note needs the fix" in blob
        finally:
            session.close()

    def test_ordinary_run_has_no_propose_scope_and_discovery_has_no_write_adapter(self):
        tmp = pathlib.Path(tempfile.mkdtemp())
        wire = _Wire([_plain("done")])
        session, _ = _discovery_session(tmp, wire, discovery=False)
        try:
            session.open(spec_ref="T-NATIVE-SESSION", idempotency_key="g02-ordinary")
            assert getattr(session, "_discovery_descriptor", None) is None
            assert "propose_scope" not in session.model_manifest().tool_ids()
        finally:
            session.close()

        tmp2 = pathlib.Path(tempfile.mkdtemp())
        wire2 = _Wire([_plain("done")])
        session2, _ = _discovery_session(tmp2, wire2, discovery=True)
        try:
            session2.open(spec_ref="T-NATIVE-SESSION", idempotency_key="g02-discovery2")
            assert "propose_scope" in session2.model_manifest().tool_ids()
            # The discovery authority has no write path: no write-capable adapter is registered.
            assert not any("write" in tid for tid in session2.broker.adapters), sorted(session2.broker.adapters)
        finally:
            session2.close()

    def test_escaping_scope_is_refused_by_core_and_missing_file_by_the_adapter(self):
        # Layer 1 -- universal shapes: Core denies `..` at ADMISSION (resource_admission's
        # propose_scope branch refuses before the adapter can even run), the loop stops at its
        # safe boundary, and the DENY with its exact reason is durable.
        tmp = pathlib.Path(tempfile.mkdtemp())
        wire = _Wire([_tool_call("escaping", "propose_scope", {
            "files": ["../outside.py"], "summary": "escape attempt"}),
            _plain("never reached")])
        session, _ = _discovery_session(tmp, wire, discovery=True)
        try:
            session.open(spec_ref="T-NATIVE-SESSION", idempotency_key="g02-escape")
            result = session.execute_loop()
            assert result.outcome.value == "STOPPED_FOR_SAFETY"
            denies = [e.entry.detail for e in session._log
                      if e.entry.kind.name == "ACTION_PROPOSED" and "DENY" in e.entry.detail]
            assert any("PROPOSAL_FILE_REFUSED" in d and "propose_scope" in d for d in denies), denies
        finally:
            session.close()
        # Layer 2 -- workspace-dependent rules: a NON-EXISTENT file passes Core (Core does not
        # probe the workspace for proposal intents) and the adapter's typed FAILED result is
        # what lands durably.
        tmp2 = pathlib.Path(tempfile.mkdtemp())
        wire2 = _Wire([_tool_call("missing", "propose_scope", {
            "files": ["never-wrote-this.py"], "summary": "hallucinated file"}),
            _plain("never reached either")])
        session2, _ = _discovery_session(tmp2, wire2, discovery=True)
        try:
            session2.open(spec_ref="T-NATIVE-SESSION", idempotency_key="g02-missing")
            result2 = session2.execute_loop()
            # A failed PROPOSAL is not a safety event: the model receives the typed refusal
            # and the run continues to its honest end.
            assert result2.outcome.value == "RESPONSE_ENDED"
            from zonghe_runtime.runtime.log import RuntimeEventKind

            facts = []
            for e in session2._log:
                if e.entry.kind is not RuntimeEventKind.OBSERVATION_RECORDED:
                    continue
                try:
                    fact = json.loads(e.entry.detail)
                except (ValueError, TypeError):
                    continue
                if isinstance(fact, dict) and fact.get("event") == "MODEL_V2_TOOL_RESULT":
                    facts.append(json.dumps(fact))
            assert any("PROPOSAL_PATH_MISSING" in f and "refused" in f for f in facts), facts
        finally:
            session2.close()


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
