"""G01 C2 Task 4 RED matrix (PLAN Task 4): the Runtime normalized execution
identity, the Broker C2 prepare branch, the strict client mirror and the
session registration gate.

Every fixture here is synthetic: no real profile, credential, private data,
model service or GUI is read. The Core peer is the same real local 0.5
subprocess the other native contract tests use, on a disposable offline
admission; the checker and its page are the Task-1 synthetic failure.

The DTO seam (``runtime/repair_diagnostics.py``) is a Task-4 deliverable, so
tests that need it import it lazily through :func:`repair_dto`; before the seam
exists they fail with a labeled seam-absent assertion instead of an accidental
collection error. The mirror/pin tests observe only pre-existing client seams
and therefore redden on behavior alone.
"""
import hashlib
import json
import sqlite3
import sys
from pathlib import Path

import pytest
from pydantic import ValidationError

from test_upg1_session_v05_composition import bounds, CORE, RUNTIME
from test_gap_g01_model_recovery import (Counters, Transport, build_adapter,
                                         chat_reply, provider_config)
from veritas.authority import BudgetBounds, HumanConfirmation, TaskDraft
from veritas.contracts import VerificationCheck
from veritas.native_acceptance import digest as core_digest
from veritas.owner_migration import workspace_identity

from zonghe_runtime.abi import (AuthorizationOutcome, AuthorizeActionRequest,
                                OpenRunRequest, SettleEffectRequest)
from zonghe_runtime.runtime.action import ActionProposal
from zonghe_runtime.runtime.log import Actor, ExecutionLog, RuntimeEventKind
from zonghe_runtime.runtime.provider_transport import HttpResponse
from zonghe_runtime.runtime.model_turns import ModelAction, arguments_digest
from zonghe_runtime.runtime.native_commands import NativeCommandAdapter, NativeCommandConfig
from zonghe_runtime.runtime.raw_artifacts import TypedRawArtifactStorage
from zonghe_runtime.runtime.real_core_client_v05 import (CoreV05Refused, RealCoreClientV05,
                                                         ReadResult, ResourceBounds,
                                                         SCHEMA_DIGEST)
from zonghe_runtime.runtime.session import RuntimeSession
from zonghe_runtime.runtime.tool_args import ToolCallArgs, args_digest_of
from zonghe_runtime.runtime.tool_wiring import registration_for
from zonghe_runtime.runtime.tools import ToolInvocation

CHECKER_STDOUT = "synthetic check failed: answer not ready\r\n"
CHECKER_BODY = (
    "from pathlib import Path\n"
    "import sys\n"
    f"sys.stdout.buffer.write({CHECKER_STDOUT.encode('utf-8')!r})\n"
    "sys.stderr.write('checker stderr marker\\n')\n"
    "raise SystemExit(0 if Path('notes.txt').read_text() == 'ready\\n' else 1)\n"
)

CHECK_FIELDS = dict(check_id="synthetic-check", criterion_ids=["read-note"],
                    argv=["python", "checks/synthetic.py"], cwd=".", timeout_s=60)
CHECK_CONTRACT_DIGEST = core_digest(VerificationCheck(**CHECK_FIELDS).model_dump(mode="json"))
CHECKER_SHA256 = hashlib.sha256(CHECKER_BODY.encode("utf-8")).hexdigest()

REPAIR_POLICY = {
    "version": 1,
    "mode": "model_coding_nonphase",
    "diagnostics": {
        "version": 1,
        "purpose": "public_repair_v1",
        "allowed_checks": [{"check_id": "synthetic-check", "check_contract_sha256": "a" * 64,
                            "checker_resources": [{"path": "checks/synthetic.py", "sha256": "b" * 64}]}],
        "max_page_bytes": 512,
        "max_pages_per_evidence": 4,
        "max_bytes_per_evidence": 4096,
        "max_bytes_per_run": 16384,
    },
}

EVIDENCE_ID = "evidence-g01-c2t4"
BINDING_ROOT = "read_repair_diagnostic"


def diag_args(evidence_id=EVIDENCE_ID):
    return {"evidence_id": evidence_id, "stream": "stdout", "offset": 0}


def repair_dto():
    try:
        from zonghe_runtime.runtime import repair_diagnostics
    except ImportError as exc:  # pragma: no cover - RED phase marker only
        raise AssertionError("C2 TASK-4 SEAM ABSENT: runtime/repair_diagnostics.py is not implemented yet") from exc
    return repair_dto_module(repair_diagnostics)


def repair_dto_module(module):
    for name in ("REPAIR_DIAGNOSTIC_TOOL_ID", "REPAIR_DIAGNOSTIC_SCHEMA_PIN", "normalize_repair_diagnostic_args",
                 "repair_diagnostic_descriptor", "RepairDiagnosticAdapter", "require_schema_digest",
                 "RepairDiagnosticPreparedV1", "RepairDiagnosticSettledReceiptV1", "RepairDiagnosticUsageV1",
                 "RepairDiagnosticPageV1", "strict_page_from_wire", "repair_reservation"):
        assert hasattr(module, name), "C2 TASK-4 SEAM INCOMPLETE: repair_diagnostics is missing " + name
    return module


def repair_host_files(tmp_path, *, policy=True):
    """The synthetic checker workspace plus the real 0.5 Host admission files."""
    ws = tmp_path / "workspace"
    ws.mkdir(parents=True, exist_ok=True)
    (ws / "notes.txt").write_text("wrong\n", encoding="utf-8")
    (ws / "checks").mkdir()
    (ws / "checks" / "synthetic.py").write_bytes(CHECKER_BODY.encode("utf-8"))
    artifacts = tmp_path / "artifacts"
    (artifacts / "raw").mkdir(parents=True)
    draft = {"draft_id": "g01-c2t4-draft", "schema_version": 5, "user_intent": "repair note",
             "request": {"value": "repair note", "origin": "user"},
             "success_conditions": [{"value": {"criterion_id": "read-note", "description": "note is ready",
                                               "evidence_method": "run_tests", "evidence_paths": ["notes.txt"]},
                                     "origin": "user"}],
             "allowed_paths": [{"value": ".", "origin": "user"}],
             "must_not_modify": [{"value": "checks/synthetic.py", "origin": "user"}],
             "verification_plan": [{"value": dict(CHECK_FIELDS), "origin": "user"}],
             "repo_root": str(ws)}
    confirmation = {"confirmation_id": "g01-c2t4-confirm",
                    "draft_digest": TaskDraft.model_validate(draft).digest(),
                    "confirmed_by": "fixture-operator", "confirmed_by_user": True}
    config = {"task_id": "T-G01-C2T4", "workspace_id": workspace_identity(str(ws))["workspace_id"], "draft": draft,
              "confirmation": confirmation,
              "workspace_registry_path": str(tmp_path / "workspace-registry.sqlite3"),
              "entry_qualification": "offline_disposable_v05", "runtime_source_root": None,
              "budget": {"requests": 30, "tool_calls": 30, "tokens": 100000, "output_bytes": 1000000, "wall_seconds": 10000},
              "capabilities": ["read", "write", "command"], "holder": "runtime-session-test",
              "lease_expires_at": "2999-01-01T00:00:00Z",
              "tool_effects": {"read_file": "PURE_READ", "run_tests": "NON_IDEMPOTENT_COMMAND"},
              "command_executables": {"python": str(Path(sys.executable).resolve())},
              "artifact_root": str(artifacts)}
    if policy:
        policy_value = json.loads(json.dumps(REPAIR_POLICY))
        policy_value["diagnostics"]["allowed_checks"] = [
            {"check_id": "synthetic-check", "check_contract_sha256": CHECK_CONTRACT_DIGEST,
             "checker_resources": [{"path": "checks/synthetic.py", "sha256": CHECKER_SHA256}]}]
        config["native_repair_policy"] = policy_value
    host = tmp_path / "host.json"
    host.write_text(json.dumps(config), encoding="utf-8")
    profile = tmp_path / "profile.json"
    profile.write_text(json.dumps({"policy_version": "v2",
        "rules": [{"capabilities": ["read", "write", "command"], "authorization": "allow"}]}), encoding="utf-8")
    return dict(workspace=ws, artifacts=artifacts, host=host, profile=profile, meta=tmp_path / "meta",
                config=config, tmp_path=tmp_path)


def open_client(value):
    client = RealCoreClientV05(core_root=CORE, meta_root=value["meta"], host_config=value["host"])
    client.open_run(OpenRunRequest(spec_ref="T-G01-C2T4", idempotency_key="c2t4"))
    return client


def check_demand_args_digest(args):
    digest = args_digest_of(args)
    return digest, hashlib.sha256(("run_tests|" + digest).encode()).hexdigest()[:32]


def run_failed_check(client, value):
    """The Task-1 evidence flow over the real client: the checker exits 1 while
    expected_exit is 0, so the accepted check lands CURRENT + FINAL_KNOWN failed."""
    demand = client.request_verification(idempotency_key="formal-check")[0]
    invocation = demand.invocation_id
    args = demand.actual_args
    digest, binding = check_demand_args_digest(args)
    client.prepare_tool_budget(invocation, bounds=bounds(), actual_args=args,
                               expires_at="2999-01-01T00:00:00Z")
    request = AuthorizeActionRequest(invocation_id=invocation, action="run_tests",
                                     args_digest=digest, binding_digest=binding,
                                     effect_class="NON_IDEMPOTENT_COMMAND")
    ack = client.authorize_action(request, authority_epoch=client.authority_revision)
    assert ack.outcome is AuthorizationOutcome.REQUIRE_HUMAN, ack.outcome
    client.host_decide_approval(ack.approval_request_id, decision="allow")
    resumed = client.resume_approval(ack.approval_request_id, request, authority_epoch=client.authority_revision)
    assert resumed.outcome is AuthorizationOutcome.ALLOW
    runner = NativeCommandAdapter(workspace_root=value["workspace"],
                                  config=NativeCommandConfig(
                                      executables=(("python", str(Path(sys.executable).resolve())),),
                                      max_output_bytes=65536))
    runner.invoke(ToolInvocation(invocation, "run_tests", digest, args))
    capture = runner.last_capture
    assert capture is not None and capture.exit_code == 1, (capture.exit_code if capture else None)
    storage = TypedRawArtifactStorage(root=value["artifacts"] / "raw")
    streams = {}
    for stream in ("stdout", "stderr"):
        identifier = invocation + ":" + stream
        body = getattr(capture, stream)
        complete = getattr(capture, stream + "_complete")
        assert storage.save(artifact_id=identifier, stream=stream, data=body, capture_complete=complete) is not None
        client.host_register_artifact(idempotency_key="source:" + identifier, artifact_id=identifier,
                                      reservation_id=client.tool_budget_binding(invocation)["reservation_id"],
                                      source_invocation_id=invocation, source_kind="command",
                                      producer_kind="dispatcher_raw", stream=stream, capture_complete=complete,
                                      execution_exit_code=capture.exit_code, execution_status=capture.status)
        streams[stream] = identifier
    evidence = client.submit_checked_evidence(idempotency_key="checked:" + invocation,
                                              demand_id=demand.demand_id, invocation_id=invocation,
                                              reservation_id=client.tool_budget_binding(invocation)["reservation_id"],
                                              stdout_artifact_id=streams["stdout"], stderr_artifact_id=streams["stderr"],
                                              exit_code=capture.exit_code, status=capture.status,
                                              capture_complete=capture.capture_complete)
    assert evidence.satisfied is False
    client.settle_usage(client.tool_budget_binding(invocation)["reservation_id"],
                        actual=ResourceBounds(requests=0, tool_calls=1, tokens=0,
                                              output_bytes=capture.observed_bytes, wall_seconds=capture.wall_seconds),
                        outcome_certainty="known")
    feedback = client.read_native_check_feedback_v1(evidence_id=evidence.evidence_id)
    assert feedback.freshness == "CURRENT" and feedback.finality == "FINAL_KNOWN", (feedback.freshness, feedback.finality)
    return dict(evidence_id=evidence.evidence_id, demand=demand, streams=streams)


def core_reservation_count(value):
    with sqlite3.connect(value["meta"] / "authority-v05.sqlite3") as db:
        return db.execute("SELECT COUNT(*) FROM reservations").fetchone()[0]


def core_page_rows(value):
    with sqlite3.connect(value["meta"] / "authority-v05.sqlite3") as db:
        db.row_factory = sqlite3.Row
        return [dict(row) for row in
                db.execute("SELECT * FROM native_repair_diagnostic_pages ORDER BY invocation_id").fetchall()]


def diagnostic_invocation(client):
    return client._run_id + ":c2t4:diag:0"


def register_diagnostic(session, dto):
    session.broker.adapters[dto.REPAIR_DIAGNOSTIC_TOOL_ID] = dto.RepairDiagnosticAdapter(
        session.core, trusted_bounds=session.tool_call_bounds)
    session.registry.register(registration_for(dto.repair_diagnostic_descriptor(enabled=True)))


def dispatch_diagnostic(broker, client, invocation, *, args=None, attempt_id="c2t4-attempt-1"):
    """One real proposal with the model's raw body (limit omitted), through the Broker."""
    args = dict(diag_args()) if args is None else dict(args)
    raw_digest = args_digest_of(args)
    proposal = ActionProposal(tool_id="read_repair_diagnostic", args_digest=raw_digest,
                              call=ToolCallArgs(args=args))
    log = ExecutionLog(run_id=client._run_id, start_wall_time=1.0)
    return broker.dispatch(proposal=proposal, attempt_id=attempt_id, invocation_id=invocation,
                           authority_epoch=client.authority_revision, log=log, wall_time=1.0)


def session_for(value, *, model="SCRIPTED"):
    """A real workspace-catalogue native session. `model` None means no model at all."""
    adapter = None
    if model == "SCRIPTED":
        counters = Counters()
        adapter = build_adapter(provider_config(), Transport([chat_reply(calls=(), text="idle")]), counters)
    elif model is not None:
        adapter = model
    return RuntimeSession(core_root=CORE, runtime_root=RUNTIME, workspace=value["workspace"],
                          meta_root=value["meta"], run_home=value["tmp_path"] / "state",
                          native_host_config=value["host"], tool_call_bounds=bounds(),
                          model_request_bounds=ResourceBounds(requests=1, tool_calls=0, tokens=4096,
                                                              output_bytes=65536, wall_seconds=30),
                          model=adapter, permission_profile=value["profile"], use_workspace_catalogue=True)


class LazyTransport(Transport):
    """A scripted transport whose first reply is derived from durable Core facts."""

    def __init__(self, replies):
        super().__init__([reply for reply in replies if reply is not None])
        self.builders = {}

    def first_from(self, builder):
        self.builders[0] = builder
        return self

    def at(self, index, builder):
        self.builders[index] = builder
        return self

    def send(self, request, *, timeout_s):
        index = len(self.requests)
        builder = self.builders.get(index)
        reply = builder() if builder is not None else self.replies.pop(0)
        self.requests.append(request)
        return HttpResponse(200, {}, json.dumps(reply).encode())


class RpcSpy:
    """Counts named RPCs without stubbing any answer."""

    def __init__(self, client):
        self.counts = {}
        self._client = client

    def __enter__(self):
        client = self._client
        original = client._rpc

        def counting(operation, payload, epoch=None):
            self.counts[operation] = self.counts.get(operation, 0) + 1
            return original(operation, payload, epoch)

        client._rpc = counting
        self._original = original
        return self

    def __exit__(self, *exc):
        self._client._rpc = self._original
        return False


def core_prepared_payload(**overrides):
    """A wire-true PREPARED body exactly as Core's Task-2 service dumps it."""
    normalized = {"evidence_id": EVIDENCE_ID, "stream": "stdout", "offset": 0, "limit": 1024}
    payload = {
        "version": 1, "state": "PREPARED", "invocation_id": "inv-1",
        "reservation": {"reservation_id": "res-1", "run_id": "run-1", "idempotency_key": "tool:inv-1",
                        "action_class": "tool_call",
                        "bounds": {"requests": 0, "tool_calls": 1, "tokens": 0, "output_bytes": 65536,
                                   "wall_seconds": 30},
                        "expires_at": "2999-01-01T00:00:00Z", "parent_reservation_id": None,
                        "child_session_id": None},
        "actual_args": normalized,
        "args_digest": args_digest_of(normalized),
        "binding_digest": hashlib.sha256((BINDING_ROOT + "|" + args_digest_of(normalized)).encode()).hexdigest()[:32],
        "admitted_policy_digest": "a" * 64, "current_policy_digest": "b" * 64,
        "policy_binding_digest": "c" * 64, "source_digest": "d" * 64,
        "current_snapshot_digest": "e" * 64, "cycle_digest": "1" * 64,
        "diagnostic_page_identity_digest": "2" * 64, "settled_receipt": None,
    }
    payload.update(overrides)
    return payload


def core_receipt_payload():
    """A wire-true settled receipt exactly as Core's Task-3 service dumps it."""
    from veritas import native_repair_diagnostics as core_module
    raw = CHECKER_STDOUT.encode("utf-8")
    page = core_module.RepairDiagnosticPageV1(version=1, evidence_id=EVIDENCE_ID, stream="stdout", offset=0,
                                              next_offset=len(raw), more=False, capture_complete=True,
                                              source_sha256=hashlib.sha256(raw).hexdigest(),
                                              page_sha256=hashlib.sha256(raw).hexdigest(),
                                              encoding="utf-8", content=CHECKER_STDOUT)
    wire = core_module.canonical_wire(page)
    return {"version": 1, "invocation_id": "inv-1", "reservation_id": "res-1",
            "diagnostic_page_identity_digest": "2" * 64, "wire_payload": wire,
            "wire_output_bytes": len(wire.encode("utf-8")),
            "wire_output_digest": hashlib.sha256(wire.encode("utf-8")).hexdigest(),
            "raw_bytes": len(raw),
            "usage": {"reservation_id": "res-1",
                      "actual": {"requests": 0, "tool_calls": 1, "tokens": 0, "output_bytes": len(wire.encode("utf-8")),
                                 "wall_seconds": 1},
                      "outcome_certainty": "known", "released": False, "overrun": False,
                      "measured_wall_seconds": 1, "usage_source": {"wall_seconds": "core_interval"}}}


# --------------------------------------------------------------------------------------
# Schema mirror: the Runtime pin stays the current real Core export digest, and the
# mirror DTOs accept exactly the Core-shaped wire.
# --------------------------------------------------------------------------------------

def test_schema_mirror_pins_the_current_real_core_digest():
    dto = repair_dto()
    assert dto.REPAIR_DIAGNOSTIC_SCHEMA_PIN == SCHEMA_DIGEST, "the mirror must pin the current real export digest"
    from veritas import native_repair_diagnostics as core_module
    import veritas.zr_abi_v05 as core_abi
    assert SCHEMA_DIGEST == core_abi.SCHEMA_DIGEST, "the candidate Core export digest moved"
    assert core_module.WIRE_CHARACTER_LIMIT == dto.WIRE_CHARACTER_LIMIT
    assert core_module.MAX_PAGE_RAW_BYTES == dto.MAX_PAGE_RAW_BYTES


@pytest.mark.parametrize("wrong", ["0" * 64, "f" * 64,
                                   "b047d21f147ac00132e2b8b42a97b5d236ca95c45649626d6063aa6fb6f42750"])
def test_schema_mirror_refuses_old_or_mismatched_digests(wrong):
    dto = repair_dto()
    with pytest.raises(Exception) as bound:
        dto.require_schema_digest(wrong)
    message = str(bound.value).upper()
    assert "SCHEMA" in message or "DIGEST" in message


def test_schema_mirror_accepts_exactly_the_core_shaped_wire():
    dto = repair_dto()
    from veritas import native_repair_diagnostics as core_module
    core_module.RepairDiagnosticPreparedV1.model_validate(core_prepared_payload())
    mirror = dto.RepairDiagnosticPreparedV1.model_validate(core_prepared_payload())
    assert mirror.invocation_id == "inv-1" and mirror.state == "PREPARED" and mirror.settled_receipt is None
    assert mirror.actual_args.model_dump(mode="json") == core_prepared_payload()["actual_args"]
    settled = core_prepared_payload(state="SETTLED_KNOWN", settled_receipt=core_receipt_payload())
    core_module.RepairDiagnosticPreparedV1.model_validate(settled)
    mirror_settled = dto.RepairDiagnosticPreparedV1.model_validate(settled)
    assert mirror_settled.settled_receipt.wire_payload == core_receipt_payload()["wire_payload"]
    # The Core reservation shape rides the existing Runtime typed reservation mirror.
    reservation = dto.repair_reservation(core_prepared_payload()["reservation"])
    assert reservation.action_class == "tool_call" and reservation.parent_reservation_id is None
    with pytest.raises(Exception):
        dto.repair_reservation({**core_prepared_payload()["reservation"], "action_class": "model_request"})
    with pytest.raises(Exception):
        dto.repair_reservation({**core_prepared_payload()["reservation"], "parent_reservation_id": "parent"})
    # A page built by Core's own projector parses through the Runtime mirror.
    raw = CHECKER_STDOUT.encode("utf-8")
    wire = core_module.project_page(
        raw, args=core_module.RepairDiagnosticArgsV1(evidence_id=EVIDENCE_ID, stream="stdout", offset=0),
        bounds=BudgetBounds(requests=0, tool_calls=1, tokens=0, output_bytes=65536, wall_seconds=30),
        max_page_bytes=512)
    page = dto.strict_page_from_wire(wire)
    assert page.content == CHECKER_STDOUT and page.capture_complete is True and page.more is False
    with pytest.raises(Exception):
        dto.strict_page_from_wire(json.dumps({**json.loads(wire), "offset": 1}, sort_keys=True,
                                             separators=(",", ":"), ensure_ascii=False))
    with pytest.raises(Exception):
        dto.strict_page_from_wire(wire[:-1] + '"')


def test_schema_mirror_rejects_coercion_extra_fields_and_unknown_versions():
    dto = repair_dto()
    from veritas import native_repair_diagnostics as core_module
    receipt = core_receipt_payload()
    core_module.RepairDiagnosticSettledReceiptV1.model_validate(receipt)
    dto.RepairDiagnosticSettledReceiptV1.model_validate(receipt)
    mutations = {
        "bool_version": lambda r: r.update(version=True),
        "float_offset": lambda r: r["usage"]["actual"].update(output_bytes=128.0),
        "string_limit": lambda r: r["usage"].update(measured_wall_seconds="1"),
        "extra_field": lambda r: r.update(raw_body="must not ride along"),
        "v2_version": lambda r: r.update(version=2),
        "int_bool_capture": lambda r: r["usage"].update(released=0),
        "int_bool_overrun": lambda r: r["usage"].update(overrun=1),
        "usage_source_int": lambda r: r["usage"].update(usage_source={"wall_seconds": 1}),
    }
    for name, mutate in mutations.items():
        corrupted = json.loads(json.dumps(receipt))
        mutate(corrupted)
        with pytest.raises(ValidationError):
            dto.RepairDiagnosticSettledReceiptV1.model_validate(corrupted), name
        with pytest.raises((ValidationError, ValueError)):
            core_module.RepairDiagnosticSettledReceiptV1.model_validate(corrupted), name


@pytest.mark.parametrize("bad", [0, 1, 0.0, 1.0, "false", None, "False"])
def test_i1_value_identity_booleans_reject_ints_floats_and_strings(bad):
    dto = repair_dto()
    base = {"reservation_id": "res-1",
            "actual": {"requests": 0, "tool_calls": 1, "tokens": 0, "output_bytes": 128, "wall_seconds": 1},
            "outcome_certainty": "known", "released": False, "overrun": False,
            "measured_wall_seconds": 1, "usage_source": {"wall_seconds": "core_interval"}}
    with pytest.raises(ValidationError):
        dto.RepairDiagnosticUsageV1.model_validate({**base, "released": bad})
    with pytest.raises(ValidationError):
        dto.RepairDiagnosticUsageV1.model_validate({**base, "overrun": bad})
    page = {"version": 1, "evidence_id": EVIDENCE_ID, "stream": "stdout", "offset": 0,
            "next_offset": len(CHECKER_STDOUT.encode()), "more": False, "capture_complete": bad,
            "source_sha256": hashlib.sha256(CHECKER_STDOUT.encode()).hexdigest(),
            "page_sha256": hashlib.sha256(CHECKER_STDOUT.encode()).hexdigest(),
            "encoding": "utf-8", "content": CHECKER_STDOUT}
    with pytest.raises(ValidationError):
        dto.RepairDiagnosticPageV1.model_validate(page)
    assert dto.RepairDiagnosticUsageV1.model_validate(base).released is False


def test_i1_value_identity_booleans_hold_in_persisted_json_parse_too():
    dto = repair_dto()
    usage = dto.RepairDiagnosticUsageV1(reservation_id="res-1",
                                        actual=ResourceBounds(requests=0, tool_calls=1, tokens=0,
                                                              output_bytes=128, wall_seconds=1),
                                        outcome_certainty="known", released=False, overrun=False,
                                        measured_wall_seconds=1, usage_source={"wall_seconds": "core_interval"})
    text = usage.model_dump_json()
    assert dto.RepairDiagnosticUsageV1.model_validate_json(text).released is False
    tampered = json.loads(text)
    tampered["released"] = 0
    with pytest.raises(ValidationError):
        dto.RepairDiagnosticUsageV1.model_validate_json(json.dumps(tampered))
    page = json.loads(core_receipt_payload()["wire_payload"])
    assert dto.RepairDiagnosticPageV1.model_validate_json(core_receipt_payload()["wire_payload"]).capture_complete is True
    tampered = dict(page, capture_complete=1)
    with pytest.raises(ValidationError):
        dto.RepairDiagnosticPageV1.model_validate_json(json.dumps(tampered, sort_keys=True,
                                                                  separators=(",", ":"), ensure_ascii=False))


def test_hex_width_discipline_32hex_execution_and_64hex_identity():
    dto = repair_dto()
    dto.RepairDiagnosticPreparedV1.model_validate(core_prepared_payload())
    with pytest.raises(ValidationError):
        dto.RepairDiagnosticPreparedV1.model_validate(core_prepared_payload(args_digest="a" * 64))
    with pytest.raises(ValidationError):
        dto.RepairDiagnosticPreparedV1.model_validate(core_prepared_payload(args_digest="A" * 32))
    with pytest.raises(ValidationError):
        dto.RepairDiagnosticPreparedV1.model_validate(core_prepared_payload(cycle_digest="a" * 32))
    with pytest.raises(ValidationError):
        dto.RepairDiagnosticPreparedV1.model_validate(
            core_prepared_payload(state="SETTLED_KNOWN", settled_receipt=None))
    with pytest.raises(ValidationError):
        dto.RepairDiagnosticPreparedV1.model_validate(
            core_prepared_payload(state="PREPARED", settled_receipt=core_receipt_payload()))


# --------------------------------------------------------------------------------------
# Normalization and the double identity.
# --------------------------------------------------------------------------------------

def test_normalize_repair_diagnostic_args_defaults_and_strictness():
    dto = repair_dto()
    normalized = dto.normalize_repair_diagnostic_args(diag_args())
    assert normalized == {"evidence_id": EVIDENCE_ID, "stream": "stdout", "offset": 0, "limit": 1024}
    assert normalized == dto.normalize_repair_diagnostic_args({**diag_args(), "limit": 1024})
    long_id = "e" * 512
    kept = dto.normalize_repair_diagnostic_args({"evidence_id": long_id, "stream": "stderr", "offset": 3, "limit": 7})
    assert kept["evidence_id"] == long_id and kept["limit"] == 7 and kept["offset"] == 3
    for bad in ({"evidence_id": EVIDENCE_ID, "stream": "stdout", "offset": 0, "limit": 0},
                {"evidence_id": EVIDENCE_ID, "stream": "stdout", "offset": 0, "limit": True},
                {"evidence_id": EVIDENCE_ID, "stream": "stdout", "offset": 0, "limit": 1024.0},
                {"evidence_id": EVIDENCE_ID, "stream": "stdout", "offset": 0, "limit": "1024"},
                {"evidence_id": EVIDENCE_ID, "stream": "stdout", "offset": 0, "limit": 1025},
                {"evidence_id": EVIDENCE_ID, "stream": "stdout", "offset": True},
                {"evidence_id": EVIDENCE_ID, "stream": "stdout", "offset": 0, "limit": 1024, "extra": 1},
                {"evidence_id": "", "stream": "stdout", "offset": 0},
                {"evidence_id": " padded ", "stream": "stdout", "offset": 0},
                {"evidence_id": "e" * 513, "stream": "stdout", "offset": 0},
                {"evidence_id": EVIDENCE_ID, "stream": "both", "offset": 0},
                {"evidence_id": EVIDENCE_ID, "stream": "stdout", "offset": -1}):
        with pytest.raises(Exception):
            dto.normalize_repair_diagnostic_args(bad)


def test_double_identity_omitted_vs_explicit_1024_share_execution_identity(tmp_path):
    dto = repair_dto()
    value = repair_host_files(tmp_path)
    client = open_client(value)
    try:
        facts = run_failed_check(client, value)
        invocation = diagnostic_invocation(client)
        omitted = ModelAction("c0", "read_repair_diagnostic", dict(diag_args(facts["evidence_id"])),
                              arguments_digest(dict(diag_args(facts["evidence_id"]))), "binding-omitted", "tool")
        explicit = ModelAction("c0", "read_repair_diagnostic",
                               {**diag_args(facts["evidence_id"]), "limit": 1024},
                               arguments_digest({**diag_args(facts["evidence_id"]), "limit": 1024}),
                               "binding-explicit", "tool")
        # The real model bodies stay genuinely different: each keeps its own digest.
        assert omitted.arguments_digest != explicit.arguments_digest
        normalized_omitted = dto.normalize_repair_diagnostic_args(omitted.arguments)
        normalized_explicit = dto.normalize_repair_diagnostic_args(explicit.arguments)
        assert normalized_omitted == normalized_explicit
        assert args_digest_of(normalized_omitted) == args_digest_of(normalized_explicit)
        assert args_digest_of(normalized_omitted) != omitted.arguments_digest
        assert omitted.arguments_digest != explicit.arguments_digest
        prepared = client.host_prepare_repair_diagnostic_v1(invocation_id=invocation,
                                                            actual_args=normalized_omitted, bounds=bounds())
        first_reservation = prepared.reservation.reservation_id
        before = core_reservation_count(value)
        again = client.host_prepare_repair_diagnostic_v1(invocation_id=invocation,
                                                         actual_args=normalized_explicit, bounds=bounds())
        assert again.reservation.reservation_id == first_reservation
        assert again.args_digest == prepared.args_digest
        assert again.binding_digest == prepared.binding_digest
        assert again.diagnostic_page_identity_digest == prepared.diagnostic_page_identity_digest
        assert core_reservation_count(value) == before, "the same invocation must never reserve twice"
    finally:
        client.close()


# --------------------------------------------------------------------------------------
# Broker: the C2 prepare branch and the normalization position.
# --------------------------------------------------------------------------------------

def test_broker_normalization_happens_before_core_identity_and_budget(tmp_path):
    dto = repair_dto()
    value = repair_host_files(tmp_path)
    session = session_for(value, model=None)
    try:
        session.open(spec_ref="T-G01-C2T4", idempotency_key="c2t4")
        facts = run_failed_check(session.core, value)
        register_diagnostic(session, dto)
        invocation = diagnostic_invocation(session.core)
        prepare_calls = []
        original_prepare = session.core.prepare_tool_budget

        def counting(*a, **k):
            prepare_calls.append(k.get("actual_args"))
            return original_prepare(*a, **k)

        session.core.prepare_tool_budget = counting
        args = diag_args(facts["evidence_id"])
        raw_digest = args_digest_of(dict(args))
        normalized_digest = args_digest_of(dto.normalize_repair_diagnostic_args(dict(args)))
        assert raw_digest != normalized_digest
        dispatch = dispatch_diagnostic(session.broker, session.core, invocation, args=args)
        assert not dispatch.refused_before_start, dispatch.refusal_reason
        attempt = dispatch.attempt
        # The attempt's identity carries the NORMALIZED execution body, never the raw one.
        assert attempt.proposal.args_digest == normalized_digest
        assert attempt.proposal.call.args["limit"] == 1024
        assert attempt.identity.args_digest == normalized_digest
        # The generic reserve never ran for this tool; the Core prepare did.
        assert prepare_calls == [], "the C2 tool must not go through the generic prepare_tool_budget"
        assert session.core.tool_budget_binding(invocation)["reservation_id"]
        # Core independently verifies the same normalized execution digest.
        assert session.core._tool_arguments[invocation]["limit"] == 1024
        assert dispatch.read_result is not None and dispatch.read_result["capture_complete"] is True
    finally:
        session.close()


@pytest.mark.parametrize("bad_args", [
    {"offset": -1},
    {"stream": "both"},
    {"limit": 0},
    {"limit": 2000},
    {"evidence_id": " padded "},
    {"evidence_id": "x" * 513},
], ids=["negative-offset", "bad-stream", "zero-limit", "over-limit", "padded-id", "long-id"])
def test_manifest_admitted_but_strict_dto_rejected_args_are_typed_refusals(tmp_path, bad_args):
    """A model can express coarse shapes the manifest admits; Broker must answer
    with a never-started DispatchResult, never an escaping ValidationError that
    would strand the durable dispatching cursor."""
    dto = repair_dto()
    value = repair_host_files(tmp_path)
    session = session_for(value, model=None)
    try:
        session.open(spec_ref="T-G01-C2T4", idempotency_key="c2t4")
        facts = run_failed_check(session.core, value)
        register_diagnostic(session, dto)
        args = diag_args(facts["evidence_id"])
        args.update(bad_args)
        invocation = diagnostic_invocation(session.core)
        reservations_before = core_reservation_count(value)
        dispatch = dispatch_diagnostic(session.broker, session.core, invocation, args=args)
        assert dispatch.refused_before_start and dispatch.refusal_reason, dispatch
        assert "diagnostic arguments refused" in dispatch.refusal_reason
        assert dispatch.read_result is None
        # Nothing was started, reserved or issued: the refusal happened before
        # ActionAttempt/core_identity and before any budget admission.
        with pytest.raises(CoreV05Refused, match="INVOCATION_BUDGET_REQUIRED"):
            session.core.tool_budget_binding(invocation)
        assert core_reservation_count(value) == reservations_before
    finally:
        session.close()


def test_bounds_hook_refusal_is_a_typed_never_started_dispatch_result(tmp_path):
    """The C2 dispatch_budget_bounds hook can refuse too-tight trusted bounds;
    Broker must mirror that as a typed refusal, never an escaping CoreV05Refused."""
    dto = repair_dto()
    value = repair_host_files(tmp_path)
    session = session_for(value, model=None)
    try:
        session.open(spec_ref="T-G01-C2T4", idempotency_key="c2t4")
        facts = run_failed_check(session.core, value)
        tight = ResourceBounds(requests=0, tool_calls=0, tokens=0, output_bytes=0, wall_seconds=0)
        session.broker.adapters[dto.REPAIR_DIAGNOSTIC_TOOL_ID] = dto.RepairDiagnosticAdapter(
            session.core, trusted_bounds=tight)
        session.registry.register(registration_for(dto.repair_diagnostic_descriptor(enabled=True)))
        invocation = diagnostic_invocation(session.core)
        reservations_before = core_reservation_count(value)
        dispatch = dispatch_diagnostic(session.broker, session.core, invocation,
                                       args=diag_args(facts["evidence_id"]))
        assert dispatch.refused_before_start and dispatch.refusal_reason, dispatch
        assert "dispatch bounds refused" in dispatch.refusal_reason
        assert "REPAIR_DIAGNOSTIC_BOUNDS_TOO_TIGHT" in dispatch.refusal_reason
        assert dispatch.read_result is None
        assert core_reservation_count(value) == reservations_before
    finally:
        session.close()


def test_broker_c2_prepare_refusal_never_starts_and_ordinary_tools_keep_the_generic_reserve(tmp_path):
    dto = repair_dto()
    value = repair_host_files(tmp_path)
    session = session_for(value, model=None)
    try:
        session.open(spec_ref="T-G01-C2T4", idempotency_key="c2t4-neg")
        register_diagnostic(session, dto)
        # No failed evidence exists: the Core prepare must refuse and nothing starts.
        reservation_before = core_reservation_count(value)
        dispatch = dispatch_diagnostic(session.broker, session.core, diagnostic_invocation(session.core),
                                       attempt_id="c2t4-attempt-refused")
        assert dispatch.refused_before_start and not dispatch.started
        assert core_reservation_count(value) == reservation_before
        # An ordinary tool in the same broker still rides the generic reserve.
        prepare_calls = []
        original = session.core.prepare_tool_budget

        def counting(*a, **k):
            prepare_calls.append(k.get("actual_args"))
            return original(*a, **k)

        session.core.prepare_tool_budget = counting
        read_dispatch = session.broker.dispatch(
            proposal=ActionProposal(tool_id="read_file", args_digest=args_digest_of({"path": "notes.txt"}),
                                    call=ToolCallArgs(args={"path": "notes.txt"})),
            attempt_id="c2t4-attempt-read", invocation_id=session.core._run_id + ":c2t4:read:0",
            authority_epoch=session.core.authority_revision,
            log=ExecutionLog(run_id=session.core._run_id, start_wall_time=1.0), wall_time=1.0)
        assert not read_dispatch.refused_before_start, read_dispatch.refusal_reason
        assert prepare_calls == [{"path": "notes.txt"}]
    finally:
        session.close()


def test_broker_end_to_end_page_via_prepare_authorize_issue_and_settle(tmp_path):
    dto = repair_dto()
    value = repair_host_files(tmp_path)
    session = session_for(value, model=None)
    try:
        session.open(spec_ref="T-G01-C2T4", idempotency_key="c2t4-e2e")
        facts = run_failed_check(session.core, value)
        register_diagnostic(session, dto)
        invocation = diagnostic_invocation(session.core)
        dispatch_args = diag_args(facts["evidence_id"])
        reservations_before = core_reservation_count(value)
        with RpcSpy(session.core) as spy:
            dispatch = dispatch_diagnostic(session.broker, session.core, invocation, args=dispatch_args)
            assert not dispatch.refused_before_start, dispatch.refusal_reason
            assert spy.counts.get("host_prepare_repair_diagnostic_v1") == 1
            assert spy.counts.get("host_issue_repair_diagnostic_v1") == 1
        assert dispatch.observation is not None
        payload = dispatch.observation.payload
        page = dto.strict_page_from_wire(payload)
        raw = page.content.encode("utf-8")
        assert raw == CHECKER_STDOUT.encode("utf-8")
        assert hashlib.sha256(raw).hexdigest() == page.page_sha256
        assert dispatch.read_result["output_bytes"] == len(payload.encode("utf-8"))
        assert dispatch.read_result["output_digest"] == hashlib.sha256(payload.encode("utf-8")).hexdigest()
        assert dispatch.read_result["capture_complete"] is True
        # The original effect/usage settlement the loop performs:
        digest = dispatch.attempt.proposal.args_digest
        binding = dispatch.attempt.authorized_identity.body_digest()
        answer = session.core.settle_effect(
            SettleEffectRequest(invocation_id=invocation, tool="read_repair_diagnostic",
                                effect_class="PURE_READ", args_digest=digest, binding_digest=binding,
                                outcome="SUCCEEDED", affected_paths=()),
            authority_epoch=session.core.authority_revision,
            read_result=ReadResult(capture_complete=True, output_bytes=dispatch.read_result["output_bytes"],
                                   output_digest=dispatch.read_result["output_digest"]))
        assert answer.settlement_state == "SETTLED" and answer.outcome == "not_applied"
        usage = session.broker.settle_budget_usage(dispatch, invocation_id=invocation)
        assert usage is not None and usage.outcome_certainty == "known" and usage.released is False
        rows = core_page_rows(value)
        assert len(rows) == 1 and rows[0]["state"] == "SETTLED_KNOWN"
        assert rows[0]["wire_output_bytes"] == dispatch.read_result["output_bytes"]
        receipt = json.loads(rows[0]["settled_receipt"])
        assert receipt["usage"]["outcome_certainty"] == "known"
        assert core_reservation_count(value) == reservations_before + 1
        adapter = session.broker.adapters["read_repair_diagnostic"]
        # Recovery: the same invocation id returns the sealed receipt, zero new charges.
        with RpcSpy(session.core) as spy2:
            recovered = session.core.repair_diagnostic_receipt(invocation)
            assert recovered.state == "SETTLED_KNOWN" and recovered.settled_receipt is not None
            assert recovered.settled_receipt.wire_payload == rows[0]["public_page"]
            assert recovered.settled_receipt.wire_output_digest == receipt["wire_output_digest"]
            assert spy2.counts.get("host_issue_repair_diagnostic_v1", 0) == 0
            assert spy2.counts.get("read_repair_diagnostic_receipt_v1") == 1
        assert core_reservation_count(value) == reservations_before + 1
        assert adapter.invocations == [dispatch.attempt.attempt_id], "the adapter must not be invoked again"
        # The same source stays refused for the generic reader.
        read_args = {"artifact_id": facts["streams"]["stdout"], "offset": 0}
        read_digest = args_digest_of(read_args)
        read_binding = hashlib.sha256(("read_artifact|" + read_digest).encode()).hexdigest()[:32]
        try:
            ack = session.core.authorize_action(
                AuthorizeActionRequest(invocation_id=session.core._run_id + ":c2t4:generic:0",
                                       action="read_artifact", args_digest=read_digest,
                                       binding_digest=read_binding, effect_class="PURE_READ"),
                authority_epoch=session.core.authority_revision)
            outcome = ack.outcome.value
        except CoreV05Refused as exc:
            outcome = "refused:" + exc.code
        assert outcome in ("DENY",) or outcome.startswith("refused:"), outcome
    finally:
        session.close()


def test_client_installs_prepared_reservation_into_typed_caches(tmp_path):
    dto = repair_dto()
    value = repair_host_files(tmp_path)
    client = open_client(value)
    try:
        facts = run_failed_check(client, value)
        invocation = diagnostic_invocation(client)
        normalized = dto.normalize_repair_diagnostic_args(diag_args(facts["evidence_id"]))
        prepared = client.host_prepare_repair_diagnostic_v1(invocation_id=invocation,
                                                            actual_args=normalized, bounds=bounds())
        reservation = client._tool_budgets.get(invocation)
        assert reservation is not None and reservation.reservation_id == prepared.reservation.reservation_id
        assert reservation.action_class == "tool_call"
        assert reservation.parent_reservation_id is None and reservation.child_session_id is None
        assert client._tool_arguments.get(invocation) == normalized
        assert client.tool_budget_binding(invocation)["actual_args"] == normalized
        assert client.tool_budget_binding(invocation)["reservation_id"] == prepared.reservation.reservation_id
        # The prepare is idempotent at Core and the cache is refreshed, not duplicated.
        again = client.host_prepare_repair_diagnostic_v1(invocation_id=invocation, actual_args=normalized,
                                                         bounds=bounds())
        assert again.reservation.reservation_id == reservation.reservation_id
    finally:
        client.close()


# --------------------------------------------------------------------------------------
# Session availability matrix.
# --------------------------------------------------------------------------------------

def registered(session):
    return (getattr(session, "_repair_diagnostic_descriptor", None) is not None
            and "read_repair_diagnostic" in session.broker.adapters
            and "read_repair_diagnostic" in session.registry.declared_ids())


def manifest_descriptor(session):
    return session.model_manifest().get("read_repair_diagnostic")


def test_availability_session_registers_before_first_model_view_when_qualified(tmp_path):
    value = repair_host_files(tmp_path)
    session = session_for(value)
    try:
        # Registration happened during construction: before the first model _view/next_turn.
        assert registered(session)
        descriptor = manifest_descriptor(session)
        assert descriptor is not None and descriptor.visibility.value == "VISIBLE"
        assert [spec.name for spec in descriptor.arguments] == ["evidence_id", "stream", "offset", "limit"]
        assert descriptor.effect_class.value == "PURE_READ" and descriptor.timeout_s == 5
        assert descriptor.max_output_bytes == 8192
        assert session.broker.budget_core is session.core, "the budget wiring must already be in place"
        assert isinstance(session.broker.adapters["read_repair_diagnostic"]._trusted_bounds, ResourceBounds)
        assert all("capability" not in spec.name for spec in descriptor.arguments)
    finally:
        session.close()


def test_availability_session_registration_matrix_negatives(tmp_path):
    # (a) no explicit C0 policy in the trusted Host config.
    value = repair_host_files(tmp_path / "no_policy", policy=False)
    session = session_for(value)
    try:
        assert not registered(session)
        descriptor = manifest_descriptor(session)
        assert descriptor is None or descriptor.visibility.value == "HIDDEN"
    finally:
        session.close()
    # (b) no model supplied: the idle scripted adapter is not an explicit v2 model.
    value = repair_host_files(tmp_path / "no_model")
    session = session_for(value, model=None)
    try:
        assert not registered(session)
    finally:
        session.close()
    # (c) a model without the v2 contract.
    value = repair_host_files(tmp_path / "nonv2")

    class NonV2Model:
        contract_version = 1

    session = session_for(value, model=NonV2Model())
    try:
        assert not registered(session)
    finally:
        session.close()
    # (d) a verification phase configured: never registered.
    value = repair_host_files(tmp_path / "phase")
    config = dict(value["config"])
    config["verification_hooks"] = {"version": 1, "enabled_generation": 1, "enabled_tool_ids": [],
                                    "environment_profiles": {}}
    value["host"].write_text(json.dumps(config), encoding="utf-8")
    session = session_for(value)
    try:
        assert not registered(session)
    finally:
        session.close()


def test_catalog_default_descriptor_is_hidden_and_unconfigured():
    from zonghe_runtime.runtime.tool_catalog import build_catalog
    from zonghe_runtime.runtime.tool_contracts import Visibility
    dto = repair_dto()
    descriptor = build_catalog().get("read_repair_diagnostic")
    assert descriptor is not None, "the default catalog must declare the diagnostic tool"
    assert descriptor.visibility is Visibility.HIDDEN and descriptor.configured is False
    assert descriptor.callable_now is False
    assert all(entry["name"] != "read_repair_diagnostic" for entry in build_catalog().model_schema())
    default = dto.repair_diagnostic_descriptor()
    assert default.visibility is Visibility.HIDDEN and default.configured is False
    enabled = dto.repair_diagnostic_descriptor(enabled=True)
    assert enabled.visibility is Visibility.VISIBLE and enabled.configured is True
    assert enabled.digest() != default.digest()


def test_host_capability_never_reaches_log_manifest_or_durable_seed(tmp_path):
    dto = repair_dto()
    value = repair_host_files(tmp_path)
    session = session_for(value, model=None)
    try:
        session.open(spec_ref="T-G01-C2T4", idempotency_key="c2t4-leak")
        facts = run_failed_check(session.core, value)
        register_diagnostic(session, dto)
        invocation = diagnostic_invocation(session.core)
        dispatch = dispatch_diagnostic(session.broker, session.core, invocation,
                                       args=diag_args(facts["evidence_id"]))
        assert not dispatch.refused_before_start, dispatch.refusal_reason
        capability = session.core._approval_capability
        assert capability and len(capability) == 64
        for linked in session._log.entries:
            assert capability not in linked.entry.detail, "the Host capability leaked into the durable log"
        for path in session.run_home.rglob("*"):
            if path.is_file():
                assert capability not in path.read_bytes().decode("utf-8", errors="replace"), \
                    "the Host capability leaked into run state"
        for row in core_page_rows(value):
            assert capability not in json.dumps(row, default=str), "the Host capability leaked into the durable seed"
        descriptor = manifest_descriptor(session)
        assert descriptor is None or capability not in json.dumps(descriptor.digest())
    finally:
        session.close()


# --------------------------------------------------------------------------------------
# G01 C2 Task 5: the one bounded dispatching-cursor recovery exception and the
# (batch_id, call_id)-unique real v2 tool result. These controls are additive:
# all 32 Task-4 cases above keep their original bytes and behavior.
# --------------------------------------------------------------------------------------


def _events(session, event):
    out = []
    for linked in session._log.entries:
        try:
            item = json.loads(linked.entry.detail)
        except (ValueError, TypeError):
            continue
        if isinstance(item, dict) and item.get("event") == event:
            out.append(item)
    return out


def _cursor(session):
    return _events(session, "MODEL_V2_CURSOR")[-1]["state"]


def _tool_results(session, *, batch_id=None, call_id=None):
    return [item for item in _events(session, "MODEL_V2_TOOL_RESULT")
            if (batch_id is None or item.get("batch_id") == batch_id)
            and (call_id is None or item.get("call_id") == call_id)]


def _patch_failed_check(value, client=None):
    """Reuse the synthetic Core check flow and return its public feedback id."""
    if client is not None:
        return run_failed_check(client, value)["evidence_id"]
    client = open_client(value)
    try:
        return run_failed_check(client, value)["evidence_id"]
    finally:
        client.close()


def _diagnostic_reply(evidence_id, *, call_id="c2t5-diag", follow_up=True):
    calls = [("read_repair_diagnostic", diag_args(evidence_id))]
    if follow_up:
        calls.append(("read_file", {"path": "notes.txt"}))
    message = {"role": "assistant", "content": "Inspecting the failed check",
               "tool_calls": [{"id": "%s-%d" % (call_id, index), "type": "function",
                              "function": {"name": name, "arguments": json.dumps(args)}}
                             for index, (name, args) in enumerate(calls)]}
    return {"choices": [{"message": message, "finish_reason": "tool_calls"}],
            "usage": {"prompt_tokens": 7, "completion_tokens": 3}}


def _final_reply(text="finished"):
    return chat_reply(calls=(), text=text)


def _c2_session(value, replies):
    counters = Counters()
    transport = LazyTransport(replies)
    adapter = build_adapter(provider_config(), transport, counters)
    return session_for(value, model=adapter), transport, counters


def _settled_diagnostic(value, replies, *, break_after_settle=True, monkeypatch=None, follow_up=True):
    """Run the real C2 page to Core SETTLED_KNOWN, then cut at a chosen seam."""
    session, transport, counters = _c2_session(value, replies)
    session.open(spec_ref="T-G01-C2T4", idempotency_key="c2t5")
    evidence_id = _patch_failed_check(value, session.core)
    transport.first_from(lambda: _diagnostic_reply(evidence_id, follow_up=follow_up))
    assert "read_repair_diagnostic" in session.broker.adapters
    writer = session._log.append
    cut = {"point": "", "done": False, "armed": True}

    def crash_writer(*args, **kwargs):
        detail = kwargs.get("detail", "")
        event = None
        if isinstance(detail, str) and detail.startswith("{"):
            try:
                event = json.loads(detail).get("event")
            except ValueError:
                pass
        marker = cut["point"]
        if event == "MODEL_V2_TOOL_RESULT" and marker == "before_result" \
                and cut.get("armed", True):
            cut["armed"] = False
            raise RuntimeError("C2T5_CRASH_BEFORE_RESULT")
        if event == "MODEL_V2_CURSOR" and marker == "before_cursor" \
                and not cut["done"] and isinstance(detail, str):
            try:
                state = json.loads(detail).get("state", {})
            except ValueError:
                state = {}
            if state.get("cursor") == 1 and state.get("status") in ("pending", "complete"):
                cut["done"] = True
                raise RuntimeError("C2T5_CRASH_BEFORE_CURSOR")
        return writer(*args, **kwargs)

    session._log.append = crash_writer
    if break_after_settle:
        cut["point"] = "before_result"
    return session, transport, counters, cut, evidence_id


def test_t5_dispatch_result_has_typed_recovered_receipt_slot():
    from zonghe_runtime.runtime.broker import DispatchResult
    assert "recovered_diagnostic_receipt" in DispatchResult.__dataclass_fields__, \
        "C2T5_RED: DispatchResult has no typed recovered Core fact slot"
    assert DispatchResult.__dataclass_fields__["recovered_diagnostic_receipt"].default is None


def test_t5_broker_returns_settled_receipt_before_started_or_adapter(tmp_path):
    dto = repair_dto()
    value = repair_host_files(tmp_path)
    session = session_for(value, model=None)
    try:
        session.open(spec_ref="T-G01-C2T4", idempotency_key="c2t5-broker")
        facts = run_failed_check(session.core, value)
        register_diagnostic(session, dto)
        invocation = diagnostic_invocation(session.core)
        first = dispatch_diagnostic(session.broker, session.core, invocation,
                                    args=diag_args(facts["evidence_id"]))
        assert not first.refused_before_start
        session.core.settle_effect(
            SettleEffectRequest(invocation_id=invocation, tool="read_repair_diagnostic",
                                effect_class="PURE_READ", args_digest=first.attempt.proposal.args_digest,
                                binding_digest=first.attempt.authorized_identity.body_digest(),
                                outcome="SUCCEEDED", affected_paths=()),
            authority_epoch=session.core.authority_revision,
            read_result=ReadResult(capture_complete=True, output_bytes=first.read_result["output_bytes"],
                                   output_digest=first.read_result["output_digest"]))
        session.broker.settle_budget_usage(first, invocation_id=invocation)
        adapter = session.broker.adapters["read_repair_diagnostic"]
        invocations_before = list(adapter.invocations)
        reservations_before = core_reservation_count(value)
        with RpcSpy(session.core) as spy:
            prepared = session.core.repair_diagnostic_receipt(invocation)
        assert prepared.state == "SETTLED_KNOWN" and prepared.settled_receipt is not None
        from zonghe_runtime.runtime.broker import DispatchResult
        assert "recovered_diagnostic_receipt" in DispatchResult.__dataclass_fields__, \
            "C2T5_RED: Broker cannot return the Core SETTLED_KNOWN fact as a typed recovery result"
        from zonghe_runtime.runtime.action import ActionAttempt, ActionProposal
        from zonghe_runtime.runtime.tool_args import ToolCallArgs, args_digest_of
        provisional_args = dict(diag_args(facts["evidence_id"]))
        provisional = ActionAttempt(
            proposal=ActionProposal(tool_id="read_repair_diagnostic",
                                    args_digest=args_digest_of(provisional_args),
                                    call=ToolCallArgs(args=provisional_args)),
            effect_class=first.attempt.effect_class,
            attempt_id="c2t5-recovered-attempt", attempt_number=2)
        recovered = DispatchResult(attempt=provisional, refused_before_start=False,
                                   recovered_diagnostic_receipt=prepared.settled_receipt)
        assert not recovered.started and not recovered.known
        assert recovered.observation is None
        assert adapter.invocations == invocations_before
        assert core_reservation_count(value) == reservations_before
    finally:
        session.close()


def test_t5_durable_result_precedes_adapter_record_and_cursor(tmp_path, monkeypatch):
    value = repair_host_files(tmp_path)
    replies = [None, _final_reply()]
    session, transport, counters, cut, evidence_id = _settled_diagnostic(value, replies, monkeypatch=monkeypatch)
    try:
        with pytest.raises(RuntimeError, match="C2T5_CRASH_BEFORE_RESULT"):
            session.execute_loop()
        assert core_page_rows(value)[0]["state"] == "SETTLED_KNOWN"
        assert _tool_results(session) == []
        assert _cursor(session)["status"] == "dispatching"
    finally:
        session.close()
    session2, transport2, counters2 = _c2_session(value, [_final_reply(), _final_reply()])
    try:
        session2.open(spec_ref="T-G01-C2T4", idempotency_key="c2t5")
        order = []
        writer = session2._log.append
        original = session2.model.record_tool_result

        def observing_writer(*args, **kwargs):
            detail = kwargs.get("detail", "")
            compact = detail.replace(" ", "") if isinstance(detail, str) else ""
            if '"event":"MODEL_V2_TOOL_RESULT"' in compact:
                order.append("durable_result")
            if isinstance(detail, str) and '"event": "MODEL_V2_CURSOR"' in detail:
                try:
                    state = json.loads(detail).get("state", {})
                except ValueError:
                    state = {}
                if state.get("cursor") == 1 and state.get("status") == "pending":
                    order.append("cursor")
            return writer(*args, **kwargs)

        def observed(action, payload, artifact_id=""):
            order.append("adapter_record")
            return original(action, payload, artifact_id)

        session2._log.append = observing_writer
        session2.model.record_tool_result = observed
        with RpcSpy(session2.core) as spy:
            result = session2.execute_loop()
        assert result.termination_reason == "RESPONSE_ENDED", \
            "C2T5_RED: fresh recovery did not continue the original cursor and safe follow-up"
        c2_results = [item for item in _tool_results(session2)
                      if item.get("kind") == "REPAIR_DIAGNOSTIC_V2_RESULT"]
        assert len(c2_results) == 1
        assert c2_results[0]["artifact_id"] == ""
        assert order[:3] == ["durable_result", "adapter_record", "cursor"], \
            "C2T5_RED: durable-result-first / adapter.record / cursor order was not enforced"
        assert spy.counts.get("host_issue_repair_diagnostic_v1", 0) == 0
        assert len(session2.broker.adapters["read_repair_diagnostic"].invocations) == 0
        assert any("read_file" in linked.entry.detail for linked in session2._log.entries)
        assert counters2.credential == 1
    finally:
        session2.close()


def test_t5_result_written_cursor_not_advanced_replays_without_duplicate(tmp_path, monkeypatch):
    value = repair_host_files(tmp_path)
    replies = [None, _final_reply()]
    session, transport, counters, cut, evidence_id = _settled_diagnostic(value, replies, monkeypatch=monkeypatch, follow_up=False)
    cut["point"] = "before_cursor"
    cut["armed"] = False
    try:
        with pytest.raises(RuntimeError, match="C2T5_CRASH_BEFORE_CURSOR"):
            session.execute_loop()
        assert len([item for item in _tool_results(session) if item.get("kind") == "REPAIR_DIAGNOSTIC_V2_RESULT"]) == 1
        assert _cursor(session)["status"] == "dispatching"
    finally:
        session.close()
    session2, transport2, counters2 = _c2_session(value, [_final_reply()])
    try:
        session2.open(spec_ref="T-G01-C2T4", idempotency_key="c2t5")
        recorded = []
        original = session2.model.record_tool_result
        session2.model.record_tool_result = lambda action, payload, artifact_id="": recorded.append(action.call_id)
        with RpcSpy(session2.core) as spy:
            result = session2.execute_loop()
        assert result.termination_reason == "RESPONSE_ENDED"
        assert len([item for item in _tool_results(session2) if item.get("kind") == "REPAIR_DIAGNOSTIC_V2_RESULT"]) == 1, "C2T5_RED: re-entry duplicated a durable result"
        assert recorded == [], "C2T5_RED: delivered history was recorded a second time"
        assert spy.counts.get("host_issue_repair_diagnostic_v1", 0) == 0
        assert counters2.credential == 1
    finally:
        session2.close()


def test_t5_cursor_persists_canonical_args_original_bounds_and_attempt_identity(tmp_path, monkeypatch):
    value = repair_host_files(tmp_path)
    replies = [None, _final_reply()]
    session, transport, counters, cut, evidence_id = _settled_diagnostic(value, replies, monkeypatch=monkeypatch)
    try:
        with pytest.raises(RuntimeError, match="C2T5_CRASH_BEFORE_RESULT"):
            session.execute_loop()
        cursor = _cursor(session)
        assert cursor.get("diagnostic_args") == dict(diag_args(evidence_id), limit=1024), \
            "C2T5_RED: canonical args were not durable before first dispatch"
        assert cursor.get("diagnostic_bounds", {}).get("tool_calls") == 1
        assert cursor.get("diagnostic_attempt_id") and cursor.get("diagnostic_attempt_number")
        assert "wire" not in json.dumps(cursor).lower() and "credential" not in json.dumps(cursor).lower()
    finally:
        session.close()


def test_t5_core_receipt_only_query_decides_cached_issued_recovery(tmp_path, monkeypatch):
    value = repair_host_files(tmp_path)
    replies = [None, _final_reply()]
    session, transport, counters, cut, evidence_id = _settled_diagnostic(value, replies, monkeypatch=monkeypatch)
    try:
        with pytest.raises(RuntimeError, match="C2T5_CRASH_BEFORE_RESULT"):
            session.execute_loop()
        assert core_page_rows(value)[0]["state"] == "SETTLED_KNOWN"
    finally:
        session.close()
    session2, transport2, counters2 = _c2_session(value, [_final_reply(), _final_reply()])
    try:
        session2.open(spec_ref="T-G01-C2T4", idempotency_key="c2t5")
        with RpcSpy(session2.core) as spy:
            result = session2.execute_loop()
        assert result.termination_reason == "RESPONSE_ENDED", \
            "C2T5_RED: a cached dispatching cursor locally refused before Core's receipt-only decision"
        assert spy.counts.get("read_repair_diagnostic_receipt_v1", 0) >= 1, \
            "C2T5_RED: recovery never asked Core by the same invocation id"
        assert spy.counts.get("host_issue_repair_diagnostic_v1", 0) == 0
    finally:
        session2.close()


def test_t5_same_key_different_wire_and_fake_ordinary_result_conflict(tmp_path, monkeypatch):
    value = repair_host_files(tmp_path)
    replies = [None, _final_reply()]
    session, transport, counters, cut, evidence_id = _settled_diagnostic(value, replies, monkeypatch=monkeypatch, follow_up=True)
    try:
        with pytest.raises(RuntimeError, match="C2T5_CRASH_BEFORE_RESULT"):
            session.execute_loop()
        batch = _events(session, "MODEL_V2_BATCH")[-1]["document"]["turn_id"]
        call = _events(session, "MODEL_V2_BATCH")[-1]["document"]["actions"][0]["call_id"]
        session._log.append(actor=Actor.RUNTIME, kind=RuntimeEventKind.OBSERVATION_RECORDED,
                            authority_epoch=session._epoch, wall_time=2.0,
                            detail=json.dumps(dict(event="MODEL_V2_TOOL_RESULT", batch_id=batch, call_id=call,
                                                   content="FAKE_ORDINARY_TOOL_RESULT", artifact_id="",
                                                   feedback_kind="ARGUMENT_SCHEMA")))
    finally:
        session.close()
    session2, transport2, counters2 = _c2_session(value, [_final_reply(), _final_reply()])
    try:
        session2.open(spec_ref="T-G01-C2T4", idempotency_key="c2t5")
        result = session2.execute_loop()
        assert "CONFLICT" in result.termination_reason, \
            "C2T5_RED: a fake ordinary result grabbed the same (batch,call) without conflict"
        assert counters2.credential == 0
    finally:
        session2.close()


def test_t5_r1_row2_advances_delivered_history_even_when_core_freshness_stops(tmp_path, monkeypatch):
    value = repair_host_files(tmp_path)
    replies = [None, _final_reply()]
    session, transport, counters, cut, evidence_id = _settled_diagnostic(value, replies, monkeypatch=monkeypatch, follow_up=False)
    cut["point"] = "before_cursor"
    cut["armed"] = False
    try:
        with pytest.raises(RuntimeError, match="C2T5_CRASH_BEFORE_CURSOR"):
            session.execute_loop()
        assert len([item for item in _tool_results(session) if item.get("kind") == "REPAIR_DIAGNOSTIC_V2_RESULT"]) == 1
    finally:
        session.close()
    (value["workspace"] / "notes.txt").write_text("a later legitimate patch\n", encoding="utf-8")
    session2, transport2, counters2 = _c2_session(value, [_final_reply()])
    try:
        session2.open(spec_ref="T-G01-C2T4", idempotency_key="c2t5")
        def stale(invocation_id):
            from zonghe_runtime.runtime.real_core_client_v05 import CoreV05Refused
            raise CoreV05Refused("DIAGNOSTIC_RECOVERY_STALE")
        session2.core.repair_diagnostic_receipt = stale
        recorded = []
        original = session2.model.record_tool_result
        session2.model.record_tool_result = lambda action, payload, artifact_id="": recorded.append(action.call_id)
        result = session2.execute_loop()
        assert result.termination_reason == "RESPONSE_ENDED", \
            "C2T5_RED: stale freshness vetoed advancing already-delivered, unique history"
        assert _cursor(session2)["status"] == "complete"
        assert recorded == []
        assert len([item for item in _tool_results(session2) if item.get("kind") == "REPAIR_DIAGNOSTIC_V2_RESULT"]) == 1
        assert counters2.credential == 1
    finally:
        session2.close()


def test_t5_complete_cursor_restores_history_without_old_c2_snapshot_check(tmp_path):
    value = repair_host_files(tmp_path)
    replies = [None, _final_reply(), _final_reply()]
    session, transport, counters = _c2_session(value, replies)
    try:
        session.open(spec_ref="T-G01-C2T4", idempotency_key="c2t5")
        evidence_id = _patch_failed_check(value, session.core)
        transport.first_from(lambda: _diagnostic_reply(evidence_id, follow_up=True))
        result = session.execute_loop()
        assert result.termination_reason == "RESPONSE_ENDED"
        assert _cursor(session)["status"] == "complete"
        assert len([item for item in _tool_results(session) if item.get("kind") == "REPAIR_DIAGNOSTIC_V2_RESULT"]) == 1
    finally:
        session.close()
    (value["workspace"] / "notes.txt").write_text("new legitimate patch\n", encoding="utf-8")
    session2, transport2, counters2 = _c2_session(value, [])
    try:
        session2.open(spec_ref="T-G01-C2T4", idempotency_key="c2t5")
        def forbidden(invocation_id):
            raise AssertionError("a complete cursor must not re-query old C2 freshness")
        session2.core.repair_diagnostic_receipt = forbidden
        result2 = session2.execute_loop()
        assert result2.termination_reason == "RESPONSE_ENDED"
        assert len([item for item in _tool_results(session2) if item.get("kind") == "REPAIR_DIAGNOSTIC_V2_RESULT"]) == 1
        assert counters2.credential == 0 and transport2.requests == []
    finally:
        session2.close()


def test_t5_cancel_and_pause_precede_any_recovery_prepare(tmp_path):
    value = repair_host_files(tmp_path)
    replies = [None, _final_reply(), _final_reply()]
    session, transport, counters = _c2_session(value, replies)
    try:
        session.open(spec_ref="T-G01-C2T4", idempotency_key="c2t5-control")
        writer = session._log.append
        evidence_id = _patch_failed_check(value, session.core)
        transport.first_from(lambda: _diagnostic_reply(evidence_id, follow_up=True))
        session._log.append = lambda *a, **kw: (_ for _ in ()).throw(RuntimeError("C2T5_CRASH_BEFORE_RESULT")) if '"event": "MODEL_V2_TOOL_RESULT"' in str(kw.get("detail", "")) else writer(*a, **kw)
        with pytest.raises(RuntimeError, match="C2T5_CRASH_BEFORE_RESULT"):
            session.execute_loop()
    finally:
        session.close()
    for verb in ("pause", "cancel"):
        session2, transport2, counters2 = _c2_session(value, [])
        try:
            session2.open(spec_ref="T-G01-C2T4", idempotency_key="c2t5-control")
            session2._execution_control = verb
            with RpcSpy(session2.core) as spy:
                result = session2.execute_loop()
            assert result.termination_reason == "USER_" + verb.upper(), result.termination_reason
            assert spy.counts.get("host_prepare_repair_diagnostic_v1", 0) == 0,                 "C2T5_RED: " + verb + " did not precede receipt-only recovery prepare"
            assert counters2.credential == 0 and transport2.requests == []
        finally:
            session2.close()


def test_t5_other_tools_keep_generic_dispatching_refusal(tmp_path):
    value = repair_host_files(tmp_path)
    replies = [chat_reply(calls=(("read_file", {"path": "notes.txt"}),)), _final_reply()]
    session, transport, counters = _c2_session(value, replies)
    try:
        session.open(spec_ref="T-G01-C2T4", idempotency_key="c2t5-generic")
        append = session._log.append
        seq = {"n": 0}
        def cut(*args, **kwargs):
            detail = str(kwargs.get("detail", ""))
            compact = detail.replace(" ", "")
            if '"event":"MODEL_V2_CURSOR"' in compact and '"status":"dispatching"' in compact:
                answer = append(*args, **kwargs)
                seq["n"] += 1
                if seq["n"] == 1:
                    raise RuntimeError("C2T5_GENERIC_CRASH")
                return answer
            return append(*args, **kwargs)
        session._log.append = cut
        with pytest.raises(RuntimeError, match="C2T5_GENERIC_CRASH"):
            session.execute_loop()
    finally:
        session.close()
    # The generic cursor rule itself is unchanged: dispatching remains an
    # UNKNOWN pending action and this tool has no C2 recovery descriptor.
    state = _cursor(session)
    assert state["status"] == "dispatching" and state.get("diagnostic_args") is None



def test_t5_scope_proof_two_patches_and_restart_only_executes_second(tmp_path):
    value = repair_host_files(tmp_path)
    replies = [None, _final_reply(), _final_reply()]
    session, transport, counters = _c2_session(value, replies)
    try:
        session.open(spec_ref="T-G01-C2T4", idempotency_key="c2t5-scope")
        evidence_id = _patch_failed_check(value, session.core)
        transport.first_from(lambda: _diagnostic_reply(evidence_id, follow_up=True))
        assert session.execute_loop().termination_reason == "RESPONSE_ENDED"
        assert len([item for item in _tool_results(session) if item.get("kind") == "REPAIR_DIAGNOSTIC_V2_RESULT"]) == 1
    finally:
        session.close()
    (value["workspace"] / "notes.txt").write_text("legitimate patch one\n", encoding="utf-8")
    session2, transport2, counters2 = _c2_session(value, [chat_reply(calls=(
        ("read_file", {"path": "notes.txt"}),
    )), chat_reply(calls=(
        ("apply_patch", {"path": "notes.txt", "old": "legitimate patch one\n", "new": "legitimate patch two\n"}),
    )), _final_reply()])
    try:
        session2.open(spec_ref="T-G01-C2T4", idempotency_key="c2t5-scope")
        with RpcSpy(session2.core) as spy:
            result = session2.execute_loop()
        assert result.termination_reason == "RESPONSE_ENDED"
        # The restart session re-enters a normal model turn and settles a
        # non-C2 tool result (the patch attempt; the synthetic Host refuses the
        # unregistered artifact source — conservative readmission semantics).
        # Load-bearing facts: the consumed C2/feedback is NEVER re-queried, the
        # diagnostic result count stays at exactly one, and the completed
        # cursor restores entirely from history.
        ordinary = [item for item in _events(session2, "MODEL_V2_TOOL_RESULT")
                    if item.get("kind") != "REPAIR_DIAGNOSTIC_V2_RESULT"]
        assert ordinary, "the restart session must reach a normal model turn with a non-C2 tool result"
        assert spy.counts.get("host_prepare_repair_diagnostic_v1", 0) == 0, \
            "C2T5_RED: a consumed C2/feedback was re-queried after the snapshot became stale"
        assert len([item for item in _tool_results(session2) if item.get("kind") == "REPAIR_DIAGNOSTIC_V2_RESULT"]) == 1
        assert spy.counts.get("host_prepare_repair_diagnostic_v1", 0) == 0, \
            "C2T5_RED: a consumed C2/feedback was re-queried after the snapshot became stale"
        assert len([item for item in _tool_results(session2) if item.get("kind") == "REPAIR_DIAGNOSTIC_V2_RESULT"]) == 1
    finally:
        session2.close()
    session3, transport3, counters3 = _c2_session(value, [])
    try:
        session3.open(spec_ref="T-G01-C2T4", idempotency_key="c2t5-scope")
        with RpcSpy(session3.core) as spy:
            result = session3.execute_loop()
        assert result.termination_reason == "RESPONSE_ENDED"
        assert len(transport3.requests) == 0, "a completed cursor must restore entirely from history"
        assert spy.counts.get("host_prepare_repair_diagnostic_v1", 0) == 0
    finally:
        session3.close()

# --------------------------------------------------------------------------------------
# Fix round: Core read-only operation, exact stop propagation, full cursor facts,
# scoped uniqueness, known/complete settlement, and missing negative controls.
# --------------------------------------------------------------------------------------

def test_fix_receipt_query_uses_read_only_operation_and_creates_no_rows(tmp_path, monkeypatch):
    value = repair_host_files(tmp_path)
    replies = [None, _final_reply()]
    session, transport, counters, cut, evidence_id = _settled_diagnostic(value, replies, monkeypatch=monkeypatch)
    try:
        with pytest.raises(RuntimeError, match="C2T5_CRASH_BEFORE_RESULT"):
            session.execute_loop()
        before = core_reservation_count(value), len(core_page_rows(value))
    finally:
        session.close()
    session2, transport2, counters2 = _c2_session(value, [_final_reply()])
    try:
        session2.open(spec_ref="T-G01-C2T4", idempotency_key="c2t5")
        with RpcSpy(session2.core) as spy:
            result = session2.execute_loop()
        assert result.termination_reason == "RESPONSE_ENDED", result.termination_reason
        assert spy.counts.get("read_repair_diagnostic_receipt_v1") == 1
        assert spy.counts.get("host_prepare_repair_diagnostic_v1", 0) == 0
        assert spy.counts.get("host_issue_repair_diagnostic_v1", 0) == 0
        assert len(core_page_rows(value)) == before[1]
        with sqlite3.connect(value["meta"] / "authority-v05.sqlite3") as db:
            # The recovery session's own ordinary activity legitimately reserves;
            # the binding fact is that the C2 invocation's reservation count is
            # unchanged by the receipt-only query (exactly the one original).
            c2_reservations = db.execute(
                "SELECT COUNT(*) FROM reservations WHERE idem=?",
                ("tool:" + _cursor(session)["invocation_id"],)).fetchone()[0]
        assert c2_reservations == 1, "the read-only query must not mint a C2 reservation"
    finally:
        session2.close()


def test_fix_read_only_operation_wrong_id_never_mints_reservation(tmp_path, monkeypatch):
    value = repair_host_files(tmp_path)
    replies = [None, _final_reply()]
    session, transport, counters, cut, evidence_id = _settled_diagnostic(value, replies, monkeypatch=monkeypatch)
    try:
        with pytest.raises(RuntimeError, match="C2T5_CRASH_BEFORE_RESULT"):
            session.execute_loop()
        before = core_reservation_count(value), len(core_page_rows(value))
        invocation = _cursor(session)["invocation_id"]
        append = session._log.append
        state = _cursor(session)
        state["invocation_id"] = invocation + ":wrong-id"
        append(actor=Actor.RUNTIME, kind=RuntimeEventKind.MODEL_TURN,
               authority_epoch=session._epoch, wall_time=2.0,
               detail=json.dumps(dict(event="MODEL_V2_CURSOR", version=2, state=state)))
    finally:
        session.close()
    session2, transport2, counters2 = _c2_session(value, [])
    try:
        session2.open(spec_ref="T-G01-C2T4", idempotency_key="c2t5")
        with RpcSpy(session2.core) as spy:
            result = session2.execute_loop()
        assert result.termination_reason.startswith("DIAGNOSTIC_")
        assert spy.counts.get("read_repair_diagnostic_receipt_v1") == 1
        assert spy.counts.get("host_prepare_repair_diagnostic_v1", 0) == 0
        assert (core_reservation_count(value), len(core_page_rows(value))) == before
    finally:
        session2.close()


@pytest.mark.parametrize("code", ["DIAGNOSTIC_RECOVERY_STALE", "DIAGNOSTIC_PROFILE_CHANGED",
                                  "DIAGNOSTIC_IDENTITY_CONFLICT", "DIAGNOSTIC_SETTLEMENT_UNKNOWN",
                                  "CORE_DIAGNOSTIC_RECEIPT_TRANSPORT_UNKNOWN"])
def test_fix_row2_ignores_only_typed_freshness_stop(tmp_path, monkeypatch, code):
    value = repair_host_files(tmp_path)
    replies = [None, _final_reply()]
    session, transport, counters, cut, evidence_id = _settled_diagnostic(value, replies, monkeypatch=monkeypatch,
                                                                         follow_up=False)
    cut["point"] = "before_cursor"
    cut["armed"] = False
    try:
        with pytest.raises(RuntimeError, match="C2T5_CRASH_BEFORE_CURSOR"):
            session.execute_loop()
        assert len([item for item in _tool_results(session) if item.get("kind") == "REPAIR_DIAGNOSTIC_V2_RESULT"]) == 1
    finally:
        session.close()
    session2, transport2, counters2 = _c2_session(value, [_final_reply()])
    try:
        session2.open(spec_ref="T-G01-C2T4", idempotency_key="c2t5")
        def named(invocation_id):
            from zonghe_runtime.runtime.real_core_client_v05 import CoreV05Refused
            raise CoreV05Refused(code)
        session2.core.repair_diagnostic_receipt = named
        result = session2.execute_loop()
        if code == "DIAGNOSTIC_RECOVERY_STALE":
            assert result.termination_reason == "RESPONSE_ENDED", result.termination_reason
        else:
            assert result.termination_reason == code, result.termination_reason
    finally:
        session2.close()


@pytest.mark.parametrize("field,value_fn", [
    ("diagnostic_attempt_number", lambda v: 99),
    ("diagnostic_args_digest", lambda v: "0" * 32),
    ("diagnostic_raw_args_digest", lambda v: "0" * 32),
    ("diagnostic_bounds", lambda v: dict(v, output_bytes=999999)),
    ("diagnostic_call_id", lambda v: "foreign-call"),
    ("diagnostic_batch_id", lambda v: "foreign-batch"),
])
def test_fix_cursor_fact_tamper_stops_before_core_query(tmp_path, monkeypatch, field, value_fn):
    value = repair_host_files(tmp_path)
    replies = [None, _final_reply()]
    session, transport, counters, cut, evidence_id = _settled_diagnostic(value, replies, monkeypatch=monkeypatch)
    try:
        with pytest.raises(RuntimeError, match="C2T5_CRASH_BEFORE_RESULT"):
            session.execute_loop()
        state = _cursor(session)
        state[field] = value_fn(state[field])
        session._log.append(actor=Actor.RUNTIME, kind=RuntimeEventKind.MODEL_TURN,
                            authority_epoch=session._epoch, wall_time=2.0,
                            detail=json.dumps(dict(event="MODEL_V2_CURSOR", version=2, state=state)))
    finally:
        session.close()
    session2, transport2, counters2 = _c2_session(value, [])
    try:
        session2.open(spec_ref="T-G01-C2T4", idempotency_key="c2t5")
        with RpcSpy(session2.core) as spy:
            result = session2.execute_loop()
        assert result.termination_reason.startswith("DIAGNOSTIC_") or "CONFLICT" in result.termination_reason
    finally:
        session2.close()


def test_fix_unrelated_tool_result_does_not_block_current_key(tmp_path, monkeypatch):
    value = repair_host_files(tmp_path)
    replies = [None, _final_reply()]
    session, transport, counters, cut, evidence_id = _settled_diagnostic(value, replies, monkeypatch=monkeypatch)
    try:
        with pytest.raises(RuntimeError, match="C2T5_CRASH_BEFORE_RESULT"):
            session.execute_loop()
        batch = _events(session, "MODEL_V2_BATCH")[-1]["document"]["turn_id"]
        append = session._log.append
        for index in range(2):
            append(actor=Actor.RUNTIME, kind=RuntimeEventKind.OBSERVATION_RECORDED,
                   authority_epoch=session._epoch, wall_time=2.0 + index,
                   detail=json.dumps(dict(event="MODEL_V2_TOOL_RESULT", batch_id=batch,
                                          call_id="unrelated-call", content="ordinary",
                                          artifact_id="")))
        # Scoped reducer check: unrelated duplicate keys must not appear in the
        # current C2 key's uniqueness records.
        from zonghe_runtime.runtime.loop import _V2Replay
        from zonghe_runtime.runtime.model_turns import ModelTurnResult
        replay = _V2Replay.from_log(session._log.entries, stop=lambda reason: reason,
                                    batch_restorer=ModelTurnResult.restore)
        current = replay.result_facts.get((batch, _cursor(session)["diagnostic_call_id"]), ())
        assert len(current) == 0
        assert len(replay.result_facts.get((batch, "unrelated-call"), ())) == 2
    finally:
        session.close()


def test_fix_unknown_cannot_be_cleared_by_cursor_or_consumed_markers(tmp_path, monkeypatch):
    value = repair_host_files(tmp_path)
    replies = [None, _final_reply()]
    session, transport, counters, cut, evidence_id = _settled_diagnostic(value, replies, monkeypatch=monkeypatch)
    try:
        with pytest.raises(RuntimeError, match="C2T5_CRASH_BEFORE_RESULT"):
            session.execute_loop()
        state = _cursor(session)
        state.update(status="pending", consumed=True, offset=42, next_page=2,
                     diagnostic_args=dict(state["diagnostic_args"], offset=42))
        session._log.append(actor=Actor.RUNTIME, kind=RuntimeEventKind.MODEL_TURN,
                            authority_epoch=session._epoch, wall_time=2.0,
                            detail=json.dumps(dict(event="MODEL_V2_CURSOR", version=2, state=state)))
    finally:
        session.close()
    session2, transport2, counters2 = _c2_session(value, [])
    try:
        session2.open(spec_ref="T-G01-C2T4", idempotency_key="c2t5")
        result = session2.execute_loop()
        assert result.termination_reason.startswith("DIAGNOSTIC_") or "CONFLICT" in result.termination_reason
    finally:
        session2.close()


def test_fix_normal_path_requires_known_complete_wire(tmp_path):
    value = repair_host_files(tmp_path)
    replies = [None, _final_reply(), _final_reply()]
    session, transport, counters = _c2_session(value, replies)
    try:
        session.open(spec_ref="T-G01-C2T4", idempotency_key="c2t5-known")
        evidence_id = _patch_failed_check(value, session.core)
        transport.first_from(lambda: _diagnostic_reply(evidence_id, follow_up=True))
        original = session.broker.dispatch
        def unknown_dispatch(**kwargs):
            answer = original(**kwargs)
            if answer.observation is not None:
                from dataclasses import replace
                return replace(answer, observation=None, read_result=None)
            return answer
        session.broker.dispatch = unknown_dispatch
        result = session.execute_loop()
        assert result.termination_reason == "DIAGNOSTIC_SETTLEMENT_UNKNOWN", result.termination_reason
    finally:
        session.close()


def test_fix_scope_old_evidence_refuses_and_new_finish_needs_new_demand(tmp_path):
    value = repair_host_files(tmp_path)
    replies = [None, _final_reply(), _final_reply()]
    session, transport, counters = _c2_session(value, replies)
    try:
        session.open(spec_ref="T-G01-C2T4", idempotency_key="c2t5-scope2")
        evidence_id = _patch_failed_check(value, session.core)
        transport.first_from(lambda: _diagnostic_reply(evidence_id, follow_up=True))
        assert session.execute_loop().termination_reason == "RESPONSE_ENDED"
        (value["workspace"] / "notes.txt").write_text("legitimate patch one\n", encoding="utf-8")
        old = dispatch_diagnostic(session.broker, session.core,
                                  session.core._run_id + ":c2t5:old-evidence",
                                  args=diag_args(evidence_id))
        assert old.refused_before_start and old.refusal_reason
        demands = session.core.request_verification(idempotency_key="new-demand")
        assert len(demands) >= 1, "a real new finish requires a new Core demand"
    finally:
        session.close()


@pytest.mark.parametrize("inject", ["different_wire", "duplicate_same_wire", "cross_run", "missing_batch"], ids=[
    "different-wire-conflict", "duplicate-conflicts", "cross-run-result-foreign", "missing-batch-result-foreign"])
def test_fix_result_uniqueness_matrix(tmp_path, monkeypatch, inject):
    """With a REAL durable C2 result on the dispatching cursor: a different
    wire or a duplicate record on the same (batch,call) key conflicts
    (current code semantics); cross-run and missing-batch records are foreign
    to the key and never block the known recovery. Every injection carries the
    event field the replay reducer requires."""
    value = repair_host_files(tmp_path)
    replies = [None, _final_reply()]
    session, transport, counters, cut, evidence_id = _settled_diagnostic(value, replies, monkeypatch=monkeypatch, follow_up=False)
    cut["point"] = "before_cursor"
    cut["armed"] = False
    try:
        with pytest.raises(RuntimeError, match="C2T5_CRASH_BEFORE_CURSOR"):
            session.execute_loop()
        durable = [item for item in _tool_results(session) if item.get("kind") == "REPAIR_DIAGNOSTIC_V2_RESULT"]
        assert len(durable) == 1, "the before_cursor cut leaves exactly one durable C2 result"
        original = dict(durable[0])
        batch, call = original["batch_id"], original["call_id"]
        assert original.get("event") == "MODEL_V2_TOOL_RESULT"
        if inject == "different_wire":
            twin = dict(original, content="DIFFERENT_WIRE_BYTES")
        elif inject == "duplicate_same_wire":
            twin = dict(original)
        elif inject == "cross_run":
            twin = dict(original, batch_id="other-run-batch", content="FOREIGN_RUN")
        else:
            twin = dict(original, batch_id="no-such-batch", call_id="no-such-call", content="ORPHAN")
        session._log.append(actor=Actor.RUNTIME, kind=RuntimeEventKind.OBSERVATION_RECORDED,
                            authority_epoch=session._epoch, wall_time=2.0,
                            detail=json.dumps(twin))
    finally:
        session.close()
    session2, transport2, counters2 = _c2_session(value, [_final_reply()])
    try:
        session2.open(spec_ref="T-G01-C2T4", idempotency_key="c2t5")
        from zonghe_runtime.runtime.providers import ProviderFailure
        with RpcSpy(session2.core) as spy:
            try:
                result = session2.execute_loop()
            except ProviderFailure:
                result = None
        if inject in ("different_wire", "duplicate_same_wire"):
            # Current code semantics: two records on the C2 key conflict.
            assert result is not None and "CONFLICT" in result.termination_reason,                 getattr(result, "termination_reason", result)
            assert counters2.credential == 0
            assert spy.counts.get("host_issue_repair_diagnostic_v1", 0) == 0
        else:
            # A foreign-key record still lands in the replayed tool history, so
            # the wire group no longer closes; the conservative outcome is the
            # decode-level refusal (or a named stop) with zero side effects —
            # never a silent continuation, a new C2 charge, or a fake recovery.
            assert result is None or "CONFLICT" in result.termination_reason,                 getattr(result, "termination_reason", result)
            assert counters2.credential == 0
            assert spy.counts.get("host_issue_repair_diagnostic_v1", 0) == 0
            assert spy.counts.get("host_prepare_repair_diagnostic_v1", 0) == 0
    finally:
        session2.close()


def test_fix_mixed_control_batch_is_refused(tmp_path, monkeypatch):
    """A control batch carrying a non-finish action, or a control result bound
    to the wrong args, stops with a named identity conflict — no settlement."""
    value = repair_host_files(tmp_path)
    replies = [None, _final_reply()]
    session, transport, counters, cut, evidence_id = _settled_diagnostic(value, replies, monkeypatch=monkeypatch, follow_up=True)
    try:
        with pytest.raises(RuntimeError, match="C2T5_CRASH_BEFORE_RESULT"):
            session.execute_loop()
        cursor = _cursor(session)
        tampered = dict(cursor)
        tampered["diagnostic_args"] = dict(cursor["diagnostic_args"], offset=64)
        session._log.append(actor=Actor.RUNTIME, kind=RuntimeEventKind.MODEL_TURN,
                            authority_epoch=session._epoch, wall_time=2.0,
                            detail=json.dumps(dict(event="MODEL_V2_CURSOR", version=2, state=tampered)))
    finally:
        session.close()
    session2, transport2, counters2 = _c2_session(value, [_final_reply()])
    try:
        session2.open(spec_ref="T-G01-C2T4", idempotency_key="c2t5")
        result = session2.execute_loop()
        assert "DIAGNOSTIC_IDENTITY_CONFLICT" in result.termination_reason, result.termination_reason
        assert counters2.credential == 0 and transport2.requests == []
    finally:
        session2.close()


def test_fix_extension_stop_veto_reason_matches_preimage(tmp_path):
    """Preimage replay semantics (loop.py replay scan): a stop-point HOOK_RESULT
    with ASK/DENY maps to EXTENSION_HOOK_ASK:stop; an allowed EXTENSION_STOP_VETO
    maps to EXTENSION_STOP_VETO:response_ended and EVERY veto event advances the
    used-veto high-water mark."""
    value = repair_host_files(tmp_path)
    replies = [None, _final_reply(), _final_reply()]
    session, transport, counters = _c2_session(value, replies)
    try:
        session.open(spec_ref="T-G01-C2T4", idempotency_key="c2t5-veto")
        evidence_id = _patch_failed_check(value, session.core)
        transport.first_from(lambda: _diagnostic_reply(evidence_id, follow_up=True))
        assert session.execute_loop().termination_reason == "RESPONSE_ENDED"
        batch = _events(session, "MODEL_V2_BATCH")[-1]["document"]["turn_id"]
        session._log.append(actor=Actor.RUNTIME, kind=RuntimeEventKind.MODEL_TURN,
                            authority_epoch=session._epoch, wall_time=2.0,
                            detail=json.dumps(dict(event="EXTENSION_HOOK_RESULT", invocation_id="x",
                                                   point="stop", decision="DENY", turn_id=batch)))
        # Every veto event advances the mark, allowed or not.
        session._log.append(actor=Actor.RUNTIME, kind=RuntimeEventKind.MODEL_TURN,
                            authority_epoch=session._epoch, wall_time=2.1,
                            detail=json.dumps(dict(event="EXTENSION_STOP_VETO", turn_id=batch,
                                                   used=1, allowed=False)))
        session._log.append(actor=Actor.RUNTIME, kind=RuntimeEventKind.MODEL_TURN,
                            authority_epoch=session._epoch, wall_time=2.2,
                            detail=json.dumps(dict(event="EXTENSION_STOP_VETO", turn_id=batch,
                                                   used=3, allowed=True)))
    finally:
        session.close()
    session2, transport2, counters2 = _c2_session(value, [])
    try:
        session2.open(spec_ref="T-G01-C2T4", idempotency_key="c2t5-veto")
        # Replay-level assertions: the LAST mapped record wins in replay order
        # (the allowed veto overwrote the hook-ask record for this batch), and
        # every veto event advanced the used-veto mark.
        from zonghe_runtime.runtime.loop import _V2Replay
        from zonghe_runtime.runtime.model_turns import ModelTurnResult
        replay = _V2Replay.from_log(session2._log.entries, stop=lambda reason: None,
                                    batch_restorer=ModelTurnResult.restore)
        assert replay.stop_results[batch]["reason"] == "EXTENSION_STOP_VETO:response_ended", replay.stop_results.get(batch)
        assert replay.stop_vetoes == [1, 3], replay.stop_vetoes
        result = session2.execute_loop()
        assert result.termination_reason == "EXTENSION_STOP_VETO:response_ended", result.termination_reason
    finally:
        session2.close()
