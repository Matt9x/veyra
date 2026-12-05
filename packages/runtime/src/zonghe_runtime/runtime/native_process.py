"""Owned command facts -> immutable raw streams -> named Core host operation.

This closes a process lifecycle only. It supplies no criterion or task verdict.
SDK guest wrappers cannot use this path.
"""
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re

from .budgeted_hooks import BudgetedHookProcessAdapter
from .native_commands import NativeCommandAdapter, NativeCommandCapture
from .raw_artifacts import TypedRawArtifactStorage
from .real_core_client_v05 import HostProcessResult, ProcessRef, ResourceBounds


@dataclass(frozen=True)
class NativeProcessSettlement:
    known: bool
    result: HostProcessResult | None
    artifact_ids: tuple[str, ...] = ()
    reason: str = ""
    readback_sources: tuple[dict, ...] = ()


def seal_isolated_check_capture(*, adapter, dispatch, invocation_id, raw, artifact_root):
    """Persist measured facts before any Core finish operation can lose its reply."""
    from .native_commands import _output_preview
    from .native_paths import reject_reparse_segments

    capture = adapter.last_capture
    receipt = adapter.last_isolation_completion
    if (not isinstance(capture, NativeCommandCapture)
            or capture.attempt_id != dispatch.attempt.attempt_id
            or not isinstance(receipt, dict) or capture.process_id <= 0
            or not re.fullmatch(r"isolation-[0-9a-f]{32}", receipt.get("admission_id", ""))):
        raise ValueError("AUTONOMY_ISOLATION_CAPTURE_REQUIRED")
    admission_id = receipt["admission_id"]
    private = Path(artifact_root) / "isolation-private"
    reject_reparse_segments(private)
    private.mkdir(exist_ok=True)
    target = reject_reparse_segments(private / (admission_id + ".json"))
    content = json.dumps(receipt, sort_keys=True, separators=(",", ":")).encode("utf-8")
    if target.exists():
        with target.open("rb") as stream:
            if stream.read(len(content) + 1) != content:
                raise ValueError("AUTONOMY_ISOLATION_RECEIPT_CONFLICT")
    else:
        temporary = target.with_suffix(".tmp")
        with temporary.open("xb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        temporary.replace(target)
    ids = {}
    for stream, data, complete in (("stdout", capture.stdout, capture.stdout_complete),
                                   ("stderr", capture.stderr, capture.stderr_complete)):
        identifier = "process:" + invocation_id + ":" + stream
        if raw.save(artifact_id=identifier, stream=stream, data=data, capture_complete=complete) is None:
            raise ValueError("RAW_ARTIFACT_SAVE_FAILED")
        ids[stream] = identifier
    process = ProcessRef(owned_pid=capture.process_id, ownership_mechanism=capture.ownership_mechanism,
        execution_argv=list(capture.execution_argv), execution_cwd=capture.execution_cwd)
    return dict(
        isolation_admission_id=admission_id, process_ref=process.model_dump(),
        args_digest=dispatch.attempt.proposal.args_digest,
        binding_digest=dispatch.attempt.authorized_identity.body_digest(),
        stdout_artifact_id=ids["stdout"], stderr_artifact_id=ids["stderr"],
        status=capture.status, exit_code=capture.exit_code, capture_complete=capture.capture_complete,
        stdout_complete=capture.stdout_complete, stderr_complete=capture.stderr_complete,
        reclaimed=capture.reclaimed, stop_reason={"CANCELLED": "cancelled", "TIMEOUT": "timeout"}.get(
            capture.reason, "lost_handle" if capture.reason else "normal_exit"),
        output_bytes=capture.observed_bytes, wall_seconds=capture.wall_seconds,
        diagnostics=_output_preview(capture.stderr + b"\n" + capture.stdout),
    )


def submit_isolated_check_process(core, *, invocation_id, reservation_id, actual_args, capture):
    """Idempotent publication of a sealed process result, without spending/closing usage."""
    process_ref = ProcessRef.model_validate(capture["process_ref"])
    for stream in ("stdout", "stderr"):
        identifier = capture[stream + "_artifact_id"]
        registered = core.host_register_artifact(
            idempotency_key="source:" + hashlib.sha256(identifier.encode()).hexdigest(),
            artifact_id=identifier, reservation_id=reservation_id, source_invocation_id=invocation_id,
            source_kind="command", producer_kind="dispatcher_raw", stream=stream,
            capture_complete=capture[stream + "_complete"], execution_exit_code=capture["exit_code"],
            execution_status=capture["status"], process_ref=process_ref,
            isolation_admission_id=capture["isolation_admission_id"])
        if registered.artifact_id != identifier:
            raise ValueError("ARTIFACT_REGISTRATION_IDENTITY_MISMATCH")
    return core.host_submit_process_result(
        idempotency_key="process:" + hashlib.sha256(invocation_id.encode()).hexdigest(),
        invocation_id=invocation_id, reservation_id=reservation_id, actual_args=actual_args,
        process_ref=process_ref, **{name: capture[name] for name in (
            "args_digest", "binding_digest", "stdout_artifact_id", "stderr_artifact_id", "exit_code",
            "status", "capture_complete", "stop_reason", "reclaimed", "isolation_admission_id")})


def settle_native_process(*, core, adapter, dispatch, invocation_id, artifact_root):
    if (getattr(core, "protocol", None) != "ZR-ABI/0.5" or dispatch.refused_before_start
            or not hasattr(core, "host_submit_process_result")):
        return None
    tool = dispatch.attempt.proposal.tool_id
    wrapped = getattr(adapter, "adapter", adapter)
    if tool in {"run_tests", "run_command"}:
        if not isinstance(wrapped, NativeCommandAdapter):
            return None
    elif isinstance(wrapped, BudgetedHookProcessAdapter):
        if tool != wrapped.binding.tool_id:
            return None
    else:
        return None
    capture = wrapped.last_capture
    if (not isinstance(capture, NativeCommandCapture)
            or capture.attempt_id != dispatch.attempt.attempt_id):
        return None
    ids = []
    readbacks = []
    result = None
    try:
        reservation = core._tool_budgets[invocation_id]
        process = ProcessRef(owned_pid=capture.process_id, ownership_mechanism=capture.ownership_mechanism,
            execution_argv=list(capture.execution_argv), execution_cwd=capture.execution_cwd)
        raw = TypedRawArtifactStorage(root=Path(artifact_root) / "raw")
        for stream, data, complete in (("stdout", capture.stdout, capture.stdout_complete),
                                      ("stderr", capture.stderr, capture.stderr_complete)):
            identifier = "process:" + invocation_id + ":" + stream
            pointer = raw.save(artifact_id=identifier, stream=stream, data=data, capture_complete=complete)
            if pointer is None:
                raise ValueError("RAW_ARTIFACT_SAVE_FAILED")
            source = core.host_register_artifact(idempotency_key="source:" + hashlib.sha256(identifier.encode()).hexdigest(),
                artifact_id=identifier, reservation_id=reservation.reservation_id, source_invocation_id=invocation_id,
                source_kind="command", producer_kind="dispatcher_raw", stream=stream, capture_complete=complete,
                execution_exit_code=capture.exit_code, execution_status=capture.status, process_ref=process,
                isolation_admission_id=getattr(wrapped, "last_isolation_admission_id", None))
            if source.artifact_id != identifier:
                raise ValueError("ARTIFACT_REGISTRATION_IDENTITY_MISMATCH")
            ids.append(source.artifact_id)
            # A public handle names captured bytes only after the existing Core
            # registration acknowledged this exact producer/stream.
            readbacks.append(dict(artifact_id=identifier, stream=stream,
                sha256=pointer.sha256, captured_bytes=pointer.size_bytes,
                capture_complete=pointer.capture_complete))
        stop = {"CANCELLED": "cancelled", "TIMEOUT": "timeout"}.get(capture.reason,
            "lost_handle" if capture.reason else "normal_exit")
        proposal = dispatch.attempt.proposal
        result = core.host_submit_process_result(idempotency_key="process:" + hashlib.sha256(invocation_id.encode()).hexdigest(),
            invocation_id=invocation_id, reservation_id=reservation.reservation_id,
            args_digest=proposal.args_digest, binding_digest=dispatch.attempt.identity.body_digest(),
            actual_args=dict(proposal.call.args) if proposal.call is not None else {},
            stdout_artifact_id=ids[0], stderr_artifact_id=ids[1], process_ref=process,
            exit_code=capture.exit_code, status=capture.status, capture_complete=capture.capture_complete,
            stop_reason=stop, reclaimed=capture.reclaimed,
            isolation_admission_id=getattr(wrapped, "last_isolation_admission_id", None))
        complete = capture.capture_complete and capture.reclaimed and result.state == "KNOWN" and result.effect_closed
        actual = ResourceBounds(requests=0, tool_calls=1, tokens=0, output_bytes=capture.observed_bytes,
            wall_seconds=capture.wall_seconds) if complete else None
        usage = core.settle_tool_usage(invocation_id, actual=actual, source="owned_process_boundary")
        known = bool(complete and usage is not None and usage.outcome_certainty == "known")
        reason="MEASURED_BUDGET_OVERRUN" if known and usage.overrun else "" if known else "PROCESS_OR_BUDGET_UNKNOWN"
        return NativeProcessSettlement(known, result, tuple(ids), reason, tuple(readbacks))
    except Exception as exc:
        # A failed registration is not evidence of no effect. Preserve the reservation.
        try:
            core.settle_tool_usage(invocation_id, actual=None, source="owned_process_fact_unavailable")
        except Exception:
            pass
        return NativeProcessSettlement(False, result, tuple(ids),
                                       getattr(exc, "code", None) or type(exc).__name__)
