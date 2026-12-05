"""R9 C2-R2C — the production Core client: a real ZR-ABI/0.4 subprocess, fail-closed.

**What this module is.** The production implementation of the `CoreClient` seam behind a real
Core peer process (`python -m veritas.zr_abi`), speaking length-prefixed frames on stdio. It
is a transport and a projection, and nothing else: it decides no permission, mints no
evidence, and holds no verdict — every authority-bearing value it returns is parsed from
Core's own answer, strictly, into the typed models the Runtime already speaks.

**The pin is checked before the first semantic call.** At construction the client verifies
the committed schema artifact is self-consistent (`verify_pinned_bytes`), then fetches Core's
live publication (`--export-schema`, a subprocess — never a Core import) and compares it
against the pin (`check_export`). Any drift raises `SchemaPinMismatch` before a peer process
is even spawned and before any semantic operation exists to receive it: a drifted contract is
a contract failure, non-retriable, and it is not a transport condition.

**The failure hierarchy, kept distinct:**

* `SchemaPinMismatch` — contract drift between the pin and Core's publication. Non-retriable;
  raised before semantic calls (C2-N1/C2-N3 are its controls).
* `CoreContractViolation` — a live frame that violates the signed shape: unknown fields, a
  wrong direction, a mismatched request id, a refusal word outside the pinned vocabulary, a
  result that fails its model. The peer answered but the answer is unusable; the caller must
  not proceed on it (C2-N2/C2-N4).
* `CoreRefused` — Core answered a request whose protocol signature has no refusal arm
  (`open_run`) with a typed refusal. It is Core's answer, carried, not swallowed.
* `CoreUnavailable` — the transport itself: the peer would not spawn, died mid-request, or
  closed/truncated the stream. Distinct from contract drift because recovery policy differs
  (§29: Core unavailable is a typed failure, never a test-double fallback).

**No fallback exists.** There is no environment switch, no "if Core is missing, use the
test double", no degraded mode. The test double lives in `tests/` and is importable from
nowhere in this package (C2-N7/C2-N8 are the structural controls).
"""

from __future__ import annotations

import hashlib
import json
import os
import struct
import subprocess
import sys
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, ValidationError

from ..abi import (
    ABIRefusal,
    ABIRefusalReason,
    AuthorizeActionRequest,
    AuthorizeActionResult,
    AuthorizationOutcome,
    FinishDecision,
    FinishVerdict,
    LeaseOp,
    LeaseRequest,
    LeaseResult,
    OpenRunRequest,
    OpenRunResult,
    ProposeFinishRequest,
    SettleEffectRequest,
    SettleEffectResult,
    TaskAuthorityProjection,
    TaskAuthorityResult,
    ViewName,
    ViewRequest,
    ViewResult,
)
from ..abi.schema_pin import (
    PINNED_MAX_FRAME_BYTES,
    PINNED_PROTOCOL_VERSION,
    PINNED_REFUSAL_REASONS,
    PINNED_SCHEMA_DIGEST,
    SchemaPinMismatch,
    check_export,
    verify_pinned_bytes,
)
from .core_client import CoreClient


class CoreUnavailable(RuntimeError):
    """The Core transport failed: spawn refusal, process death, or a closed/truncated stream.

    Deliberately NOT a subclass of any retryable type and deliberately not answerable with
    a substitute: a run whose Core is gone stops, typed, and says so.
    """


class CoreContractViolation(RuntimeError):
    """A live frame violated the signed shape. The peer answered; the answer is unusable."""


class CoreRefused(RuntimeError):
    """Core returned a typed refusal where the client protocol has no refusal arm.

    Carries the typed refusal value so the caller can classify exactly as it would have had
    the operation's signature offered one.
    """

    def __init__(self, refusal: ABIRefusal) -> None:
        super().__init__(f"{refusal.reason.value}: {refusal.detail}")
        self.refusal = refusal


class _LeaseWireResult(BaseModel):
    """Core's signed `lease` result AS THE WIRE SPELLS IT: the peer echoes the requested op
    upper-cased, so the wire word is parsed strictly here and projected onto the Runtime's
    enum after the parse (`extra="forbid"` — an unknown response field is a violation)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    op: str
    granted: bool
    expiry_epoch_seconds: float | None = None
    holder: str = ""
    reason: str = ""


class _AuthorizeWireResult(BaseModel):
    """Core's signed `authorize_action` result, AS THE WIRE SPELLS IT.

    The wire carries Core's own outcome vocabulary (`allow/prompt/denied/forbidden`); the
    Runtime's receipt enum spells the same three meanings differently. This model is the
    strict parse of the wire shape (`extra="forbid"` — an unknown response field is a
    contract violation, C2-N2); the projection onto the Runtime enum happens after the
    parse, so the strictness of the wire and the typing of the seam stay separate concerns.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    invocation_id: str
    outcome: str
    reason: str = ""
    decided_under_authority_epoch: int = 0
    binding_digest: str = ""
    origin: dict[str, Any] = {}


#: Core's wire outcome vocabulary, mapped TOTAL and explicitly onto the Runtime's own
#: authorization vocabulary. The words differ (Core: ``allow/prompt/denied/forbidden``; the
#: Runtime's receipt enum: ``ALLOW/REQUIRE_HUMAN/DENY``) but the *meanings* pair one-to-one,
#: and anything unmapped fails closed to DENY with the value named — a Core word this client
#: does not know is a word it will not guess at.
#: Core's conclusion vocabulary, projected TOTAL onto the Runtime's verdict enum. The real
#: peer returns Core's own `VerificationConclusion` words verbatim; this is the one place
#: the two vocabularies meet, and every word is mapped explicitly or named as unmapped.
#: `PASS` is Core's acceptance of a proposal (the Runtime's `ACCEPTED`); `DONE` is not a
#: verdict and no Core word maps to it.
_CORE_CONCLUSION_TO_RUNTIME: dict[str, FinishVerdict] = {
    "PASS": FinishVerdict.ACCEPTED,
    "PASS_WITH_WARNINGS": FinishVerdict.PASS_WITH_WARNINGS,
    "REPAIR_REQUIRED": FinishVerdict.REPAIR_REQUIRED,
    "MORE_EVIDENCE_REQUIRED": FinishVerdict.MORE_EVIDENCE_REQUIRED,
    "BLOCKED": FinishVerdict.BLOCKED,
}


def _project_verdict(wire: _FinishWireResult) -> FinishDecision:
    """Project one Core conclusion word onto the Runtime's verdict vocabulary.

    A word outside the mapping refuses rather than guessing: an unmapped Core conclusion is
    a contract drift this build will not interpret. The projection happens AFTER the parse
    so that a mapped word (`PASS` -> `ACCEPTED`) reaches it instead of dying in the strict
    wire parse first.
    """
    projected = _CORE_CONCLUSION_TO_RUNTIME.get(wire.verdict)
    if projected is None:
        raise CoreContractViolation(
            f"Core conclusion {wire.verdict!r} is not in the pinned conclusion vocabulary"
        )
    return FinishDecision(
        verdict=projected,
        reason=wire.reason,
        decided_under_authority_epoch=wire.decided_under_authority_epoch,
        evidence_snapshot_hash=wire.evidence_snapshot_hash,
        residual_deficit=wire.residual_deficit,
    )


class _FinishWireResult(BaseModel):
    """Core's signed `propose_finish` result AS THE WIRE SPELLS IT.

    The wire verdict is Core's own conclusion vocabulary (`VerificationConclusion`); the
    Runtime's enum spells the same meanings differently. Parsing the wire shape first
    (`extra="forbid"`, verdict a plain string) and projecting after keeps the strictness of
    the wire and the typing of the seam separate — the same two-step shape
    `_AuthorizeWireResult` uses. Parsing the Runtime enum directly made a verdict this build
    does map a contract violation instead: the frame was rejected before the projection that
    exists for exactly that word could run.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    verdict: str
    reason: str = ""
    decided_under_authority_epoch: int = 0
    evidence_snapshot_hash: str = ""
    residual_deficit: tuple[str, ...] = ()


_CORE_OUTCOME_TO_RUNTIME: dict[str, AuthorizationOutcome] = {
    "allow": AuthorizationOutcome.ALLOW,
    "prompt": AuthorizationOutcome.REQUIRE_HUMAN,
    "denied": AuthorizationOutcome.DENY,
    "forbidden": AuthorizationOutcome.DENY,
}


def _response_envelope_ok(document: Any) -> bool:
    if not isinstance(document, dict):
        return False
    keys = set(document)
    required = {"protocol", "schema_digest", "direction", "request_id", "ok"}
    allowed = required | {"result", "refusal"}
    if keys - allowed or required - keys:
        return False
    if document["ok"] is True:
        return "result" in keys and "refusal" not in keys
    if document["ok"] is False:
        return "refusal" in keys and "result" not in keys
    return False


class RealCoreClient:
    """The production `CoreClient`. One peer process, one pinned contract, no fallbacks."""

    def __init__(
        self, *, core_root: Path, meta_root: Path,
        permission_profile: Path | None = None,
        python_executable: str | None = None,
    ) -> None:
        self._core_root = Path(core_root)
        self._meta_root = Path(meta_root)
        self._meta_root.mkdir(parents=True, exist_ok=True)
        self._python = python_executable or sys.executable
        self._permission_profile = Path(permission_profile) if permission_profile else None
        self._seq = 0
        self._proc: subprocess.Popen | None = None
        # The pin first: the committed artifact must cover itself and name the protocol
        # this build speaks. A corrupt artifact fails HERE, before anything runs.
        verify_pinned_bytes()
        # **RH0 §16/D-N6:** then the NAMED Core must be the Core that would actually be
        # imported. Without this, a bogus or absent `core_root` silently resolved to
        # whatever `veritas` happened to be installed, and the pin check then passed
        # because that Core publishes the same identity — a wrong-build run with no
        # signal. Checked before the publication so the error names the real cause.
        self._verify_core_root()
        # Then Core's live publication, fetched as a subprocess exactly the way the vendor
        # script does — the Runtime does not import Core. The publication's digest is first
        # RECOMPUTED over its own body (a publication whose digest does not cover its content
        # is refused, exactly as the vendor script refuses one), then compared field-by-field
        # against the pin. Drift raises before the peer starts.
        publication = self._publication()
        body = {key: value for key, value in publication.items() if key != "schema_digest"}
        recomputed = hashlib.sha256(
            json.dumps(body, sort_keys=True, ensure_ascii=False).encode("utf-8")
        ).hexdigest()[:16]
        if recomputed != publication.get("schema_digest"):
            raise SchemaPinMismatch({
                "schema_digest": (publication.get("schema_digest"), recomputed),
            })
        check_export(publication)
        self._proc = self._spawn()

    # -- transport -----------------------------------------------------------------

    def _core_src(self) -> Path:
        if (self._core_root / "src" / "veritas" / "__init__.py").is_file():
            return self._core_root / "src"
        return self._core_root

    def _verify_core_root(self) -> None:
        """**RH0 §16/D-N6: the named Core must be the Core actually imported.**

        Measured defect this closes. `_publication` runs the exporter with
        ``PYTHONPATH=<core_root>/src`` and checked only the return code. `PYTHONPATH`
        **prepends** to `sys.path` but does not exclude what is already importable, so if
        `veritas` is installed (an editable/development install is the normal case in this
        project) a bogus or absent `core_root` still exports a schema — from the
        *installed* Core. The pin check then passes, because that Core publishes the same
        identity, and the Runtime runs happily against a Core the operator did not name.

        That is precisely the "wrong build identity" failure the owner must be able to
        detect, and it was silent. The repair asks the child which file it actually
        imported and requires it to live under the named root: the answer is evidence,
        whereas the absence of an exception was not.
        """
        core_src = self._core_src()
        expected = (core_src / "veritas" / "__init__.py").resolve()
        probe = (
            "import pathlib, veritas;"
            "print(pathlib.Path(veritas.__file__).resolve().parent.parent)"
        )
        try:
            result = subprocess.run(
                [self._python, "-c", probe],
                capture_output=True, timeout=120,
                env={**dict(os.environ), "PYTHONPATH": str(core_src)},
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise CoreUnavailable(
                f"Core could not be located at {self._core_root}: {exc}"
            ) from exc
        if result.returncode != 0:
            # The probe could not import `veritas` from the named root at all. That is the
            # same defect class as a wrong root and must read the same way, so the message
            # names both what was asked for and what the interpreter said.
            detail = result.stderr.decode("utf-8", "replace").strip()[:300]
            hint = ""
            try:
                fallback = subprocess.run(
                    [self._python, "-c", probe],
                    capture_output=True, timeout=120,
                    env={k: v for k, v in os.environ.items() if k != "PYTHONPATH"},
                )
                if fallback.returncode == 0:
                    other = fallback.stdout.decode("utf-8", "replace").strip()
                    hint = (
                        f" `import veritas` does succeed, but resolves to {other} — which "
                        "is NOT the Core named here. Running against it would produce "
                        "evidence about a build the operator did not choose."
                    )
            except (OSError, subprocess.SubprocessError):
                pass
            raise CoreUnavailable(
                f"no importable Core at {self._core_root} "
                f"(expected {expected.parent.parent}): {detail}.{hint}"
            )
        imported_root = Path(result.stdout.decode("utf-8", "replace").strip()).resolve()
        expected_root = expected.parent.parent
        if imported_root != expected_root:
            raise CoreUnavailable(
                f"the Core named by core_root={self._core_root} is not the Core that "
                f"would be imported: the named checkout resolves to {expected_root}, but "
                f"`import veritas` resolves to {imported_root}. Running against the "
                "unnamed Core would produce evidence about a build the operator did not "
                "choose, so this is refused rather than allowed with a warning."
            )
        # The named root answers `import veritas`, but it must also be a COMPLETE Core:
        # the peer module has to exist there. A directory that shadows the real package
        # without providing `zr_abi` would otherwise fail later with a message about the
        # exporter rather than about the root, which sends the operator to the wrong place.
        if not (core_src / "veritas" / "zr_abi.py").is_file():
            raise CoreUnavailable(
                f"the Core at core_root={self._core_root} is incomplete: it answers "
                f"`import veritas` from {imported_root} but has no "
                f"src{os.sep}veritas{os.sep}zr_abi.py, so it has no ZR-ABI peer to run. "
                "Point core_root at a complete Core checkout."
            )

    def _publication(self) -> dict[str, Any]:
        core_src = self._core_src()
        result = subprocess.run(
            [self._python, "-m", "veritas.zr_abi", "--export-schema"],
            capture_output=True, timeout=300,
            env={**dict(os.environ), "PYTHONPATH": str(core_src)},
        )
        if result.returncode != 0:
            raise CoreUnavailable(
                f"Core's exporter exited {result.returncode}: {result.stderr[:300]!r}"
            )
        try:
            document = json.loads(result.stdout.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise CoreUnavailable(f"Core's publication is not JSON: {exc}") from exc
        return document

    def _spawn(self) -> subprocess.Popen:
        argv = [
            self._python, "-m", "veritas.zr_abi", "--meta-root", str(self._meta_root),
        ]
        if self._permission_profile is not None:
            argv += ["--permission-profile", str(self._permission_profile)]
        try:
            return subprocess.Popen(
                argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env={**dict(os.environ), "PYTHONPATH": str(self._core_src())},
            )
        except OSError as exc:
            raise CoreUnavailable(f"the Core peer could not be started: {exc}") from exc

    def close(self) -> int:
        """Close the frame stream and wait. Idempotent; returns the peer's exit code."""
        if self._proc is None:
            return 0
        proc, self._proc = self._proc, None
        try:
            # communicate() closes stdin to send EOF and drains both output pipes.
            proc.communicate(timeout=120)
            return proc.returncode if proc.returncode is not None else 0
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=30)
            return proc.returncode if proc.returncode is not None else 0

    # -- the frame protocol ----------------------------------------------------------

    def _transact(self, operation: str, payload: dict[str, Any],
                  authority_epoch: int) -> dict[str, Any]:
        """One request frame in, one validated response document out. No retries: a frame
        that cannot be transacted is a typed failure, never a silent second attempt."""
        proc = self._proc
        if proc is None or proc.poll() is not None:
            raise CoreUnavailable("the Core peer is not running")
        self._seq += 1
        request_id = f"r-{self._seq}"
        request = {
            "protocol": PINNED_PROTOCOL_VERSION,
            "schema_digest": PINNED_SCHEMA_DIGEST,
            "direction": "request",
            "request_id": request_id,
            "operation": operation,
            "authority_epoch": int(authority_epoch),
            "payload": payload,
        }
        body = json.dumps(request, ensure_ascii=False, sort_keys=True).encode("utf-8")
        if len(body) > PINNED_MAX_FRAME_BYTES:
            raise CoreContractViolation(f"{operation} request exceeds the pinned frame cap")
        try:
            assert proc.stdin is not None and proc.stdout is not None
            proc.stdin.write(struct.pack(">I", len(body)))
            proc.stdin.write(body)
            proc.stdin.flush()
        except (BrokenPipeError, OSError) as exc:
            raise CoreUnavailable(f"the Core peer stopped reading: {exc}") from exc
        return self._read_response(operation, request_id)

    def _read_response(self, operation: str, request_id: str) -> dict[str, Any]:
        proc = self._proc
        assert proc is not None and proc.stdout is not None
        header = proc.stdout.read(4)
        if not header:
            raise CoreUnavailable(f"Core closed the stream during {operation}")
        if len(header) < 4:
            raise CoreUnavailable(f"truncated response header during {operation}")
        (length,) = struct.unpack(">I", header)
        if length == 0 or length > PINNED_MAX_FRAME_BYTES:
            raise CoreContractViolation(
                f"response frame length {length} violates the pinned cap during {operation}"
            )
        body = proc.stdout.read(length)
        if len(body) < length:
            raise CoreUnavailable(f"truncated response body during {operation}")
        try:
            document = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise CoreContractViolation(f"undecodable response frame: {exc}") from exc
        if not _response_envelope_ok(document):
            raise CoreContractViolation(
                f"response frame for {operation} is not a closed response envelope"
            )
        if document["protocol"] != PINNED_PROTOCOL_VERSION:
            raise SchemaPinMismatch({"protocol": (PINNED_PROTOCOL_VERSION, document["protocol"])})
        if document["schema_digest"] != PINNED_SCHEMA_DIGEST:
            raise SchemaPinMismatch({
                "schema_digest": (PINNED_SCHEMA_DIGEST, document["schema_digest"]),
            })
        if document["direction"] != "response":
            raise CoreContractViolation(
                f"response direction {document['direction']!r} is not 'response'"
            )
        if document["request_id"] != request_id:
            raise CoreContractViolation(
                f"response request_id {document['request_id']!r} does not answer {request_id!r}"
            )
        return document

    def _refusal(self, document: dict[str, Any], operation: str) -> ABIRefusal:
        """Project a refusal frame onto the Runtime's typed refusal VALUE (never an exception).

        A reason outside the pinned refusal vocabulary is itself a contract violation: the
        wire is closed in both directions, and a refusal word the pin does not name is a
        peer this build cannot reason about.
        """
        refusal = document["refusal"]
        if not isinstance(refusal, dict) or set(refusal) - {"reason", "detail", "path"}:
            raise CoreContractViolation(
                f"{operation} refusal carries fields the wire does not sign"
            )
        if refusal.get("reason") not in PINNED_REFUSAL_REASONS:
            raise CoreContractViolation(
                f"{operation} refusal reason {refusal.get('reason')!r} is not in the pinned "
                "refusal vocabulary"
            )
        try:
            reason = ABIRefusalReason(str(refusal.get("reason")))
        except ValueError as exc:
            raise CoreContractViolation(
                f"{operation} refusal reason is not a Runtime refusal: {refusal.get('reason')!r}"
            ) from exc
        return ABIRefusal(
            reason=reason,
            detail=str(refusal.get("detail", "")),
            path=str(refusal.get("path", "")),
        )

    def _result(self, document: dict[str, Any], operation: str, model: type):
        try:
            return model.model_validate(document["result"])
        except ValidationError as exc:
            raise CoreContractViolation(
                f"{operation} result does not satisfy the signed model: {exc}"
            ) from exc

    # -- the six signed operations ----------------------------------------------------

    def open_run(self, req: OpenRunRequest) -> OpenRunResult:
        document = self._transact(
            "open_run", {"spec_ref": req.spec_ref, "idempotency_key": req.idempotency_key}, 0,
        )
        if document["ok"] is False:
            raise CoreRefused(self._refusal(document, "open_run"))
        return self._result(document, "open_run", OpenRunResult)

    def view(self, req: ViewRequest, *, authority_epoch: int) -> ViewResult | ABIRefusal:
        document = self._transact("view", {"what": req.what.value}, authority_epoch)
        if document["ok"] is False:
            return self._refusal(document, "view")
        return self._result(document, "view", ViewResult)

    def authorize_action(
        self, req: AuthorizeActionRequest, *, authority_epoch: int
    ) -> AuthorizeActionResult | ABIRefusal:
        document = self._transact("authorize_action", {
            "invocation_id": req.invocation_id,
            "action": req.action,
            "args_digest": req.args_digest,
            "binding_digest": req.binding_digest,
            "effect_class": req.effect_class,
        }, authority_epoch)
        if document["ok"] is False:
            return self._refusal(document, "authorize_action")
        wire = self._result(document, "authorize_action", _AuthorizeWireResult)
        outcome = _CORE_OUTCOME_TO_RUNTIME.get(wire.outcome)
        unmapped = outcome is None
        if unmapped:
            # Fail closed: an outcome word this build does not know is never read as an allow.
            outcome = AuthorizationOutcome.DENY
        reason = wire.reason or (f"core outcome {wire.outcome!r}" if unmapped else "")
        return AuthorizeActionResult(
            invocation_id=wire.invocation_id,
            outcome=outcome,
            reason=reason,
            decided_under_authority_epoch=wire.decided_under_authority_epoch,
            binding_digest=wire.binding_digest or req.binding_digest,
        )

    def settle_effect(
        self, req: SettleEffectRequest, *, authority_epoch: int
    ) -> SettleEffectResult | ABIRefusal:
        payload: dict[str, Any] = {
            "invocation_id": req.invocation_id,
            "tool": req.tool,
            "effect_class": req.effect_class,
            "args_digest": req.args_digest,
            "binding_digest": req.binding_digest,
            "outcome": req.outcome,
            "affected_paths": list(req.affected_paths),
        }
        if req.error_class is not None:
            payload["error_class"] = req.error_class
        document = self._transact("settle_effect", payload, authority_epoch)
        if document["ok"] is False:
            return self._refusal(document, "settle_effect")
        return self._result(document, "settle_effect", SettleEffectResult)

    def propose_finish(
        self, req: ProposeFinishRequest, *, authority_epoch: int
    ) -> FinishDecision | ABIRefusal:
        # The Runtime seam carries (criterion, reference) PAIRS; the wire carries a mapping
        # criterion -> list of references. Group them -- a reference exploded into
        # characters would be a frame Core could not honestly resolve.
        grouped: dict[str, list[str]] = {}
        for criterion, reference in req.criterion_evidence_refs:
            grouped.setdefault(criterion, []).append(reference)
        document = self._transact("propose_finish", {
            "criterion_evidence_refs": grouped,
        }, authority_epoch)
        if document["ok"] is False:
            return self._refusal(document, "propose_finish")
        wire = self._result(document, "propose_finish", _FinishWireResult)
        return _project_verdict(wire)

    def lease(self, req: LeaseRequest, *, authority_epoch: int) -> LeaseResult | ABIRefusal:
        payload: dict[str, Any] = {"op": req.op.value, "holder": req.holder}
        if req.ttl_seconds is not None:
            payload["ttl_seconds"] = req.ttl_seconds
        document = self._transact("lease", payload, authority_epoch)
        if document["ok"] is False:
            return self._refusal(document, "lease")
        wire = self._result(document, "lease", _LeaseWireResult)
        op = {member.value.upper(): member for member in LeaseOp}.get(wire.op)
        if op is None:
            raise CoreContractViolation(
                f"lease op {wire.op!r} is not in the signed lease vocabulary"
            )
        return LeaseResult(
            op=op,
            granted=wire.granted,
            expiry_epoch_seconds=wire.expiry_epoch_seconds,
            holder=wire.holder,
            reason=wire.reason,
        )

    def task_authority(self, *, authority_epoch: int) -> TaskAuthorityResult:
        """The TASK_AUTHORITY view, projected onto R5's typed answer.

        The signed 0.4 surface carries the task projection as a VIEW, not as an operation;
        the client performs that one mapping so the seam's callers keep their R5 signature.
        """
        answer = self.view(ViewRequest(what=ViewName.TASK_AUTHORITY),
                           authority_epoch=authority_epoch)
        if isinstance(answer, ABIRefusal):
            return TaskAuthorityResult(
                available=False, unavailable_reason=f"refused: {answer.reason.value}",
            )
        if not answer.available:
            return TaskAuthorityResult(available=False,
                                       unavailable_reason=answer.unavailable_reason)
        try:
            projection = TaskAuthorityProjection.model_validate(answer.projection)
        except ValidationError as exc:
            raise CoreContractViolation(
                f"TASK_AUTHORITY projection does not satisfy the signed model: {exc}"
            ) from exc
        return TaskAuthorityResult(available=True, projection=projection)


def build_production_core_client(
    *, core_root: Path, meta_root: Path, permission_profile: Path | None = None,
) -> RealCoreClient:
    """The canonical production construction of the Runtime's Core seam (§29).

    This function is the ONLY production route to a Core client, and it has exactly one
    outcome: a `RealCoreClient` over a real Core subprocess. There is no environment switch,
    no test-double branch, and no fallback: the C2 controls
    (`test_r9_c2r2c_real_core_client.py`) assert both that this factory speaks to the real
    peer and that the test double is unreachable from production code.
    """
    return RealCoreClient(
        core_root=core_root, meta_root=meta_root, permission_profile=permission_profile,
    )
