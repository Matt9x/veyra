"""ZR-ABI production peer — the framed-stdio Core boundary. **ADAPTER ONLY. NOT A SECOND CORE.**

Implements the frozen wire contract in `project-0017-zonghe-runtime`
`docs/r9/R9-C1-WIRE-CONTRACT.md`, from the handler inventory measured there in its §8.

**What this module is.** A process that speaks the **six** signed hypercalls of `ZR-ABI/0.4` over
length-prefixed frames on stdio and dispatches each one onto an **existing** Core capability. It adds
no authority: it holds no verdict, admits no evidence of its own accord, grants no permission, and does
not perform the completion transition at all — the DONE authority stays single, and it is `runner.py`'s.

**The operation set is six under `ZR-ABI/0.4`:** `open_run · view · authorize_action · settle_effect ·
propose_finish · lease` — exactly ABI/0.3's five plus **one** new effect-settlement operation. `view`
carries four signed names (`AUTHORITY · OBLIGATIONS · COUNTERS · TASK_AUTHORITY`). There is no
`task_authority`, `run_state` or `read_finish_decision` operation and there will not be one: the
signed ABI already carries those projections, and §6 of the C1 brief forbids adding a convenience RPC
for them.

**`settle_effect` (R9 C2-R2B) is an adapter to the extracted settlement seam, nothing more**
(`veritas.settlement_seam`). The wire carries raw execution FACTS for an invocation Core ALREADY
authorized and durably recorded at `authorize_action` time; Core validates the settlement's identity
against that record, re-asks its own permission evaluator, verifies the reported paths against its own
workspace, and constructs the Observation through the SAME semantics the internal path uses. The wire
structurally cannot carry a criterion id, a criterion-evidence pairing, an `EvidenceRecord`, a verdict,
or any phase mutation — the fields do not exist on the payload model. A settled locator in the response
is **descriptive Core output, not Guest authority**: evidence binding stays with
`evidence_resolution` at finish time, and DONE stays single.

**`record_event` is gone, and its absence is the security property** (`ZR-ABI/0.3`, R9 C2-R0). Under
`ZR-ABI/0.2` the sixth operation admitted a Guest frame naming *any* of Core's 23 `EventKind`s, with no
kind allow-list anywhere in the repository, and the durable row was written with the peer's own
`uuid4` id. Measured at Core `173ae87`: a forged `CRITERION_ACCEPTED` was accepted, and because
`store.authority_events` is keyed by `task_id` and `derive_effective_authority` raises
`AuthorityIntegrityFailure` on an id that is not the one derived from its logical key
(`runner.py:892-905`), **every later operation for that task** — `view`, `propose_finish`, all of them —
then failed. A Guest frame could not forge the grant but could permanently wedge authority derivation.
That finding is recorded permanently as `ABI_0_2_RECORD_EVENT_AUTHORITY_INJECTION_FINDING`
(`docs/r9/R9-C2R0-ABI-0.2-RECORD-EVENT-AUTHORITY-FINDING.md`).

The repair is **structural, not a denylist**: there is no operation to name a kind through, so
`CRITERION_ACCEPTED`, `RUN_TERMINAL`, `VERIFICATION_FINISHED`, `AUTHORIZATION_DECIDED` and
`APPROVAL_RESOLVED` are not refused — they are **unsayable**. A `denylist` was prototyped in this round
and deliberately removed: it left the door in place and enumerated which keys it was locked against,
which is a weaker property and one that drifts every time Core adds a kind. `HISTORICAL_OPERATIONS_0_2`
below preserves the superseded six for the record; `ABI/0.2` is evidence, not a compatibility mode, and
there is no dormant handler for it here. The measured reason the operation had no subject at all — all
twenty candidate fact classes came back empty — is `docs/r9/R9-C2R0-SEMANTIC-ADMISSION-TABLE.md` in the
Runtime repository.

**The one rule that matters most** (§11 of the C1 brief). `propose_finish` **never** feeds the wire's
`criterion_evidence_refs` to the verifier as evidence. The wire field is a set of **locator claims**,
and Core resolves them the way Core resolves every other finish claim: through
`veritas.evidence_resolution`, the single semantic source `runner.py` uses. Core mints the
`EvidenceRecord`s itself, from the observations Core holds -- `source` from `observation.tool`,
`content_hash` from `observation.data`, bindings from one `EvidenceContext` read once. A Guest that
could mint admissibility by sending a frame would have acquired the one authority the whole boundary
exists to deny it.

**Two things this module no longer does, both measured rather than argued.** It used to derive
criterion/evidence pairings by splitting the transport field `core_event_id` on `":"`, and then mint
`EvidenceRecord`s carrying a literal `env_fingerprint="zr-abi"`. Both were removed at R9 C2-R0. The
first was a spelling test on an identifier, not locator resolution -- `"file:app.py"` was recorded as
"criterion `file`, evidence `app.py`", and `"C-1::ev-1"` as evidence `":ev-1"`. The second made the
records it minted inadmissible by construction, because Core's own ADR-0036 partition compares
`env_fingerprint` against `authority_fingerprint()` (`evidence_validity.py:203-216`), which no literal
equals. The heuristic was therefore not a stricter variant of Core's rule; it was a divergence from it
that could never have produced proof. `core_event_id` is now opaque identity: a correlation label and
nothing else.

**stdout is protocol only.** Every diagnostic goes to stderr. A traceback on stdout would desynchronise
the frame stream, which is a protocol failure dressed as a log line.
"""

from __future__ import annotations

import hashlib
import json
import struct
import sys
import uuid
from pathlib import Path
from typing import Any, BinaryIO, Callable

from pydantic import BaseModel, ConfigDict, ValidationError

from . import evidence_resolution, settlement_seam
from . import lease as core_lease
from . import permission_profile as core_permission
from . import state as core_state
from . import store as core_store
from . import verifier as core_verifier
from .contracts import TaskSpec
from .settlement_seam import CAPABILITY_BY_EFFECT

# ======================================================================================
# Frozen constants — read from the contract, never invented here
# ======================================================================================

PROTOCOL_VERSION = "ZR-ABI/0.4"
SCHEMA_VERSION = 1
MAX_FRAME_BYTES = 1 << 20

#: The current signed surface. **ABI/0.4 = ABI/0.3's five + one new effect-settlement
#: operation** (`settle_effect`, R9 C2-R2B). ABI/0.3 was not mutated in place: its five
#: operations carry exactly their 0.3 shapes, and the 0.2 sixth stays gone (see below).
OPERATIONS: tuple[str, ...] = (
    "open_run",
    "view",
    "authorize_action",
    "settle_effect",
    "propose_finish",
    "lease",
)

#: ABI/0.3's surface, kept as **historical record** for the settlement seam's own
#: equivalence story. Nothing dispatches from this tuple; a request naming one of these
#: spellings under 0.4 is answered by the operations above or refused as unknown.
HISTORICAL_OPERATIONS_0_3: tuple[str, ...] = (
    "open_run",
    "view",
    "authorize_action",
    "propose_finish",
    "lease",
)

#: `ZR-ABI/0.2`'s set, kept as **historical record** and used by nothing. A request naming one of these
#: under 0.3 is an unknown operation and is refused as one (`UNKNOWN_HYPERCALL`); this tuple is not
#: consulted on any code path, and that is the point — a compatibility mode is a door left open for a
#: protocol that had a known authority-injection hole. See the module docstring.
HISTORICAL_OPERATIONS_0_2: tuple[str, ...] = (
    "open_run",
    "view",
    "authorize_action",
    "record_event",
    "propose_finish",
    "lease",
)

VIEW_NAMES: tuple[str, ...] = ("AUTHORITY", "OBLIGATIONS", "COUNTERS", "TASK_AUTHORITY")

REFUSAL_REASONS: tuple[str, ...] = (
    "UNKNOWN_HYPERCALL",
    "VERSION_MISMATCH",
    "SCHEMA_MISMATCH",
    "CORE_BUILD_MISMATCH",
    "AUTHORITY_STALE",
    "AUTHORITY_CLASS_VIOLATION",
    "NON_PORTABLE_BODY",
    "UNTYPED_BODY",
    "MALFORMED_FRAME",
    "FORBIDDEN_AUTHORITY_FIELD",
    # R9 C2-R2B: the settlement seam's typed refusals, surfaced verbatim on the wire.
    # An unknown invocation, a settlement contradicting the recorded authorization or an
    # already-settled result, and a settlement of an invocation whose recorded
    # authorization is not an allow. Three codes, each mapping to one seam refusal
    # family; the detail carries the seam's own words.
    "UNKNOWN_INVOCATION",
    "SETTLEMENT_CONFLICT",
    "SETTLEMENT_UNAUTHORIZED",
    "UNKNOWN",
)

#: §7 of the C1 brief. These are not operations and never become operations. The field is kept so the
#: refusal path can name one if a payload ever tries to carry it.
FORBIDDEN_AUTHORITY_FIELDS: tuple[str, ...] = (
    "mark_done",
    "set_verified",
    "set_verification_status",
    "admit_evidence",
    "grant_permission",
    "verdict",
    "accepted",
    "is_done",
)

#: **Removed at R9 C2-R0, and recorded so it is not re-proposed.** The first cut of this round guarded
#: the authority-bearing `EventKind`s with a `GUEST_FORBIDDEN_KINDS` denylist (17 members: the criterion
#: kinds, Core's verdicts, the permission/approval decisions, the lease facts, the tool lifecycle,
#: `TASK_CREATED`, `CHECKPOINT_SAVED`) and refused them with `FORBIDDEN_AUTHORITY_FIELD`.
#:
#: It worked, and it was the wrong architecture once the owner ruled `record_event` out of ABI/0.3. A
#: denylist guards a door that still exists and enumerates the keys it is locked against: it leaves the
#: generic event-admission shape in the signed surface, and it goes stale the moment Core adds an
#: `EventKind`, silently, because the new kind is simply absent from the list. With no `record_event`
#: there is nothing to guard, and the property becomes structural — a Guest **cannot name a kind at
#: all**. `CRITERION_ACCEPTED`, `RUN_TERMINAL`, `VERIFICATION_FINISHED`, `AUTHORIZATION_DECIDED` and
#: `APPROVAL_RESOLVED` are therefore not refused; they are unsayable.
#:
#: Core's own `EventKind` validation is untouched by the removal, and the removal cannot weaken it:
#: `events.resolve_kind` and `events.validate_payload` have exactly one caller left in this module —
#: nothing. Core's loop validates the kinds Core writes, as it always did.
#: `tests/test_r9_c2r0_abi_0_3_surface.py` asserts the absence, and
#: `docs/r9/R9-C2R0-ABI-0.2-RECORD-EVENT-AUTHORITY-FINDING.md` records what the denylist was defending
#: against and why the structural answer is stronger.


# ======================================================================================
# Wire models — strict by construction
# ======================================================================================


class WireModel(BaseModel):
    """The transport's own base. `extra="forbid"` **and** `strict=True`.

    `contracts.StrictModel` gives unknown-field rejection; it does **not** (as measured) promise that
    a scalar is non-coercing, and the frozen contract requires a wrong *type* to be refused as well as
    a wrong *field name*. `strict=True` here is the transport implementing that requirement with
    Pydantic's own mechanism — it is not an ad-hoc coercion rule and it changes no Core model.
    """

    model_config = ConfigDict(extra="forbid", strict=True)


class RequestEnvelope(WireModel):
    protocol: str
    schema_digest: str
    direction: str
    request_id: str
    operation: str
    authority_epoch: int
    payload: dict[str, Any]


class OpenRunPayload(WireModel):
    spec_ref: str
    idempotency_key: str


class ViewPayload(WireModel):
    what: str


class AuthorizeActionPayload(WireModel):
    invocation_id: str
    action: str
    args_digest: str
    binding_digest: str
    effect_class: str


class ProposeFinishPayload(WireModel):
    criterion_evidence_refs: dict[str, list[str]]


#: **The execution-facts payload for `settle_effect` (R9 C2-R2B).** The field set is
#: Core's measured `SettledEffect` model (`settlement_seam`), projected onto the wire
#: verbatim — identity (bound to the authorization Core recorded at `authorize_action`)
#: plus raw outcome facts. What the model structurally cannot carry, because the fields
#: do not exist: a criterion id, a criterion-evidence pairing, an `EvidenceRecord`, a
#: verification verdict, any phase mutation. `extra="forbid"` refuses them before any
#: Core mechanism is reached, and the envelope-level authority scan runs first.
class SettleEffectPayload(WireModel):
    invocation_id: str
    tool: str
    effect_class: str
    args_digest: str
    binding_digest: str
    outcome: str
    affected_paths: list[str] = []
    error_class: str | None = None


class LeasePayload(WireModel):
    op: str
    ttl_seconds: float | None = None
    holder: str


#: **Six entries under 0.4** — 0.3's five and `settle_effect`. `record_event` has no model here and
#: never will: under ABI/0.2 there was a `RecordEventPayload(kind, core_event_id, detail)`, which is
#: what made a Guest frame able to name any Core `EventKind`. Removing the model is what makes the
#: operation unrepresentable rather than merely unwelcome: `serve` looks the operation up in this
#: mapping, so a frame naming `record_event` fails at the dispatch table with `UNKNOWN_HYPERCALL`
#: before any Core mechanism is reached.
PAYLOAD_MODELS: dict[str, type[WireModel]] = {
    "open_run": OpenRunPayload,
    "view": ViewPayload,
    "authorize_action": AuthorizeActionPayload,
    "settle_effect": SettleEffectPayload,
    "propose_finish": ProposeFinishPayload,
    "lease": LeasePayload,
}


#: Where protocol diagnostics go. Installed by `serve`; ``None`` in direct in-process use, so unit
#: tests are not forced to provide a stream. stdout is never a candidate: it carries frames.
_DIAGNOSTICS: Any = None


def _diagnostics():
    return _DIAGNOSTICS



# ======================================================================================
# The two axes, kept apart on purpose
# ======================================================================================

#: **One table, one owner** (R9 C2-R2A): the projection itself lives in
#: `settlement_seam.CAPABILITY_BY_EFFECT` so the wire's authorize path and the external
#: settlement seam ask the SAME question about the same two vocabularies. The wrapper
#: below is the wire's typed face on it; see that module for the full rationale.
#:
#: The first cut of this handler passed the wire's `effect_class` straight into
#: `permission_profile.evaluate` as a capability. Every genuine signed value (`PURE_READ`,
#: `RECONCILABLE_WRITE`, `NON_IDEMPOTENT_COMMAND`, `UNKNOWN`) then raised
#: `ValueError: ... is not a valid Capability` out of the handler — and the peer's own test stayed
#: green because *it* supplied the capability string `"read"` rather than a wire effect class. A test
#: that passes by using the wrong axis is worse than no test: it certifies the conflation.
#:
#: This is a **total, explicit** projection across Core's own two vocabularies, with no default
#: and no fallback. `UNKNOWN` is deliberately absent: an undeclared effect class has no capability to
#: ask about, and guessing one would be the transport authorising something. The answer stays Core's;
#: the peer only ever *asks* the question.


def capability_for_effect_class(effect_class: str) -> str:
    """Project an effect class onto the capability Core's permission axis decides about.

    Raises a typed refusal for anything unmapped — including `UNKNOWN`, and including a value from
    the *other* axis. Accepting `"read"` where an effect class belongs is the exact mistake that let
    the original defect hide, so it is refused rather than tolerated.
    """
    capability = CAPABILITY_BY_EFFECT.get(effect_class)
    if capability is None:
        raise Refusal(
            "UNTYPED_BODY",
            f"effect_class {effect_class!r} has no capability projection: the effect-class axis "
            f"(PURE_READ \u00b7 RECONCILABLE_WRITE \u00b7 IDEMPOTENT_COMMAND \u00b7 "
            f"NON_IDEMPOTENT_COMMAND \u00b7 UNKNOWN) and the capability axis (read \u00b7 write "
            f"\u00b7 command \u00b7 network \u00b7 spawn_process) are distinct, and neither is "
            f"accepted in the other's place",
            path="effect_class",
        )
    return capability


# ======================================================================================
# Refusals — every failure is typed, and none can become an empty success
# ======================================================================================


class Refusal(Exception):
    """A typed, wire-encodable failure. `code` is always from `REFUSAL_REASONS`."""

    def __init__(self, code: str, detail: str, path: str = "") -> None:
        super().__init__(detail)
        self.code = code if code in REFUSAL_REASONS else "UNKNOWN"
        self.detail = detail
        self.path = path

    def as_wire(self) -> dict[str, str]:
        return {"reason": self.code, "detail": self.detail, "path": self.path}


def _scan_forbidden_authority_fields(payload: dict[str, Any]) -> None:
    """Refuse a payload that tries to assert a Core-owned decision, **before** anything else looks.

    Order matters and the test suite is what established it: a per-operation payload model with
    `extra="forbid"` rejects `mark_done` as an *unknown field*, which is true but less informative
    than the reason the contract has a code for. This scan therefore runs on the raw payload, so the
    refusal names the actual problem — a Guest asserting authority — rather than a schema mismatch
    that happens to overlap with it.
    """
    for key in payload:
        if key in FORBIDDEN_AUTHORITY_FIELDS:
            raise Refusal(
                "FORBIDDEN_AUTHORITY_FIELD",
                f"{key!r} is a Core-owned decision and may not appear in a request",
                path=key,
            )


# ======================================================================================
# Framing
# ======================================================================================


def read_frame(stream: BinaryIO) -> bytes | None:
    """One frame body, or `None` on a clean EOF at a frame boundary.

    A **clean** EOF is the only non-exceptional absence: the Runtime closed the pipe between frames.
    Anything else — a partial header, a length above the cap, a body shorter than its declared length
    — is a framing violation and raises.
    """
    header = stream.read(4)
    if not header:
        return None
    if len(header) < 4:
        raise Refusal("MALFORMED_FRAME", f"truncated length header ({len(header)} of 4 bytes)")
    (length,) = struct.unpack(">I", header)
    if length == 0:
        raise Refusal("MALFORMED_FRAME", "zero-length frame")
    if length > MAX_FRAME_BYTES:
        raise Refusal(
            "MALFORMED_FRAME", f"declared frame length {length} exceeds the {MAX_FRAME_BYTES} cap"
        )
    body = stream.read(length)
    if len(body) < length:
        raise Refusal("MALFORMED_FRAME", f"truncated frame body ({len(body)} of {length} bytes)")
    return body


def write_frame(stream: BinaryIO, message: dict[str, Any]) -> None:
    body = json.dumps(message, ensure_ascii=False, sort_keys=True).encode("utf-8")
    if len(body) > MAX_FRAME_BYTES:
        raise Refusal("MALFORMED_FRAME", "response exceeds the frame cap")
    stream.write(struct.pack(">I", len(body)))
    stream.write(body)
    stream.flush()


# ======================================================================================
# Schema export — Core is canonical for the published boundary
# ======================================================================================


def _model_fields(model: type[BaseModel]) -> list[dict[str, Any]]:
    return [
        {
            "name": name,
            "required": field.is_required(),
            "type": str(field.annotation).replace("typing.", ""),
        }
        for name, field in sorted(model.model_fields.items())
    ]


def export_schema() -> dict[str, Any]:
    """The machine-readable wire contract, generated from this module's own models.

    Deterministic: sorted keys, no timestamps, no absolute paths, no environment. Two runs must be
    byte-identical, and the Runtime pins the digest of exactly these bytes.
    """
    body: dict[str, Any] = {
        "protocol": PROTOCOL_VERSION,
        "schema_version": SCHEMA_VERSION,
        "max_frame_bytes": MAX_FRAME_BYTES,
        "operations": {
            name: {"payload": _model_fields(PAYLOAD_MODELS[name])}
            for name in OPERATIONS
        },
        "view_names": list(VIEW_NAMES),
        "refusal_reasons": list(REFUSAL_REASONS),
        "envelope": _model_fields(RequestEnvelope),
        "forbidden_authority_fields": list(FORBIDDEN_AUTHORITY_FIELDS),
    }
    digest = hashlib.sha256(
        json.dumps(body, sort_keys=True, ensure_ascii=False).encode("utf-8")
    ).hexdigest()[:16]
    body["schema_digest"] = digest
    return body


SCHEMA_DIGEST = export_schema()["schema_digest"]


# ======================================================================================
# The peer — one process, one lease universe, one store per task
# ======================================================================================


class Peer:
    """The dispatch surface. Holds Core mechanisms; authors nothing.

    **One `LeaseManager` for the process lifetime.** It has no store dependency, so re-creating it per
    request would silently create a fresh lease universe and make "A holds, B is refused" untestable.

    **One operator permission profile for the process lifetime** (`--permission-profile`,
    R9 C2-R2B). Permission is operator-owned — the same authority the CLI feeds
    `ToolRuntime` — and a profile that changed per request would be a permission the
    Guest could shop for. Without one the profile is empty, which evaluates PROMPT for
    every capability: fail-closed, and identical to the pre-0.4 spec-derived behaviour.
    """

    def __init__(self, *, meta_root: Path, clock: Callable[[], float] | None = None,
                 profile: "core_permission.PermissionProfileV2 | None" = None) -> None:
        self.meta_root = Path(meta_root)
        self.leases = core_lease.LeaseManager(clock=clock or core_lease.time.monotonic)
        self.profile = profile or core_permission.PermissionProfileV2(rules=[])
        self.runs: dict[str, _Run] = {}
        #: The run this connection is bound to, set by `open_run`. See the module docstring's
        #: "run identity" note: the frozen envelope has no run field and the signed Runtime ABI's
        #: `ViewRequest` has only `what`, so the binding is per-connection rather than per-request.
        self.current_run_id: str | None = None

    # -- helpers ---------------------------------------------------------------------

    def _run(self, run_id: str) -> "_Run":
        if not run_id:
            raise Refusal(
                "UNKNOWN", "no run is bound to this connection; call open_run first"
            )
        run = self.runs.get(run_id)
        if run is None:
            raise Refusal("UNKNOWN", f"no such run in this peer: {run_id!r}")
        return run

    def _current_epoch(self, run: "_Run") -> int:
        """Core's own authority revision, mapped directly to the wire epoch. No second counter."""
        authority = core_runner.derive_effective_authority(
            run.spec, run.store.authority_events(run.spec.task_id)
        )
        return int(authority.revision)

    def dispatch(self, operation: str, payload: dict[str, Any], authority_epoch: int,
                 run_id: str | None = None) -> dict[str, Any]:
        run_id = run_id or self.current_run_id
        handler = {
            "open_run": self._open_run,
            "view": self._view,
            "authorize_action": self._authorize_action,
            "settle_effect": self._settle_effect,
            "propose_finish": self._propose_finish,
            "lease": self._lease,
        }.get(operation)
        if handler is None:
            # `record_event` lands here under 0.4, and that is the repair rather than an oversight:
            # there is no handler to fall back to, no dormant branch, and no compatibility mode. The
            # refusal is the existing signed `UNKNOWN_HYPERCALL`, so no version adds refusal vocabulary
            # for it.
            raise Refusal(
                "UNKNOWN_HYPERCALL",
                f"{operation!r} is not one of the six signed operations of {PROTOCOL_VERSION}",
            )
        _scan_forbidden_authority_fields(payload)
        return handler(payload, authority_epoch, run_id)

    # -- 1. open_run -----------------------------------------------------------------

    def _open_run(self, payload: dict[str, Any], authority_epoch: int, run_id: str | None) -> dict:
        spec_path = Path(payload["spec_ref"])
        if not spec_path.is_absolute():
            spec_path = self.meta_root / spec_path
        if not spec_path.is_file():
            raise Refusal("UNKNOWN", f"spec_ref not found: {payload['spec_ref']!r}")
        try:
            spec = TaskSpec.model_validate_json(spec_path.read_text(encoding="utf-8"))
        except ValidationError as exc:
            raise Refusal("UNTYPED_BODY", f"TaskSpec refused: {exc.error_count()} error(s)",
                          path=str(exc.errors()[0].get("loc", ""))) from exc

        key = payload["idempotency_key"]
        resolved = f"{spec.task_id}:{key}" if key else f"{spec.task_id}:{uuid.uuid4().hex[:12]}"
        admitted = True

        state_dir = self.meta_root / spec.task_id
        state_dir.mkdir(parents=True, exist_ok=True)
        store = core_store.StateStore(state_dir / "state.sqlite3")

        # **R9 C3-B: the store is the idempotency boundary across peer processes.** The
        # in-memory check below only covers runs opened by THIS process; a resume (or any
        # second client) arrives at a fresh peer whose lease universe is new but whose
        # store is not. Attaching to the existing run — its durable state, not a re-creation
        # that would collide on the runs table — is what makes `admitted: false` mean the
        # same thing on every connection.
        #
        # **RH0-B: the attach is now CHECKED against the spec the run was opened under.**
        # Before RH0 this branch compared nothing, so reusing an idempotency key with a
        # different spec body attached silently and reported only `admitted: false` — the
        # caller had no way to learn its new spec had been ignored. Nothing unsafe followed
        # (authority, verdict and DONE all derive from the spec Core holds), but an operator
        # could reasonably believe otherwise, and that ambiguity is what this closes.
        #
        # The comparison uses the identity Core ALREADY computes — `runner._spec_digest`,
        # the same pure domain-separated digest the authority binding uses. No new signed
        # field, no ABI change, and no hash invented on either side of the wire.
        incoming_digest = core_runner._spec_digest(spec)
        if resolved not in self.runs:
            try:
                existing = store.load_state(resolved)
            except Exception:  # noqa: BLE001 — a missing run is the normal fresh case
                existing = None
            if existing is not None:
                _refuse_spec_mismatch(store, resolved, key, incoming_digest)
                run = _Run(spec=spec, store=store, state=existing, profile=self.profile)
                self.runs[resolved] = run
                self.current_run_id = resolved
                return {"run_id": resolved, "authority_epoch": self._current_epoch(run),
                        "admitted": False}
        else:
            _refuse_spec_mismatch(store, resolved, key, incoming_digest)
            return {"run_id": resolved, "authority_epoch": self._current_epoch(self.runs[resolved]),
                    "admitted": False}

        run_state = core_state.RunState(
            run_id=resolved, task_id=spec.task_id, current_goal=spec.request
        )
        store.create_run(run_state, spec_digest=incoming_digest)
        run = _Run(spec=spec, store=store, state=run_state, profile=self.profile)
        self.runs[resolved] = run
        self.current_run_id = resolved
        return {"run_id": resolved, "authority_epoch": self._current_epoch(run), "admitted": admitted}

    # -- 2. view ---------------------------------------------------------------------

    def _view(self, payload: dict[str, Any], authority_epoch: int, run_id: str | None) -> dict:
        what = payload["what"]
        if what not in VIEW_NAMES:
            raise Refusal("UNKNOWN_HYPERCALL", f"{what!r} is not a signed view name")
        run = self._run(run_id or "")
        epoch = self._current_epoch(run)

        if what in ("AUTHORITY", "TASK_AUTHORITY"):
            authority = core_runner.derive_effective_authority(
                run.spec, run.store.authority_events(run.spec.task_id)
            )
            # **R9 C3-A: the projection is the Runtime's pinned shape, verbatim.** The revision
            # travels as the string the signed `TaskAuthorityProjection` declares (the envelope
            # epoch stays the int), each criterion carries Core's own `description` field (the
            # previous spelling asked for a `statement` attribute Core's Criterion does not
            # have, so it rendered empty), and `origin` is the fixed Core literal — the field
            # whose presence with a fixed value is the trace of who decided, not a nested
            # claim. A real client parses this without renaming a thing.
            projection: dict[str, Any] = {
                "spec_ref": authority.spec.task_id,
                "spec_version": authority.spec.spec_version,
                "authority_revision": str(epoch),
                "criteria": [
                    {
                        "criterion_id": c.criterion_id,
                        "description": c.description,
                        "evidence_method": c.evidence_method,
                        "evidence_paths": list(c.evidence_paths),
                    }
                    for c in getattr(authority.spec, "success_conditions", ())
                ],
                "allowed_paths": list(getattr(authority.spec, "allowed_paths", ()) or ()),
                "must_not_modify": list(getattr(authority.spec, "must_not_modify", ()) or ()),
                "origin": "CORE",
            }
            if what == "AUTHORITY":
                projection["paused"] = run.state.phase is core_state.Phase.PAUSED
                projection["phase"] = str(run.state.phase)
            return {"what": what, "available": True, "unavailable_reason": "", "projection": projection}

        if what == "COUNTERS":
            return {
                "what": what, "available": True, "unavailable_reason": "",
                "projection": {
                    "tool_calls": int(run.state.tool_calls),
                    "model_requests": int(run.state.model_requests),
                    "state_version": int(run.state.state_version),
                    "phase": str(run.state.phase),
                },
            }

        # OBLIGATIONS — composed from Core's own records; `available=False` rather than an empty claim.
        #
        # **R9 C3-C: the projection now reports the obligation state Core actually holds,
        # at every phase of the run** — the view the Runtime's frontier reads must be
        # able to say "this criterion has no material at Core yet" (the scheduler then
        # produces evidence) as well as "verification has happened" (it then reports the
        # binding Core admitted). Before this change the view was UNAVAILABLE until a
        # verification existed, which deadlocked the production handshake: the Runtime
        # proposes only on a readable frontier, and admission happens only at
        # `propose_finish` — so nothing could ever be proposed.
        #
        # The material question — "does Core hold an observation bearing on this
        # criterion?" — is answered with Core's OWN resolution semantics, never a new one:
        # a criterion's declared sources come from the verifier's own parser, and an
        # observation bears on the criterion when its affected paths intersect the
        # criterion's declared evidence paths (the same containment relation the Intent
        # Gate's `_intent_observation_touches` checks). This is a PROJECTION of what is
        # owed, not a verdict: material-present is deliberately NOT verifier-PASS, and
        # nothing here admits evidence or moves any phase.
        if what == "OBLIGATIONS":
            observations = _core_observations(run)
            unproven: list[str] = []
            for criterion in run.spec.success_conditions:
                declared = core_verifier._declared_evidence_sources(criterion.evidence_method)
                declared_paths = {
                    path for path in (getattr(criterion, "evidence_paths", ()) or ()) if path
                }
                has_material = False
                for observation in observations:
                    if declared_paths:
                        if any(path in declared_paths for path in observation.affected_files):
                            has_material = True
                            break
                        continue
                    if observation.tool in declared:
                        has_material = True
                        break
                if not has_material:
                    unproven.append(criterion.criterion_id)
            status = run.state.verification_status
            projection: dict[str, Any] = {
                "unproven_criteria": unproven,
                "open_obligations": [],
                "admissible_evidence_ids": [],
                "admissibility_source": "CORE",
                "verification_status": str(status) if status is not None else None,
                "admitted_evidence": sorted(
                    f"{criterion}::{evidence_id}"
                    for criterion, evidence_ids in _last_verification_evidence(run).items()
                    for evidence_id in evidence_ids
                ),
            }
            if status is None:
                projection["verification_note"] = "no verification has been recorded for this run yet"
            return {"what": what, "available": True, "unavailable_reason": "", "projection": projection}

    # -- 3. authorize_action ---------------------------------------------------------

    def _authorize_action(self, payload: dict[str, Any], authority_epoch: int, run_id: str | None) -> dict:
        run = self._run(run_id or "")
        epoch = self._current_epoch(run)
        if authority_epoch != epoch:
            raise Refusal(
                "AUTHORITY_STALE",
                f"request composed under epoch {authority_epoch}, Core is at {epoch}",
            )
        capability = capability_for_effect_class(payload["effect_class"])
        # **The operator's profile**, not a task-supplied one: a TaskSpec carries no
        # permission rules (extra-forbidden), and rules the Guest shipped would be the
        # Guest granting itself permission. Under 0.3 the profile was spec-derived and
        # therefore always empty -- every decision PROMPT; under 0.4 the operator's
        # `--permission-profile` answers, and with no profile the answer is the same
        # fail-closed PROMPT.
        decision = core_permission.evaluate(self.profile, capability, payload.get("action") or None)
        # **The decision becomes durable memory, before any effect can exist** (R9
        # C2-R2B). This is the wire counterpart of the runner's own intent +
        # authorization rows: the same `ToolSettlement` lifecycle, the same
        # `record_tool_invocation` upsert. Without it, `settle_effect` could not prove
        # "Core authorized THIS invocation" -- it would be re-deriving a maybe. The
        # seam re-derives the binding digest at the door, so an authorization whose
        # stated binding does not bind its stated body is refused, not stored.
        try:
            run.settlement.record_authorized_invocation(
                invocation_id=payload["invocation_id"],
                tool=payload["action"],
                effect_class=payload["effect_class"],
                args_digest=payload["args_digest"],
                binding_digest=payload["binding_digest"],
                decision=str(decision.outcome),
            )
        except settlement_seam.SettlementRefused as exc:
            raise Refusal(exc.code, exc.detail, exc.path) from exc
        # **Exactly the signed `AuthorizeActionResult` fields -- nothing more.** C2 requires an
        # unknown *response* field to be refused, so the wire is closed in both directions. The
        # capability the question was asked about, and the effect class it came from, are still
        # observable: they go to stderr as diagnostics, and the projection itself is tested at
        # `capability_for_effect_class`, which is where a mapping is properly tested.
        log = _diagnostics()
        if log is not None:
            log.write(
                f"zr-abi: authorize {payload['invocation_id']}: effect_class="
                f"{payload['effect_class']} capability={decision.capability} "
                f"outcome={decision.outcome}\n"
            )
        return {
            "invocation_id": payload["invocation_id"],
            "outcome": str(decision.outcome),
            "reason": decision.reason,
            "decided_under_authority_epoch": epoch,
            "binding_digest": payload["binding_digest"],
            "origin": {"source": "CORE"},
        }

    # -- 4. settle_effect ------------------------------------------------------------

    def _settle_effect(self, payload: dict[str, Any], authority_epoch: int, run_id: str | None) -> dict:
        """Report the outcome of an ALREADY-AUTHORIZED invocation. An adapter, start to finish.

        Everything semantic happens in the extracted settlement seam
        (`settlement_seam.EffectSettlement.settle`): identity against the durable
        authorization, permission re-asked, the Observation constructed from what Core
        verifies in its own workspace, replay classified against what is already on
        file. This handler validates staleness, projects the wire payload onto Core's
        own `SettledEffect` model, and projects the seam's typed result back onto the
        wire. It mints no evidence, names no criterion, reaches no verdict -- and the
        seam's refusals surface as typed wire refusals, never as empty successes.
        """
        run = self._run(run_id or "")
        epoch = self._current_epoch(run)
        if authority_epoch != epoch:
            raise Refusal(
                "AUTHORITY_STALE",
                f"request composed under epoch {authority_epoch}, Core is at {epoch}",
            )
        request = settlement_seam.SettledEffect.model_validate(payload)
        try:
            result = run.settlement.settle(request, authority_epoch=epoch)
        except settlement_seam.SettlementRefused as exc:
            raise Refusal(exc.code, exc.detail, exc.path) from exc
        log = _diagnostics()
        if log is not None:
            log.write(
                f"zr-abi: settle {result.invocation_id}: outcome={result.outcome} "
                f"state={result.settlement_state} idempotent={result.idempotent}\n"
            )
        # Exactly the seam's signed result fields -- which are exactly the settlement's
        # answer: state, outcome, the locators CORE derived, and the epoch. A locator
        # here is descriptive Core output, not Guest authority.
        return result.model_dump(mode="json")

    # -- 4. propose_finish -----------------------------------------------------------

    def _propose_finish(self, payload: dict[str, Any], authority_epoch: int, run_id: str | None) -> dict:
        run = self._run(run_id or "")
        epoch = self._current_epoch(run)
        claimed = payload["criterion_evidence_refs"]

        # **The wire field is a set of LOCATOR CLAIMS, and Core resolves them the way Core resolves
        # every other finish claim** -- `evidence_resolution.bind_evidence`, the single source the
        # runner uses (`runner.py:3917-3985` at `173ae87`). A reference that matches no observation
        # Core holds binds nothing; it is never minted into an `EvidenceRecord` because somebody wrote
        # its name in a frame. This replaces the superseded path, which reconstructed pairings by
        # splitting `core_event_id` on `":"` and then manufactured records carrying
        # `env_fingerprint="zr-abi"` -- records Core's own ADR-0036 partition refuses on sight, so the
        # heuristic could not have produced admissible evidence at all.
        observations = _core_observations(run)
        requested, phantom_criteria = evidence_resolution.split_known_refs(run.spec, claimed)
        for phantom in phantom_criteria:
            # Refused out loud, in Core's own words and Core's own ledger (`runner.py:3501-3506`):
            # dropping the key silently would leave the proposer believing it had filed proof against
            # a criterion nobody wrote.
            note = (
                f"unknown-criterion-id:{phantom} is not a success condition; "
                "its evidence was not bound"
            )
            if note not in run.state.known_risks:
                run.state.known_risks.append(note)
        artifact_ref = f"artifact:{run.state.run_id}:state-{run.state.state_version}"
        bound = evidence_resolution.bind_evidence(
            run.spec, run.state, observations, requested, artifact_ref
        )
        missing = sorted(
            [f"{criterion}::{reference}" for criterion, reference in bound.unresolved]
            + [
                f"{criterion}::{reference}"
                for criterion in phantom_criteria
                for reference in claimed.get(criterion, ())
            ]
        )

        # **No short-circuit, because an adapter does not reach a verdict.** The superseded path
        # returned `MORE_EVIDENCE_REQUIRED` here itself; under the canonical rule the same answer is
        # Core's -- the Intent Gate reports the criterion unsupported, and Core's own conclusion
        # function decides what that means (`verifier.py:497-507`, `runner.py:3508`). The peer now only
        # reports which claims went unanswered, which is a statement about the request, not a verdict.
        try:
            report = core_verifier.RuleVerifier(
                workspace_root=Path(run.spec.repo_root)
            ).verify(
                run.spec, run.state, observations, bound, artifact_ref=artifact_ref,
            )
        except Exception as exc:  # noqa: BLE001 — mapped, never allowed to escape as a traceback
            raise Refusal("UNKNOWN", f"verifier raised: {type(exc).__name__}") from exc
        run.store.record_verification(run.state.run_id, "zr-abi:propose_finish", report)
        # Core's own phase machine, in Core's own order: VERIFYING is a precondition of `finish()`,
        # and `finish()` itself refuses anything but PASS. Both refusals are Core's, not this
        # adapter's — a transport that could reach DONE around them would be a second Core.
        if run.state.phase is core_state.Phase.RUNNING:
            run.state.begin_verification()
        run.state.verification_status = report.conclusion
        # **The peer does NOT perform the completion transition.** Core's own governance control
        # (`test_the_only_done_producer_is_still_the_single_state_finish_call`) asserts that
        # `RunState.finish()` appears in exactly one file, and that file is `runner.py`: the DONE
        # authority is Core's and single. A transport that called it would be a *second* finisher,
        # which §18 of the C1 brief forbids outright — so the peer records Core's verdict and
        # returns it, and whether the run reaches DONE stays Core's business.
        #
        # The consequence is worth stating because it is a property, not a shortfall: **no frame can
        # produce DONE.** `false_done` is zero at the transport layer by construction.
        run.store.save_state(run.state)
        return {
            "verdict": str(report.conclusion),
            "reason": getattr(report, "summary", "") or "Core authored this verdict over the run",
            "decided_under_authority_epoch": epoch,
            "evidence_snapshot_hash": _snapshot_hash(run, observations, bound),
            "residual_deficit": missing,
        }

    # -- 5. lease --------------------------------------------------------------------

    def _lease(self, payload: dict[str, Any], authority_epoch: int, run_id: str | None) -> dict:
        run = self._run(run_id or "")
        op = payload["op"].upper()
        holder = payload["holder"]

        # **RH0-A: `ttl_seconds` is a SIGNED field and is now READ.** Before RH0 the peer
        # accepted the field and silently dropped it, so a caller asking for 60s got the
        # `LeaseManager` default of 120s and was never told. A normative field that
        # silently does nothing is the defect; the repair is to make the field's effect
        # observable in both directions:
        #
        #   * omitted           -> the manager's configured TTL governs, unchanged;
        #   * supplied (>0)     -> forwarded to the manager for THIS acquire, and the
        #                          effective expiry reflects it;
        #   * supplied but the manager's heartbeat timeout would exceed it
        #                       -> a TYPED REFUSAL, because `LeaseManager` itself refuses
        #                          that combination (`heartbeat_timeout_s > ttl_s` means
        #                          "a lease expires before a missed heartbeat can be
        #                          noticed, and the loss is never reported"). Honoring it
        #                          is not a transport decision, so the peer does not
        #                          silently clamp or silently ignore: it says so.
        requested_ttl = _requested_lease_ttl(payload.get("ttl_seconds"), self.leases)

        try:
            if op == "ACQUIRE":
                decision = self.leases.acquire(run.state.run_id, holder, ttl_s=requested_ttl)
            elif op == "HEARTBEAT":
                decision = self.leases.heartbeat(run.state.run_id, holder)
            elif op == "RELEASE":
                decision = self.leases.release(run.state.run_id, holder)
            else:
                raise Refusal("UNTYPED_BODY", f"unknown lease op {payload['op']!r}")
        except core_lease.StaleLease as stale:
            # Core *raises* on a second writer rather than returning a decision. That is an **answer
            # to the request** — "your view of who holds this is out of date" — not a protocol
            # failure, so it maps to a typed result with `granted: false`, never to an `ok: false`
            # frame and never to an escaping traceback (§12's rule, applied to Core's other typed
            # refusal).
            return {
                "op": op,
                "granted": False,
                "expiry_epoch_seconds": None,
                "holder": str(getattr(stale, "owner", "") or ""),
                # Core's code travels inside `reason`, which is the signed field built to carry the
                # explanation. Prefixing keeps it machine-greppable without inventing a field.
                "reason": f"STALE_LEASE: {stale}",
            }
        held = decision.lease
        log = _diagnostics()
        if log is not None:
            log.write(
                f"zr-abi: lease {op} run={run.state.run_id} holder={holder} "
                f"code={decision.code} state={getattr(held, 'state', None)}\n"
            )
        # Exactly the signed `LeaseResult` fields. The lease's state and Core's decision code are
        # diagnostics about the answer, not part of the answer, and they stay on that channel.
        reason = decision.reason or (str(decision.code) if str(decision.code) != "ACQUIRED" else "")
        return {
            "op": op,
            "granted": _lease_granted(op, held),
            "expiry_epoch_seconds": float(held.expires_at) if held is not None else None,
            "holder": str(held.owner) if held is not None else "",
            "reason": reason,
        }


def _requested_lease_ttl(
    requested: float | None, manager: "core_lease.LeaseManager"
) -> float | None:
    """Resolve a signed `ttl_seconds` into a TTL the manager can actually honor.

    **RH0-A.** The field is normative on ABI/0.4 and, before this helper existed, was
    accepted and silently discarded — a caller asking for 60s received the manager's
    120s default with no signal. Three cases, and each is deliberate:

    * **omitted** (`None`) -> `None` is returned and the manager's own configured TTL
      governs exactly as before. This is the backwards-compatible path and the one every
      existing test exercises.
    * **supplied and serviceable** -> returned unchanged, so the effective expiry
      reflects what the caller asked for rather than a default it never chose.
    * **supplied and unserviceable** -> a typed `Refusal`, never a clamp and never
      silence. `LeaseManager` refuses `heartbeat_timeout_s > ttl_s` because a lease that
      expires before a missed heartbeat is noticed means the loss is never reported,
      which is how a single-writer guarantee becomes a two-writer race. That invariant is
      Core's lease semantics, not a transport detail, so the peer reports the conflict
      instead of quietly overriding either side of it.

    The refusal is `UNTYPED_BODY` — the existing signed vocabulary — because the request
    as composed cannot be served. No new refusal word is invented for it.
    """
    if requested is None:
        return None
    value = float(requested)
    if value <= 0:
        # Unreachable through the signed model (`gt=0`), but the peer validates rather
        # than trusting a caller that reached it another way.
        raise Refusal(
            "UNTYPED_BODY",
            f"ttl_seconds must be positive, got {value!r}",
            path="ttl_seconds",
        )
    timeout = float(getattr(manager, "_heartbeat_timeout_s", 0.0))
    if timeout > value:
        raise Refusal(
            "UNTYPED_BODY",
            (
                f"ttl_seconds={value:g} cannot be honored: this peer's lease heartbeat "
                f"timeout is {timeout:g}s, and a lease that expires before a missed "
                f"heartbeat can be noticed never reports the loss. Request at least "
                f"{timeout:g}s, or omit the field to accept the peer default."
            ),
            path="ttl_seconds",
        )
    return value


def _refuse_spec_mismatch(store, resolved: str, key: str, incoming_digest: str) -> None:
    """Refuse a re-open whose idempotency key is bound to a DIFFERENT specification.

    **RH0-B.** `open_run` is idempotent on ``(task_id, idempotency_key)``, and an attach
    keeps the run's ORIGINAL spec — that part never changed and is correct, because
    authority, verdicts and DONE all derive from the spec Core holds. What was missing is
    that the caller was never TOLD. A caller reusing a key with a new spec body received
    ``admitted: false`` and nothing else, which is indistinguishable from "your re-open was
    the same as before".

    The comparison is against the digest Core **already computes** for the spec
    (``runner._spec_digest`` — pure, domain-separated, the same identity the authority
    binding uses), persisted on the run row by migration v3. No new signed field, no ABI
    revision, and no hash invented on the Runtime side, which the brief forbids outright.

    **An unrecorded digest is not a mismatch.** A run created before the column existed
    reads back as ``''``, and refusing it would invalidate historical evidence for lacking
    a field that did not exist when it was written. Absence of a record is read as absence
    of a record.

    The refusal word is the existing signed ``UNTYPED_BODY`` — the same code the peer
    already uses for a payload the peer cannot serve. That is deliberate: adding a
    sixteenth refusal reason would move the schema digest, and a wire-shape change is the
    owner's decision, not a hardening phase's.
    """
    recorded = store.recorded_spec_digest(resolved)
    if not recorded or recorded == incoming_digest:
        return
    raise Refusal(
        "UNTYPED_BODY",
        (
            f"idempotency key {key!r} is already bound to run {resolved!r}, which was "
            f"opened under a DIFFERENT task specification (recorded spec {recorded[:16]}, "
            f"incoming {incoming_digest[:16]}). The existing run keeps its own "
            "specification and this call does not change it. Use a new idempotency key to "
            "open a run under the new specification, or re-open with the original one."
        ),
        path="idempotency_key",
    )


def _lease_granted(op: str, held) -> bool:
    """Did this lease operation succeed, in Core's own terms?

    Per-op rather than one rule, because the states mean different things: a successful `RELEASE`
    leaves the lease `RELEASED`, so "is it HELD" would report a *successful* release as a failure,
    which is the defect this helper replaces. The state is also returned verbatim beside the answer,
    so a reader can check the mapping instead of trusting it.
    """
    if held is None:
        return False
    if op in ("ACQUIRE", "HEARTBEAT"):
        return held.state == core_lease.LeaseState.HELD
    if op == "RELEASE":
        return held.state == core_lease.LeaseState.RELEASED
    return False


# --- auxiliary state ------------------------------------------------------------------


class _Run:
    __slots__ = ("spec", "store", "state", "profile", "_settlement")

    def __init__(self, *, spec, store, state, profile) -> None:
        self.spec = spec
        self.store = store
        self.state = state
        self.profile = profile
        self._settlement: settlement_seam.EffectSettlement | None = None

    @property
    def settlement(self) -> settlement_seam.EffectSettlement:
        """The run's settlement seam, built once. It holds the run's own store, state
        and spec plus the peer's operator profile -- no per-request state anywhere."""
        if self._settlement is None:
            self._settlement = settlement_seam.EffectSettlement(
                store=self.store,
                spec=self.spec,
                state=self.state,
                workspace_root=Path(self.spec.repo_root),
                profile=self.profile,
            )
        return self._settlement


def _core_observations(run: _Run) -> list:
    """The observations Core itself holds for this run. **The only evidence source this peer reads.**

    The same read Core's own re-verification performs (`dailydriver.py:2137-2143`), taken from the
    shared source rather than restated here. An outside caller is not a source of observations:
    nothing the wire carries enters this list.
    """
    return evidence_resolution.observations_from(run.store, run.state.run_id)


def _last_verification_evidence(run: _Run) -> dict[str, list[str]]:
    """The `(criterion -> evidence)` pairing from Core's own most recent verification record.

    Read back, never maintained: `run.admitted_evidence` was a second copy of this fact, and the one
    way it was ever filled was a `":"` split of a transport field. Core already records what bound to
    what, in the report it wrote at `record_verification`, and a projection that reads that record
    cannot disagree with the verdict it accompanied.
    """
    latest: dict[str, list[str]] = {}
    for event in run.store.events(run.state.run_id):
        if event["event_type"] != "VERIFICATION":
            continue
        report = (event.get("payload") or {}).get("report") or {}
        criterion_evidence = report.get("criterion_evidence")
        if isinstance(criterion_evidence, dict):
            latest = {
                str(c): [str(e) for e in (v or [])]
                for c, v in criterion_evidence.items()
            }
    return latest


def _snapshot_hash(run: _Run, observations: list, bound: dict[str, list]) -> str:
    """Identity over **Core's bound evidence**, not over names the Guest typed.

    The C7 recovery rule is that a re-issued proposal for the same run answers with the decision Core
    already authored, identified by this hash. Material: the records Core minted -- locator, matched
    invocation, content hash -- so the same world with the same proof hashes the same, and a different
    proof does not. Under the superseded heuristic this hashed the Guest's own strings, so two runs
    that claimed the same spelling shared an identity while holding different evidence.
    """
    material = "|".join(
        f"{criterion}::{record.locator}::{record.invocation_id}::{record.content_hash or '-'}"
        for criterion, records in sorted(bound.items())
        for record in sorted(records, key=lambda r: r.evidence_id)
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:16]


# ======================================================================================
# The stdio loop
# ======================================================================================


def serve(stdin: BinaryIO, stdout: BinaryIO, *, meta_root: Path,
          stderr: BinaryIO | None = None,
          profile: "core_permission.PermissionProfileV2 | None" = None) -> int:
    """Serve frames until a clean EOF. Every failure is a typed response; none is a traceback."""
    log = stderr if stderr is not None else sys.stderr
    global _DIAGNOSTICS
    _DIAGNOSTICS = log
    peer = Peer(meta_root=meta_root, profile=profile)
    while True:
        try:
            body = read_frame(stdin)
        except Refusal as refusal:
            write_frame(stdout, _error(request_id="", refusal=refusal))
            log.write(f"zr-abi: {refusal.code}: {refusal.detail}\n")
            continue
        if body is None:
            return 0
        request_id = ""
        try:
            document = json.loads(body.decode("utf-8"))
            if not isinstance(document, dict):
                raise Refusal("MALFORMED_FRAME", "frame body is not a JSON object")
            request_id = str(document.get("request_id") or "")
            request = RequestEnvelope.model_validate(document)
            _check_identity(request)
            if not isinstance(request.payload, dict):
                raise Refusal("UNTYPED_BODY", "payload must be a JSON object", path="payload")
            _scan_forbidden_authority_fields(request.payload)
            payload_model = PAYLOAD_MODELS[request.operation]
            payload = payload_model.model_validate(request.payload).model_dump()
            result = peer.dispatch(request.operation, payload, request.authority_epoch)
            write_frame(stdout, _ok(request_id=request_id, result=result))
        except Refusal as refusal:
            write_frame(stdout, _error(request_id=request_id, refusal=refusal))
        except ValidationError as exc:
            first = exc.errors()[0] if exc.errors() else {}
            write_frame(stdout, _error(request_id=request_id, refusal=Refusal(
                "UNTYPED_BODY",
                f"{exc.error_count()} validation error(s)",
                path=".".join(str(p) for p in first.get("loc", ())),
            )))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            write_frame(stdout, _error(request_id=request_id, refusal=Refusal(
                "MALFORMED_FRAME", f"undecodable frame: {type(exc).__name__}")))
        except Exception as exc:  # noqa: BLE001 — a traceback must never reach stdout
            log.write(f"zr-abi: unhandled {type(exc).__name__}: {exc}\n")
            write_frame(stdout, _error(request_id=request_id, refusal=Refusal(
                "UNKNOWN", f"internal failure: {type(exc).__name__}")))


def _check_identity(request: RequestEnvelope) -> None:
    if request.protocol != PROTOCOL_VERSION:
        raise Refusal("VERSION_MISMATCH", f"{request.protocol!r} != {PROTOCOL_VERSION!r}")
    if request.schema_digest != SCHEMA_DIGEST:
        raise Refusal("SCHEMA_MISMATCH", f"{request.schema_digest!r} != {SCHEMA_DIGEST!r}")
    if request.direction != "request":
        raise Refusal("MALFORMED_FRAME", f"direction {request.direction!r} is not 'request'")
    if request.operation not in OPERATIONS:
        raise Refusal(
            "UNKNOWN_HYPERCALL",
            f"{request.operation!r} is not one of the six signed operations of {PROTOCOL_VERSION}",
        )


def _ok(*, request_id: str, result: dict[str, Any]) -> dict[str, Any]:
    return {
        "protocol": PROTOCOL_VERSION, "schema_digest": SCHEMA_DIGEST, "direction": "response",
        "request_id": request_id, "ok": True, "result": result,
    }


def _error(*, request_id: str, refusal: Refusal) -> dict[str, Any]:
    return {
        "protocol": PROTOCOL_VERSION, "schema_digest": SCHEMA_DIGEST, "direction": "response",
        "request_id": request_id, "ok": False, "refusal": refusal.as_wire(),
    }


def main(argv: list[str] | None = None) -> int:
    args = list(argv if argv is not None else sys.argv[1:])
    if "--export-schema" in args:
        sys.stdout.write(json.dumps(export_schema(), indent=2, sort_keys=True) + "\n")
        return 0
    if "--meta-root" not in args:
        sys.stderr.write(
            "usage: python -m veritas.zr_abi --meta-root <dir> "
            "[--permission-profile <profile.json>] | --export-schema\n"
        )
        return 2
    meta_root = Path(args[args.index("--meta-root") + 1])
    meta_root.mkdir(parents=True, exist_ok=True)
    # The operator's permission profile (R9 C2-R2B) — the same JSON the CLI feeds
    # `ToolRuntime` via `--permission-profile`. Optional: without it the profile is
    # empty and every decision is a fail-closed PROMPT.
    profile = None
    if "--permission-profile" in args:
        profile_path = Path(args[args.index("--permission-profile") + 1])
        try:
            profile = core_permission.PermissionProfileV2.model_validate_json(
                profile_path.read_text(encoding="utf-8")
            )
        except (OSError, ValidationError) as exc:
            sys.stderr.write(f"zr-abi: permission profile refused: {exc}\n")
            return 2
    return serve(sys.stdin.buffer, sys.stdout.buffer, meta_root=meta_root, profile=profile)


# `derive_effective_authority` lives in `runner`, whose import graph is heavy; it is bound lazily so
# that `--export-schema` stays cheap and so a partial Core checkout can still publish its contract.
from . import runner as core_runner  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
