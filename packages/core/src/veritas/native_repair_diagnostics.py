"""Strict typed transport and canonical page projection for G01 C2 diagnostics.

Task-1 slice of C2/DESIGN.md: the section 4 strict DTOs, the section 8 wire
representation with its byte/character limits, and the pure page projection.
The Host operations and durable prepare/issue/settle state arrive with later
slices; nothing here opens a transaction, reads a model path, or trusts a
Host-declared page. `capture_complete`/`released`/`overrun` carry value-identity
validators (`v is True` / `v is False`): strict Pydantic alone normalizes
`0` into `Literal[False]` and `True` into `Literal[1]`, which would let ints
pose as booleans in both persisted JSON and transport parsing.
"""
import base64
import hashlib
import json
import sqlite3
from datetime import timedelta
from typing import Annotated, Literal

from pydantic import (BeforeValidator, Field, StrictBool, StrictInt, StrictStr,
                      ValidationError, model_validator)

from .authority import BudgetBounds
from .durable_authority import AuthorityRefused, _expiry, _json
from .zr_abi_v05 import Bound, Wire


#: Model wire: at most 2048 Unicode characters and at most the reservation's
#: output_bytes when encoded UTF-8. The raw fragment itself is capped at 1024.
WIRE_CHARACTER_LIMIT = 2048
MAX_PAGE_RAW_BYTES = 1024

#: The exact durable table of Design section 5. It is created explicitly by the
#: C2 write path (first prepare), never ensured by the C1 read-only query.
_PAGES_DDL = (
    "CREATE TABLE IF NOT EXISTS native_repair_diagnostic_pages("
    "invocation_id TEXT PRIMARY KEY, run_id TEXT NOT NULL,"
    "evidence_id TEXT NOT NULL, cycle_digest TEXT NOT NULL,"
    "seed TEXT NOT NULL, seed_digest TEXT NOT NULL,"
    "reservation_id TEXT UNIQUE,"
    "page_identity_digest TEXT UNIQUE,"
    "state TEXT NOT NULL CHECK(state IN"
    " ('PREPARING','PREPARED','ISSUED','SETTLED_KNOWN','UNKNOWN','REFUSED_NOT_STARTED')),"
    "public_page TEXT NOT NULL, wire_output_bytes INTEGER NOT NULL,"
    "wire_output_digest TEXT NOT NULL, raw_bytes INTEGER NOT NULL,"
    "issued_at TEXT, settled_receipt TEXT, stop_reason TEXT)"
)
_RUN_INDEX_DDL = ("CREATE INDEX IF NOT EXISTS native_repair_diagnostic_run "
                  "ON native_repair_diagnostic_pages(run_id)")

#: The only release reasons Core itself writes as a certain no-dispatch proof.
NO_DISPATCH_RELEASE_REASONS = (
    "CORE_PERMISSION_REFUSED_DISPATCH",
    "CORE_APPROVAL_DENIED_BEFORE_DISPATCH",
    "CORE_APPROVAL_EXPIRED_NO_DISPATCH",
)


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def _require_version_one(value):
    if type(value) is not int or value != 1:
        raise ValueError("REPAIR_DIAGNOSTIC_VERSION_REQUIRED")
    return value


def _require_literal_true(value):
    if value is not True:  # `type(value) is True` is always false; bool is one class.
        raise ValueError("REPAIR_DIAGNOSTIC_LITERAL_TRUE_REQUIRED")
    return value


def _require_literal_false(value):
    if value is not False:
        raise ValueError("REPAIR_DIAGNOSTIC_LITERAL_FALSE_REQUIRED")
    return value


def _require_identifier(value):
    if type(value) is not str or not value or value.strip() != value:
        raise ValueError("REPAIR_DIAGNOSTIC_IDENTITY_INVALID")
    return value


def _require_canonical_utc(value):
    try:
        _expiry(value)  # The original Core expiry grammar: exactly 20 chars, Z form.
    except AuthorityRefused as exc:
        raise ValueError(exc.code) from None
    return value


V1 = Annotated[Literal[1], BeforeValidator(_require_version_one)]
Id512 = Annotated[StrictStr, Field(min_length=1, max_length=512), BeforeValidator(_require_identifier)]
Hex64 = Annotated[StrictStr, Field(pattern=r"^[a-f0-9]{64}$")]
Hex32 = Annotated[StrictStr, Field(pattern=r"^[a-f0-9]{32}$")]
HostCapability = Annotated[StrictStr, Field(pattern=r"^[a-f0-9]{64}$", repr=False)]
CanonicalUtc = Annotated[StrictStr, BeforeValidator(_require_canonical_utc)]
LiteralTrue = Annotated[Literal[True], BeforeValidator(_require_literal_true)]
LiteralFalse = Annotated[Literal[False], BeforeValidator(_require_literal_false)]


def canonical_wire(value):
    """The one wire serialization: sorted keys, tight separators, exact Unicode."""
    return json.dumps(value.model_dump(mode="json"), sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False)


def decode_page_content(page):
    """Decode the page body back to the original raw fragment bytes."""
    if page.encoding == "utf-8":
        return page.content.encode("utf-8")
    return base64.b64decode(page.content.encode("ascii"), validate=True)


class RepairDiagnosticArgsV1(Wire):
    evidence_id: Id512
    stream: Literal["stdout", "stderr"]
    offset: StrictInt = Field(ge=0)
    limit: StrictInt = Field(default=1024, ge=1, le=1024)


class RepairDiagnosticPageV1(Wire):
    version: V1
    evidence_id: Id512
    stream: Literal["stdout", "stderr"]
    offset: StrictInt = Field(ge=0)
    next_offset: StrictInt = Field(ge=0)
    more: StrictBool
    capture_complete: LiteralTrue
    source_sha256: Hex64
    page_sha256: Hex64
    encoding: Literal["utf-8", "base64"]
    content: StrictStr

    @model_validator(mode="after")
    def cross_fact(self):
        if self.next_offset < self.offset:
            raise ValueError("REPAIR_DIAGNOSTIC_PAGE_NEXT_OFFSET_CONFLICT")
        raw = decode_page_content(self)
        if len(raw) != self.next_offset - self.offset:
            raise ValueError("REPAIR_DIAGNOSTIC_PAGE_LENGTH_CONFLICT")
        if hashlib.sha256(raw).hexdigest() != self.page_sha256:
            raise ValueError("REPAIR_DIAGNOSTIC_PAGE_DIGEST_CONFLICT")
        if self.encoding == "base64" and base64.b64encode(
                base64.b64decode(self.content.encode("ascii"), validate=True)).decode("ascii") != self.content:
            raise ValueError("REPAIR_DIAGNOSTIC_PAGE_BASE64_NON_CANONICAL")
        return self


class RepairDiagnosticPrepareV1(Bound):
    version: V1
    invocation_id: Id512
    actual_args: RepairDiagnosticArgsV1
    bounds: BudgetBounds
    expires_at: CanonicalUtc | None = None
    host_capability: HostCapability


class RepairDiagnosticIssueV1(Bound):
    version: V1
    invocation_id: Id512
    reservation_id: Id512
    diagnostic_page_identity_digest: Hex64
    host_capability: HostCapability


class RepairDiagnosticReceiptReadV1(Bound):
    """Strict Host request for an already-sealed receipt; no write fields."""
    version: V1
    invocation_id: Id512
    host_capability: HostCapability


class RepairDiagnosticReservationV1(Wire):
    """Mirror of the original reserve receipt; parent/child must stay unset."""
    reservation_id: Id512
    run_id: StrictStr
    idempotency_key: StrictStr
    action_class: Literal["tool_call"]
    bounds: BudgetBounds
    expires_at: CanonicalUtc
    parent_reservation_id: None
    child_session_id: None


class RepairDiagnosticUsageV1(Wire):
    reservation_id: Id512
    actual: BudgetBounds
    outcome_certainty: Literal["known"]
    released: LiteralFalse
    overrun: LiteralFalse
    measured_wall_seconds: StrictInt = Field(ge=0)
    usage_source: dict[StrictStr, StrictStr]


class _DiagnosticWireSeal(Wire):
    """The exact sealed wire carried by the issued response and settled receipt."""

    wire_payload: StrictStr
    wire_output_bytes: StrictInt = Field(ge=1)
    wire_output_digest: Hex64
    raw_bytes: StrictInt = Field(ge=0, le=MAX_PAGE_RAW_BYTES)

    @model_validator(mode="after")
    def sealed_wire(self):
        if len(self.wire_payload) > WIRE_CHARACTER_LIMIT:
            raise ValueError("REPAIR_DIAGNOSTIC_PAGE_WIRE_TOO_LONG")
        encoded = self.wire_payload.encode("utf-8")
        if len(encoded) != self.wire_output_bytes:
            raise ValueError("REPAIR_DIAGNOSTIC_WIRE_BYTES_CONFLICT")
        if hashlib.sha256(encoded).hexdigest() != self.wire_output_digest:
            raise ValueError("REPAIR_DIAGNOSTIC_WIRE_DIGEST_CONFLICT")
        try:
            page = strict_page_from_wire(self.wire_payload)
            fragment = len(decode_page_content(page))
        except AuthorityRefused as exc:
            raise ValueError(exc.code) from None
        if fragment != self.raw_bytes:
            raise ValueError("REPAIR_DIAGNOSTIC_PAGE_LENGTH_CONFLICT")
        return self


class RepairDiagnosticSettledReceiptV1(_DiagnosticWireSeal):
    version: V1
    invocation_id: Id512
    reservation_id: Id512
    diagnostic_page_identity_digest: Hex64
    usage: RepairDiagnosticUsageV1

    @model_validator(mode="after")
    def usage_floor(self):
        if self.usage.actual.output_bytes < self.wire_output_bytes:
            raise ValueError("REPAIR_DIAGNOSTIC_USAGE_FLOOR_CONFLICT")
        return self


class RepairDiagnosticIssuedV1(_DiagnosticWireSeal):
    version: V1
    state: Literal["ISSUED"]
    invocation_id: Id512
    reservation_id: Id512
    diagnostic_page_identity_digest: Hex64


class RepairDiagnosticPreparedV1(Wire):
    version: V1
    state: Literal["PREPARED", "SETTLED_KNOWN"]
    invocation_id: Id512
    reservation: RepairDiagnosticReservationV1
    actual_args: RepairDiagnosticArgsV1
    args_digest: Hex32
    binding_digest: Hex32
    admitted_policy_digest: Hex64
    current_policy_digest: Hex64
    policy_binding_digest: Hex64
    source_digest: Hex64
    current_snapshot_digest: Hex64
    cycle_digest: Hex64
    diagnostic_page_identity_digest: Hex64
    settled_receipt: RepairDiagnosticSettledReceiptV1 | None

    @model_validator(mode="after")
    def state_receipt_pairing(self):
        if (self.state == "PREPARED") != (self.settled_receipt is None):
            raise ValueError("REPAIR_DIAGNOSTIC_PREPARED_RECEIPT_CONFLICT")
        return self


def strict_page_from_wire(payload):
    """Strict parse of the one canonical wire form; any other spelling refuses."""
    if type(payload) is not str:
        raise AuthorityRefused("REPAIR_DIAGNOSTIC_PAGE_NOT_CANONICAL")
    try:
        page = RepairDiagnosticPageV1.model_validate_json(payload)
    except ValidationError as exc:
        raise AuthorityRefused("REPAIR_DIAGNOSTIC_PAGE_INVALID") from exc
    if canonical_wire(page) != payload:
        raise AuthorityRefused("REPAIR_DIAGNOSTIC_PAGE_NOT_CANONICAL")
    return page


def _fragment_projection(body, offset, end, complete_text):
    """One candidate fragment: character-boundary UTF-8 or canonical base64."""
    if not complete_text:
        fragment = body[offset:end]
        return fragment, "base64", base64.b64encode(fragment).decode("ascii")
    while end > offset:
        try:
            return body[offset:end], "utf-8", body[offset:end].decode("utf-8")
        except UnicodeDecodeError:
            end -= 1  # Never split a character; the source is complete UTF-8.
    return body[offset:offset], "utf-8", ""


def project_page(body, *, args, bounds, max_page_bytes):
    """Serialize the exact allowed fragment of `body` into its canonical wire.

    Starts from min(limit, policy max_page_bytes, 1024) raw bytes and shrinks
    step by step until the serialized wire fits both the 2048-character and the
    reservation output_bytes limits; the wire itself is never truncated. An EOF
    offset yields an allowed empty page that still occupies one page slot with
    raw counted as 0.
    """
    if type(body) is not bytes:
        raise AuthorityRefused("REPAIR_DIAGNOSTIC_SOURCE_UNREADABLE")
    source_sha256 = hashlib.sha256(body).hexdigest()
    offset, size = args.offset, len(body)
    if offset > size:
        raise AuthorityRefused("REPAIR_DIAGNOSTIC_PAGE_OFFSET_OUT_OF_RANGE")
    try:
        body.decode("utf-8")
        complete_text = True
    except UnicodeDecodeError:
        complete_text = False
    if complete_text and offset:
        try:
            body[:offset].decode("utf-8")
        except UnicodeDecodeError as exc:
            raise AuthorityRefused("REPAIR_DIAGNOSTIC_PAGE_OFFSET_UNALIGNED") from exc
    budget = min(args.limit, max_page_bytes, MAX_PAGE_RAW_BYTES)
    while True:
        end = min(offset + budget, size)
        fragment, encoding, content = _fragment_projection(body, offset, end, complete_text)
        if len(fragment) == 0 and offset < size:
            # No complete character fits any non-EOF budget. An empty page here
            # would paginate forever, so the named refusal is required.
            raise AuthorityRefused("REPAIR_DIAGNOSTIC_PAGE_WIRE_LIMIT")
        page = RepairDiagnosticPageV1(version=1, evidence_id=args.evidence_id, stream=args.stream,
            offset=offset, next_offset=offset + len(fragment), more=offset + len(fragment) < size,
            capture_complete=True, source_sha256=source_sha256,
            page_sha256=hashlib.sha256(fragment).hexdigest(), encoding=encoding, content=content)
        wire = canonical_wire(page)
        if len(wire) <= WIRE_CHARACTER_LIMIT and len(wire.encode("utf-8")) <= bounds.output_bytes:
            return wire
        if len(fragment) == 0 or budget <= 0:
            # An EOF page still carries the metadata floor; below it there is
            # no legal page at all.
            raise AuthorityRefused("REPAIR_DIAGNOSTIC_PAGE_WIRE_LIMIT")
        snapped = end - offset
        budget = snapped - 1 if snapped < budget else budget - 1


class NativeRepairDiagnosticsService:
    """Strict transport and durable prepare owner for G01 C2.

    prepare (Task-2 slice) is dedupe-first over three short transactions with
    the original store.reserve strictly OUTSIDE every open transaction. issue
    (7.2) is one authority transaction ending in the PREPARED -> ISSUED CAS;
    validate_report/output_floor/seal (7.3) gate and close the original effect
    and usage settlements; recovery typing (7.4) lives in the resume and seal
    paths. Every private helper accepts the caller's existing connection and
    never opens its own transaction while a caller transaction is open.
    """

    def __init__(self, store, acceptance, repair_feedback, *, profile_provider=None):
        self.store, self.acceptance = store, acceptance
        self.repair_feedback = repair_feedback
        #: Core re-derives the live PermissionProfile.binding_hash itself (I2);
        #: a Host-declared profile value is never trusted.
        self.profile_provider = profile_provider

    def _page(self, body, args, bounds):
        policy = self.repair_feedback.current_policy
        if policy is None:
            raise AuthorityRefused("REPAIR_POLICY_CHANGED")
        return project_page(body, args=args, bounds=bounds,
                            max_page_bytes=policy.diagnostics.max_page_bytes)

    # -- Task 2: durable prepare (Design 7.1) ---------------------------------

    def receipt_only(self, run, holder, epoch, request, *, authority_epoch, migration=None):
        """Read an existing SETTLED_KNOWN receipt by invocation id, never create one.

        This operation opens only read-only SQLite connections, never creates the
        diagnostic table, never calls prepare/reserve/issue/settle/seal, and never
        attaches a legacy run. §7.4 identity, profile and freshness facts are
        re-checked from the existing row before the receipt is returned.
        """
        from .native_repair_feedback import NativeRepairFeedbackService, _read_connection
        req = RepairDiagnosticReceiptReadV1.model_validate(
            request.model_dump(mode="json") if isinstance(request, Wire) else request)
        if (req.run_id, req.holder, req.owner_epoch) != (run, holder, epoch):
            raise AuthorityRefused("DIAGNOSTIC_IDENTITY_CONFLICT")
        if migration is not None:
            NativeRepairFeedbackService._migration_read(migration, run)
        with _read_connection(self.store.path) as db:
            if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
                              ("native_repair_diagnostic_pages",)).fetchone():
                raise AuthorityRefused("DIAGNOSTIC_PREVIOUS_UNKNOWN")
            row = db.execute("SELECT * FROM native_repair_diagnostic_pages WHERE invocation_id=?",
                             (req.invocation_id,)).fetchone()
            if row is None or row["run_id"] != run:
                raise AuthorityRefused("DIAGNOSTIC_IDENTITY_CONFLICT")
            if row["state"] != "SETTLED_KNOWN" or not row["settled_receipt"]:
                raise AuthorityRefused("DIAGNOSTIC_SETTLEMENT_UNKNOWN")
            seed = json.loads(row["seed"])
            binding = self.acceptance._binding(db, run, holder, epoch)
            if type(authority_epoch) is not int or authority_epoch != binding["authority_revision"]:
                raise AuthorityRefused("AUTHORITY_STALE")
            if _json(seed.get("recorded_binding")) != _json(binding):
                raise AuthorityRefused("DIAGNOSTIC_RECORDED_BINDING_STALE")
            if seed.get("profile_binding_digest") is not None \
                    and seed["profile_binding_digest"] != self._profile_binding_digest():
                raise AuthorityRefused("DIAGNOSTIC_PROFILE_CHANGED")
            if seed.get("current_policy_digest") is not None:
                from .native_repair_policy import repair_policy_digest
                if seed["current_policy_digest"] != repair_policy_digest(self.repair_feedback.current_policy):
                    raise AuthorityRefused("REPAIR_POLICY_CHANGED")
            fact = self.repair_feedback.inspect_tx(db, run, holder, epoch, row["evidence_id"],
                                                   authority_epoch=authority_epoch, migration_checked=True)
            self._source_and_snapshot_tx(db, run, fact, seed, recovery=True)
            receipt = RepairDiagnosticSettledReceiptV1.model_validate_json(row["settled_receipt"])
            if receipt.invocation_id != req.invocation_id:
                raise AuthorityRefused("DIAGNOSTIC_IDENTITY_CONFLICT")
            return self._settled_known_response(db, run, holder, epoch, binding, row, seed)

    def prepare(self, run, holder, epoch, request, *, authority_epoch):
        """Dedupe-first durable prepare -> RepairDiagnosticPreparedV1.

        Transaction 1 seeds or resumes the original identity (Design 7.1.1-4);
        the ORIGINAL store.reserve (original key/bounds/expiry) runs with no
        open transaction (7.1.5); transaction 3 binds the original reservation
        and CASes PREPARING -> PREPARED (7.1.6). SETTLED_KNOWN rows re-verify
        and return their sealed receipt with zero new charges (7.1.2).
        """
        payload = request.model_dump(mode="json") if isinstance(request, Wire) else request
        req = RepairDiagnosticPrepareV1.model_validate(payload)
        if (req.run_id, req.holder, req.owner_epoch) != (run, holder, epoch):
            raise AuthorityRefused("DIAGNOSTIC_IDENTITY_CONFLICT")
        canonical_args = req.actual_args.model_dump(mode="json")
        args_digest = hashlib.sha256(_canonical(canonical_args).encode()).hexdigest()[:32]
        from .settlement_seam import expected_binding_digest
        binding_digest = expected_binding_digest("read_repair_diagnostic", args_digest)
        with self.store._tx() as db:
            outcome = self._seed_tx(db, run, holder, epoch, req, canonical_args,
                                    args_digest, binding_digest, authority_epoch=authority_epoch)
        if outcome[0] == "return":
            return outcome[1]
        if outcome[0] == "refused":
            # Raised only after the seed transaction committed the I4 CAS.
            raise AuthorityRefused("DIAGNOSTIC_REFUSED_NOT_STARTED", outcome[1])
        seed = outcome[1]
        # Design 7.1.5: the original reserve, outside every open transaction.
        try:
            reservation = self.store.reserve(run_id=run, holder=holder, epoch=epoch,
                idempotency_key=seed["idempotency_key"], action_class="tool_call",
                bounds=seed["requested_bounds"], expires_at=seed["reservation_expires_at"])
        except AuthorityRefused as refused:
            # Design 7.1.6: a DEFINITIVE refusal with no reservation under the
            # original key closes the dead hold; an uncertain ACK loss keeps it.
            self._record_dead_reserve_tx(run, seed, refused.code)
            raise
        self._require_original_reservation(seed, reservation)
        with self.store._tx() as db:
            return self._bind_original_reservation_tx(db, run, holder, epoch, seed, reservation)

    def _record_dead_reserve_tx(self, run, seed, code):
        """Design 7.1.6: record a definitive reserve refusal. Core proves there
        is no reservation under the ORIGINAL key and CASes the PREPARING row to
        REFUSED_NOT_STARTED with the refusal code; any reservation present means
        an uncertain acknowledgement loss and the hold stays."""
        with self.store._tx() as db:
            existing = db.execute("SELECT 1 FROM reservations WHERE run_id=? AND idem=?",
                                  (run, seed["idempotency_key"])).fetchone()
            if existing is not None:
                return
            db.execute("UPDATE native_repair_diagnostic_pages SET state='REFUSED_NOT_STARTED',stop_reason=? "
                       "WHERE invocation_id=? AND state='PREPARING' AND reservation_id IS NULL",
                       (code, seed["invocation_id"]))

    @staticmethod
    def _require_original_reservation(seed, reservation):
        """The reserve receipt must be the one original reservation, byte-exact."""
        original_bounds = BudgetBounds.model_validate(seed["requested_bounds"]).model_dump()
        expected = dict(reservation_id=reservation["reservation_id"], run_id=seed["run_id"],
            idempotency_key=seed["idempotency_key"], action_class="tool_call",
            bounds=original_bounds, expires_at=seed["reservation_expires_at"],
            parent_reservation_id=None, child_session_id=None)
        if _json(reservation) != _json(expected):
            raise AuthorityRefused("DIAGNOSTIC_RESERVATION_CONFLICT")

    def _seed_tx(self, db, run, holder, epoch, req, canonical_args, args_digest, binding_digest,
                 *, authority_epoch):
        db.execute(_PAGES_DDL)
        db.execute(_RUN_INDEX_DDL)
        binding = self.acceptance._binding(db, run, holder, epoch)
        if type(authority_epoch) is not int or authority_epoch != binding["authority_revision"]:
            raise AuthorityRefused("AUTHORITY_STALE")
        row = db.execute("SELECT * FROM native_repair_diagnostic_pages WHERE invocation_id=?",
                         (req.invocation_id,)).fetchone()
        if row is not None:
            return self._resume_tx(db, run, holder, epoch, binding, row, req,
                                   canonical_args, args_digest, binding_digest)
        return self._fresh_tx(db, run, holder, epoch, binding, req, canonical_args,
                              args_digest, binding_digest)

    # -- fresh identity (Design 7.1.1 and 7.1.4) ------------------------------

    def _fresh_tx(self, db, run, holder, epoch, binding, req, canonical_args, args_digest, binding_digest):
        from .native_repair_policy import NativeRepairPolicy, repair_policy_digest
        policy_row = db.execute("SELECT * FROM native_repair_run_policies WHERE run_id=?", (run,)).fetchone()
        if policy_row is None:
            raise AuthorityRefused("REPAIR_POLICY_IDENTITY_UNKNOWN")
        try:
            policy = NativeRepairPolicy.model_validate_json(policy_row["policy"])
        except (ValidationError, ValueError, TypeError):
            raise AuthorityRefused("REPAIR_RECORD_INVALID") from None
        admitted_policy_digest = policy_row["admitted_policy_digest"]
        current_policy_digest = repair_policy_digest(self.repair_feedback.current_policy)
        if current_policy_digest != admitted_policy_digest:
            raise AuthorityRefused("REPAIR_POLICY_CHANGED")
        # The C1 strict fact projection over the SAME connection (7.1.1).
        fact = self.repair_feedback.inspect_tx(db, run, holder, epoch, req.actual_args.evidence_id,
                                               authority_epoch=binding["authority_revision"],
                                               migration_checked=True)
        if fact["freshness"] != "CURRENT" or fact["finality"] != "FINAL_KNOWN":
            raise AuthorityRefused("DIAGNOSTIC_EVIDENCE_NOT_CURRENT", str(fact["reason"]))
        if fact["evidence"]["satisfied"] is not False:
            raise AuthorityRefused("DIAGNOSTIC_NOT_A_FAILURE")
        cycle_digest, receipt = self._cycle_tx(db, run, binding, fact)
        self._pending_block_tx(db, run, invocation_id=req.invocation_id, reservation_id=None)
        # Design 7.1.3 evidence/cycle fence: any same-run ISSUED/UNKNOWN row
        # conservatively blocks a fresh automatic cycle; no fence-clearing exists.
        fence = db.execute("SELECT state FROM native_repair_diagnostic_pages WHERE run_id=? AND invocation_id<>?",
                           (run, req.invocation_id)).fetchall()
        if any(row["state"] in ("ISSUED", "UNKNOWN") for row in fence):
            raise AuthorityRefused("DIAGNOSTIC_PREVIOUS_UNKNOWN")
        profile_binding_digest = self._profile_binding_digest()
        policy_binding_digest = hashlib.sha256(_canonical(dict(
            admitted_policy_digest=admitted_policy_digest,
            current_policy_digest=current_policy_digest, binding=binding)).encode()).hexdigest()
        sources = self.repair_feedback._raw_sources(db, run, fact["evidence"])
        selected = next((source for source in sources if source.get("stream") == req.actual_args.stream), None)
        if selected is None:
            raise AuthorityRefused("REPAIR_DIAGNOSTIC_SOURCE_UNREADABLE")
        _, body = self.acceptance._artifact(db, run, selected["artifact_id"], binding, require_complete=False)
        source_digest = hashlib.sha256(_canonical(dict(
            sources=[{key: source.get(key) for key in ("artifact_id", "stream", "sha256", "size_bytes",
                                                       "capture_complete")} for source in sources],
            selected_artifact_id=selected["artifact_id"])).encode()).hexdigest()
        current_snapshot_digest = hashlib.sha256(_canonical(dict(
            snapshot=fact["demand"]["snapshot"],
            mutation_frontier=fact["demand"]["mutation_frontier"])).encode()).hexdigest()
        wire = self._page(body, req.actual_args, req.bounds)
        page = strict_page_from_wire(wire)
        raw_bytes = page.next_offset - page.offset
        self._quota_tx(db, run, fact["evidence"]["evidence_id"], raw_bytes=raw_bytes, policy=policy)
        expires_at = self._original_expiry(db, binding, fact["demand"], req)
        seed = dict(
            version=1, task_id=binding["task_id"], run_id=run, workspace_id=binding["workspace_id"],
            recorded_binding=binding, invocation_id=req.invocation_id,
            idempotency_key="tool:" + req.invocation_id,
            actual_args=canonical_args, args_digest=args_digest, binding_digest=binding_digest,
            requested_bounds=req.bounds.model_dump(), requested_expires_at=req.expires_at,
            reservation_expires_at=expires_at,
            admitted_policy_digest=admitted_policy_digest, current_policy_digest=current_policy_digest,
            policy_binding_digest=policy_binding_digest, profile_binding_digest=profile_binding_digest,
            evidence_id=fact["evidence"]["evidence_id"], demand_id=fact["demand"]["demand_id"],
            check_id=fact["demand"]["check"]["check_id"],
            check_invocation_id=fact["evidence"]["invocation_id"],
            check_reservation_id=fact["evidence"]["reservation_id"],
            cycle_digest=cycle_digest,
            demands_receipt=dict(idem=receipt["idem"], digest=receipt["digest"]),
            source_digest=source_digest, current_snapshot_digest=current_snapshot_digest,
            sources=[{key: source.get(key) for key in ("artifact_id", "stream", "sha256", "size_bytes",
                                                        "capture_complete", "source_invocation_id",
                                                        "reservation_id")} for source in sources],
            selected_stream=dict(artifact_id=selected["artifact_id"], stream=selected["stream"],
                                 sha256=selected["sha256"], size_bytes=selected["size_bytes"]),
            max_page_bytes=policy.diagnostics.max_page_bytes)
        seed_digest = hashlib.sha256(_json(seed).encode()).hexdigest()
        db.execute("INSERT INTO native_repair_diagnostic_pages(invocation_id,run_id,evidence_id,cycle_digest,"
                   "seed,seed_digest,state,public_page,wire_output_bytes,wire_output_digest,raw_bytes) "
                   "VALUES(?,?,?,?,?,?, 'PREPARING',?,?,?,?)",
                   (req.invocation_id, run, seed["evidence_id"], cycle_digest, _json(seed), seed_digest,
                    wire, len(wire.encode("utf-8")), hashlib.sha256(wire.encode("utf-8")).hexdigest(), raw_bytes))
        return "reserve", seed

    def _original_expiry(self, db, binding, demand, req):
        """The one original expiry: min(now+max(wall,1)+30s, demand, owner, requested)."""
        candidates = [self.store.clock() + timedelta(seconds=max(req.bounds.wall_seconds, 1) + 30),
                      _expiry(demand["expires_at"])]
        owner = db.execute("SELECT * FROM owners WHERE task_id=?", (binding["task_id"],)).fetchone()
        if owner is not None:
            candidates.append(_expiry(owner["expires_at"]))
        if req.expires_at is not None:
            candidates.append(_expiry(req.expires_at))
        return min(candidates).strftime("%Y-%m-%dT%H:%M:%SZ")

    def _profile_binding_digest(self):
        """I2: Core re-derives the live PermissionProfile.binding_hash itself."""
        if self.profile_provider is None:
            raise AuthorityRefused("REPAIR_PROFILE_UNPROVEN")
        return self.profile_provider()

    # -- latest cycle (Design 6) ----------------------------------------------

    def _cycle_tx(self, db, run, binding, fact):
        """The unique original demands receipt containing the evidence's demand.

        The receipt and every durable demand row must agree strictly; the newest
        batch by append-only rowid wins (an unfinished newer batch already
        supersedes the old failure); the target check needs its unique latest
        event equal to the original evidence with satisfied=False; and every
        check of the original batch must be complete with C1 FINAL_KNOWN. The
        cycle digest binds run, operation, idem, receipt digest and the ordered
        demand ids.
        """
        demand_id = fact["demand"]["demand_id"]
        rows = db.execute("SELECT rowid AS batch_rowid,* FROM native_receipts "
                          "WHERE run_id=? AND operation='demands' ORDER BY rowid", (run,)).fetchall()
        containing = [row for row in rows
                      if any(demand.get("demand_id") == demand_id
                             for demand in json.loads(row["result"]).get("demands", []))]
        if len(containing) != 1:
            raise AuthorityRefused("DIAGNOSTIC_CYCLE_UNPROVEN", "demands membership is not unique")
        receipt = containing[0]
        latest = db.execute("SELECT rowid AS batch_rowid FROM native_receipts "
                            "WHERE run_id=? AND operation='demands' ORDER BY rowid DESC LIMIT 1", (run,)).fetchone()
        if latest is None or latest["batch_rowid"] != receipt["batch_rowid"]:
            raise AuthorityRefused("DIAGNOSTIC_CYCLE_SUPERSEDED", "a newer demands batch exists")
        demands = json.loads(receipt["result"]).get("demands", [])
        for demand in demands:
            demand_row = db.execute("SELECT * FROM native_demands WHERE id=? AND run_id=?",
                                    (demand.get("demand_id"), run)).fetchone()
            if demand_row is None or _json(json.loads(demand_row["payload"])) != _json(demand):
                raise AuthorityRefused("DIAGNOSTIC_CYCLE_UNPROVEN", "receipt/demand disagreement")
        # The unique latest check event for the original evidence (Design 6):
        # missing or ambiguous event rows refuse, never a guessed latest.
        events = db.execute("SELECT * FROM native_obligation_events WHERE run_id=? AND kind='check' AND reference=? "
                            "ORDER BY sequence", (run, fact["evidence"]["evidence_id"])).fetchall()
        if len(events) != 1:
            raise AuthorityRefused("DIAGNOSTIC_CYCLE_UNPROVEN", "check event is missing or ambiguous")
        payload = json.loads(events[-1]["payload"])
        if _json(payload) != _json(fact["evidence"]) or payload.get("satisfied") is not False:
            raise AuthorityRefused("DIAGNOSTIC_CYCLE_UNPROVEN", "check event disagrees with the original evidence")
        for demand in demands:
            check_row = db.execute("SELECT id FROM native_checks WHERE demand_id=? AND run_id=?",
                                   (demand["demand_id"], run)).fetchone()
            if check_row is None:
                raise AuthorityRefused("DIAGNOSTIC_CYCLE_INCOMPLETE", "a batch check has no evidence")
            sibling = self.repair_feedback.inspect_tx(db, run, binding["holder"], binding["owner_epoch"],
                                                      check_row["id"], authority_epoch=binding["authority_revision"],
                                                      migration_checked=True)
            if sibling["finality"] != "FINAL_KNOWN" or sibling["freshness"] != "CURRENT":
                raise AuthorityRefused("DIAGNOSTIC_CYCLE_INCOMPLETE", "a batch check is not FINAL_KNOWN")
        cycle_digest = hashlib.sha256(_json([run, "demands", receipt["idem"], receipt["digest"],
                                             [demand["demand_id"] for demand in demands]]).encode()).hexdigest()
        return cycle_digest, receipt

    # -- I3 pending predicate (Design 6, outcome semantics) -------------------

    def _pending_block_tx(self, db, run, *, invocation_id, reservation_id):
        """I3: outcome semantics on the caller's connection, never
        ready_to_finish(). Across the whole run, any reservation with an unknown
        outcome, any started-and-unsettled reservation, any generic PENDING or
        UNKNOWN completion and any unclosed effect blocks a new page; only the
        current C2 invocation/reservation under verification is excluded."""
        for row in db.execute("SELECT * FROM reservations WHERE run_id=?", (run,)).fetchall():
            if reservation_id is not None and row["reservation_id"] == reservation_id:
                continue  # the current C2 invocation/reservation itself
            if row["settlement"] is None:
                if row["started"]:
                    raise AuthorityRefused("DIAGNOSTIC_RUN_PENDING", "started reservation without an outcome")
                continue  # an ordinary un-started hold is not an outcome debt
            settlement = json.loads(row["settlement"])
            if settlement.get("outcome_certainty") != "known":
                raise AuthorityRefused("DIAGNOSTIC_RUN_PENDING", "unknown usage outcome blocks a new page")
            if settlement.get("released") is True:
                continue  # a Core-proven zero release; I4 owns the reason names
            actual = settlement.get("actual")
            dimensions = ("requests", "tool_calls", "tokens", "output_bytes", "wall_seconds")
            if (not isinstance(actual, dict) or set(actual) != set(dimensions)
                    or any(type(actual[key]) is not int or actual[key] < 0 for key in dimensions)
                    or type(settlement.get("measured_wall_seconds")) is not int
                    or not isinstance(settlement.get("usage_source"), dict)
                    or settlement["usage_source"].get("wall_seconds") != "core_interval"):
                raise AuthorityRefused("DIAGNOSTIC_RUN_PENDING", "malformed execution measurement facts")
        if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='effect_bindings'").fetchone():
            unclosed = db.execute("SELECT invocation_id FROM effect_bindings WHERE run_id=? AND settled=0",
                                  (run,)).fetchall()
            if any(row["invocation_id"] != invocation_id for row in unclosed):
                raise AuthorityRefused("DIAGNOSTIC_RUN_PENDING", "unclosed effect")
        if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='native_generic_intents'").fetchone():
            pending = db.execute("SELECT invocation_id FROM native_generic_intents WHERE run_id=? AND phase='PENDING'",
                                 (run,)).fetchall()
            if any(row["invocation_id"] != invocation_id for row in pending):
                raise AuthorityRefused("DIAGNOSTIC_RUN_PENDING", "generic completion pending")
        if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='native_completion_finality'").fetchone():
            unknown = db.execute("SELECT invocation_id FROM native_completion_finality WHERE run_id=? "
                                 "AND state='UNKNOWN'", (run,)).fetchall()
            if any(row["invocation_id"] != invocation_id for row in unknown):
                raise AuthorityRefused("DIAGNOSTIC_RUN_PENDING", "generic completion unknown")

    # -- I4 reconciliation (Design 7.1.7) --------------------------------------

    def _reconcile_no_dispatch_tx(self, db, run, binding, row, seed):
        """I4: idempotent no-dispatch reconciliation. A certain Core permission
        refusal (READ deny, ASK deny, ASK expiry — exact binding, started=0, a
        known Core release reason, zero actual, settled effect) closes the hold:
        CAS PREPARING/PREPARED -> REFUSED_NOT_STARTED. An unprovable ACK loss
        keeps the hold; nothing else changes. Returns the release reason when
        the CAS landed (the caller refuses after its transaction commits)."""
        if row["state"] not in ("PREPARING", "PREPARED") or row["reservation_id"] is None:
            return
        reservation = db.execute("SELECT * FROM reservations WHERE reservation_id=? AND run_id=?",
                                 (row["reservation_id"], run)).fetchone()
        if reservation is None or reservation["settlement"] is None or reservation["started"]:
            return
        settlement = json.loads(reservation["settlement"])
        if (settlement.get("outcome_certainty") != "known" or settlement.get("released") is not True
                or settlement.get("reason") not in NO_DISPATCH_RELEASE_REASONS
                or any((settlement.get("actual") or {}).values())):
            return  # not a provable certain no-dispatch: keep the hold
        effect = db.execute("SELECT * FROM effect_bindings WHERE invocation_id=? AND run_id=?",
                            (seed["invocation_id"], run)).fetchone()
        if effect is None or not effect["settled"] or effect["reservation_id"] != row["reservation_id"]:
            return
        approval = db.execute("SELECT * FROM exact_approvals WHERE invocation_id=? AND run_id=?",
                              (seed["invocation_id"], run)).fetchone()
        if approval is not None:
            action = json.loads(approval["action"])
            if (action.get("args_digest") != seed["args_digest"]
                    or action.get("binding_digest") != seed["binding_digest"]
                    or action.get("reservation_id") != row["reservation_id"]):
                raise AuthorityRefused("DIAGNOSTIC_RECONCILIATION_CONFLICT")
        changed = db.execute("UPDATE native_repair_diagnostic_pages SET state='REFUSED_NOT_STARTED',stop_reason=? "
                             "WHERE invocation_id=? AND state IN ('PREPARING','PREPARED') AND reservation_id=?",
                             (settlement["reason"], row["invocation_id"], row["reservation_id"])).rowcount
        if changed != 1:
            raise AuthorityRefused("DIAGNOSTIC_RECONCILIATION_CONFLICT")
        return settlement["reason"]

    # -- resume of an existing identity (Design 7.1.2/3/5/6/7) -----------------

    def _resume_tx(self, db, run, holder, epoch, binding, row, req, canonical_args, args_digest, binding_digest):
        if row["run_id"] != run:
            # Cross-run same id: refuse without leaking any original page fact.
            raise AuthorityRefused("DIAGNOSTIC_IDENTITY_CONFLICT")
        seed = json.loads(row["seed"])
        if _json(seed.get("actual_args")) != _json(canonical_args) \
                or _json(seed.get("requested_bounds")) != _json(req.bounds.model_dump()) \
                or seed.get("requested_expires_at") != req.expires_at \
                or seed.get("idempotency_key") != "tool:" + req.invocation_id \
                or seed.get("binding_digest") != binding_digest:
            raise AuthorityRefused("DIAGNOSTIC_IDENTITY_CONFLICT")
        if seed.get("current_policy_digest") is not None:
            from .native_repair_policy import repair_policy_digest
            if seed["current_policy_digest"] != repair_policy_digest(self.repair_feedback.current_policy):
                raise AuthorityRefused("REPAIR_POLICY_CHANGED")
        if _json(seed.get("recorded_binding")) != _json(binding):
            raise AuthorityRefused("DIAGNOSTIC_RECORDED_BINDING_STALE")
        # I4 reconciliation first: a certain Core no-dispatch release closes the
        # hold even when the live profile has since moved (Design 7.1.7).
        reconciled = self._reconcile_no_dispatch_tx(db, run, binding, row, seed)
        row = db.execute("SELECT * FROM native_repair_diagnostic_pages WHERE invocation_id=?",
                         (req.invocation_id,)).fetchone()
        if reconciled is not None or row["state"] == "REFUSED_NOT_STARTED":
            # The caller refuses only after this transaction commits the CAS.
            return "refused", row["stop_reason"] or reconciled or ""
        if seed.get("profile_binding_digest") is not None:
            if seed["profile_binding_digest"] != self._profile_binding_digest():
                raise AuthorityRefused("DIAGNOSTIC_PROFILE_CHANGED")
        if row["state"] == "UNKNOWN":
            # Design 7.4 row 6: a recorded unknown (usage or report) never
            # seals and never returns wire.
            raise AuthorityRefused("DIAGNOSTIC_SETTLEMENT_UNKNOWN")
        if row["state"] == "ISSUED":
            # Design 7.4 rows 1/3/6 on the same id: the settlement chain decides
            # between the named settlement-unknown fence, the freshness stop and
            # the recovery seal of the SAME receipt (7.3.4).
            self._require_double_known_tx(db, run, row)
            self._recovery_freshness_tx(db, run, binding, row, seed)
            self._seal_tx(db, run, row)
            row = db.execute("SELECT * FROM native_repair_diagnostic_pages WHERE invocation_id=?",
                             (req.invocation_id,)).fetchone()
            return "return", self._settled_known_response(db, run, holder, epoch, binding, row, seed)
        if row["state"] == "SETTLED_KNOWN":
            self._recovery_freshness_tx(db, run, binding, row, seed)
            return "return", self._settled_known_response(db, run, holder, epoch, binding, row, seed)
        if row["state"] == "PREPARED":
            # Only an un-started, un-settled original reservation may continue.
            reservation = self.store._bound_reservation(db, row["reservation_id"], run)
            if reservation["started"] or reservation["settlement"]:
                raise AuthorityRefused("DIAGNOSTIC_PREVIOUS_UNKNOWN")
            self._resume_fact_tx(db, run, holder, epoch, binding, row)
            self._pending_block_tx(db, run, invocation_id=req.invocation_id, reservation_id=row["reservation_id"])
            return "return", self._prepared_response(row, seed, reservation)
        # PREPARING without a bound reservation: resume with the original seed,
        # the original key and the original expiry; never a recovery key.
        fact = self._resume_fact_tx(db, run, holder, epoch, binding, row)
        self._pending_block_tx(db, run, invocation_id=req.invocation_id, reservation_id=row["reservation_id"])
        self._cycle_tx(db, run, binding, fact)
        return "reserve", seed

    def _resume_fact_tx(self, db, run, holder, epoch, binding, row):
        """The C1 fact must still be the same CURRENT FINAL_KNOWN failure."""
        fact = self.repair_feedback.inspect_tx(db, run, holder, epoch, row["evidence_id"],
                                               authority_epoch=binding["authority_revision"],
                                               migration_checked=True)
        if fact["evidence"]["evidence_id"] != row["evidence_id"]:
            raise AuthorityRefused("DIAGNOSTIC_IDENTITY_CONFLICT")
        if fact["freshness"] != "CURRENT" or fact["finality"] != "FINAL_KNOWN":
            raise AuthorityRefused("DIAGNOSTIC_EVIDENCE_NOT_CURRENT", str(fact["reason"]))
        if fact["evidence"]["satisfied"] is not False:
            raise AuthorityRefused("DIAGNOSTIC_NOT_A_FAILURE")
        return fact

    def _settled_known_response(self, db, run, holder, epoch, binding, row, seed):
        receipt = RepairDiagnosticSettledReceiptV1.model_validate_json(row["settled_receipt"])
        return RepairDiagnosticPreparedV1(version=1, state="SETTLED_KNOWN",
            invocation_id=row["invocation_id"],
            reservation=self._reservation_receipt(self.store._bound_reservation(db, row["reservation_id"], run)),
            actual_args=RepairDiagnosticArgsV1.model_validate(seed["actual_args"]),
            args_digest=seed["args_digest"], binding_digest=seed["binding_digest"],
            admitted_policy_digest=seed["admitted_policy_digest"],
            current_policy_digest=seed["current_policy_digest"],
            policy_binding_digest=seed["policy_binding_digest"], source_digest=seed["source_digest"],
            current_snapshot_digest=seed["current_snapshot_digest"], cycle_digest=row["cycle_digest"],
            diagnostic_page_identity_digest=row["page_identity_digest"],
            settled_receipt=receipt).model_dump(mode="json")

    @staticmethod
    def _reservation_receipt(row):
        content = json.loads(row["content"])
        return dict(reservation_id=row["reservation_id"], run_id=row["run_id"], idempotency_key=row["idem"],
                    action_class=content["action_class"], bounds=content["bounds"],
                    expires_at=content["expires_at"], parent_reservation_id=content["parent_reservation_id"],
                    child_session_id=content["child_session_id"])

    def _prepared_response(self, row, seed, reservation_row):
        return RepairDiagnosticPreparedV1(version=1, state="PREPARED",
            invocation_id=row["invocation_id"], reservation=self._reservation_receipt(reservation_row),
            actual_args=RepairDiagnosticArgsV1.model_validate(seed["actual_args"]),
            args_digest=seed["args_digest"], binding_digest=seed["binding_digest"],
            admitted_policy_digest=seed["admitted_policy_digest"],
            current_policy_digest=seed["current_policy_digest"],
            policy_binding_digest=seed["policy_binding_digest"], source_digest=seed["source_digest"],
            current_snapshot_digest=seed["current_snapshot_digest"], cycle_digest=row["cycle_digest"],
            diagnostic_page_identity_digest=row["page_identity_digest"],
            settled_receipt=None).model_dump(mode="json")

    def _bind_original_reservation_tx(self, db, run, holder, epoch, seed, reservation):
        """Design 7.1.6: re-verify identity/owner, bind the SAME reservation, CAS."""
        binding = self.acceptance._binding(db, run, holder, epoch)
        row = db.execute("SELECT * FROM native_repair_diagnostic_pages WHERE invocation_id=?",
                         (seed["invocation_id"],)).fetchone()
        if row is None or row["state"] != "PREPARING" or row["reservation_id"] is not None:
            raise AuthorityRefused("DIAGNOSTIC_IDENTITY_CONFLICT")
        by_key = db.execute("SELECT * FROM reservations WHERE run_id=? AND idem=?",
                            (run, seed["idempotency_key"])).fetchone()
        if by_key is None or by_key["reservation_id"] != reservation["reservation_id"]:
            raise AuthorityRefused("DIAGNOSTIC_RESERVATION_CONFLICT")
        if by_key["owner_epoch"] != epoch:
            raise AuthorityRefused("RESERVATION_OWNER_STALE")
        if by_key["started"] or by_key["settlement"]:
            raise AuthorityRefused("DIAGNOSTIC_PREVIOUS_UNKNOWN")
        expected_content = dict(bounds=BudgetBounds.model_validate(seed["requested_bounds"]).model_dump(),
            action_class="tool_call", expires_at=seed["reservation_expires_at"],
            parent_reservation_id=None, child_session_id=None)
        if _json(json.loads(by_key["content"])) != _json(expected_content):
            raise AuthorityRefused("DIAGNOSTIC_RESERVATION_CONFLICT")
        page_identity = hashlib.sha256(_json(dict(seed, reservation_id=reservation["reservation_id"])).encode()).hexdigest()
        changed = db.execute("UPDATE native_repair_diagnostic_pages SET state='PREPARED',reservation_id=?,"
                             "page_identity_digest=? WHERE invocation_id=? AND state='PREPARING' "
                             "AND reservation_id IS NULL",
                             (reservation["reservation_id"], page_identity, seed["invocation_id"])).rowcount
        if changed != 1:
            raise AuthorityRefused("DIAGNOSTIC_IDENTITY_CONFLICT")
        row = db.execute("SELECT * FROM native_repair_diagnostic_pages WHERE invocation_id=?",
                         (seed["invocation_id"],)).fetchone()
        return self._prepared_response(row, seed, by_key)

    # -- quota (Design 5 counts) ----------------------------------------------

    def _quota_tx(self, db, run, evidence_id, *, raw_bytes, policy):
        """Design 5 counts, taken inside the inserting transaction. PREPARING/
        PREPARED rows hold; ISSUED/UNKNOWN/SETTLED_KNOWN occupy permanently;
        only REFUSED_NOT_STARTED rows with their proven Core no-dispatch release
        never count. Two streams share the evidence budget; the smaller policy
        value wins; raw quota counts public fragment bytes only."""
        page_limit = min(policy.diagnostics.max_pages_per_evidence, 8)
        evidence_limit = min(policy.diagnostics.max_bytes_per_evidence, 8192)
        run_limit = min(policy.diagnostics.max_bytes_per_run, 32768)

        def _occupied(where, args):
            rows = db.execute("SELECT state,raw_bytes FROM native_repair_diagnostic_pages WHERE " + where,
                              args).fetchall()
            return (sum(1 for row in rows if row["state"] != "REFUSED_NOT_STARTED"),
                    sum(row["raw_bytes"] for row in rows if row["state"] != "REFUSED_NOT_STARTED"))

        pages, evidence_raw = _occupied("run_id=? AND evidence_id=?", (run, evidence_id))
        if pages + 1 > page_limit:
            raise AuthorityRefused("DIAGNOSTIC_QUOTA_EXHAUSTED", "evidence page count")
        if evidence_raw + raw_bytes > evidence_limit:
            raise AuthorityRefused("DIAGNOSTIC_QUOTA_EXHAUSTED", "evidence raw bytes")
        _, run_raw = _occupied("run_id=?", (run,))
        if run_raw + raw_bytes > run_limit:
            raise AuthorityRefused("DIAGNOSTIC_QUOTA_EXHAUSTED", "run raw bytes")

    # -- Task 2: the precise admission fact (Design 7.2) ----------------------

    def admission(self, run, holder, epoch, action, descriptor):
        """The repair_diagnostic admission: Core-registered output identity,
        requires_exact_approval=False, process_plan=None. No generic
        CoreResourceAdmission fallback ever runs for this tool."""
        with self.store._tx() as db:
            db.execute(_PAGES_DDL)
            self.acceptance._binding(db, run, holder, epoch)
            row = db.execute("SELECT * FROM native_repair_diagnostic_pages WHERE invocation_id=? AND run_id=?",
                             (action["invocation_id"], run)).fetchone()
        if row is None or row["state"] != "PREPARED" or row["page_identity_digest"] is None:
            raise AuthorityRefused("REPAIR_DIAGNOSTIC_NOT_PREPARED")
        seed = json.loads(row["seed"])
        # I2 has NO re-check here by design: the frozen five-path list is
        # prepare, issue, known settlement, seal and receipt-only retrieval. A
        # profile changed after prepare must land in the ORIGINAL permission
        # deny path (denied_effect -> CORE_PERMISSION_REFUSED_DISPATCH), which
        # the Design 7.1.7 reconciliation then closes; a scope refusal recorded
        # here could never reconcile and would hold public quota forever.
        if (action.get("action") != "read_repair_diagnostic" or action.get("effect_class") != "PURE_READ"
                or action.get("args_digest") != seed["args_digest"]
                or action.get("binding_digest") != seed["binding_digest"]
                or action.get("reservation_id") != row["reservation_id"]):
            raise AuthorityRefused("DIAGNOSTIC_IDENTITY_CONFLICT")
        selected = seed["selected_stream"]
        resources = [dict(mode="core_registered_diagnostic_output", invocation_id=seed["invocation_id"],
                          stream=selected["stream"], artifact_id=selected["artifact_id"],
                          source_sha256=selected["sha256"], size_bytes=selected["size_bytes"],
                          diagnostic_page_identity_digest=row["page_identity_digest"],
                          wire_output_digest=row["wire_output_digest"])]
        fact = dict(version=1, invocation_id=seed["invocation_id"], evidence_id=row["evidence_id"],
                    cycle_digest=row["cycle_digest"],
                    diagnostic_page_identity_digest=row["page_identity_digest"])
        return dict(resources=resources, requires_exact_approval=False, process_plan=None,
                    repair_diagnostic=fact)

    # -- Task 3: the shared current-facts gate (Design 7.2/7.3) ----------------

    def _current_fact_tx(self, db, run, holder, epoch, row, seed):
        """The shared current-facts gate for issue, the report settlement and
        the usage settlement: owner/authority binding, policy, the I2 profile
        pin, the C1 CURRENT FINAL_KNOWN failure, and the original source and
        snapshot identity recomputed against the seed."""
        binding = self.acceptance._binding(db, run, holder, epoch)
        if _json(seed.get("recorded_binding")) != _json(binding):
            raise AuthorityRefused("DIAGNOSTIC_RECORDED_BINDING_STALE")
        if seed.get("current_policy_digest") is not None:
            from .native_repair_policy import repair_policy_digest
            if seed["current_policy_digest"] != repair_policy_digest(self.repair_feedback.current_policy):
                raise AuthorityRefused("REPAIR_POLICY_CHANGED")
        if seed.get("profile_binding_digest") is not None:
            if seed["profile_binding_digest"] != self._profile_binding_digest():
                raise AuthorityRefused("DIAGNOSTIC_PROFILE_CHANGED")
        fact = self.repair_feedback.inspect_tx(db, run, holder, epoch, row["evidence_id"],
                                               authority_epoch=binding["authority_revision"],
                                               migration_checked=True)
        if fact["evidence"]["evidence_id"] != row["evidence_id"]:
            raise AuthorityRefused("DIAGNOSTIC_IDENTITY_CONFLICT")
        if fact["freshness"] != "CURRENT" or fact["finality"] != "FINAL_KNOWN":
            raise AuthorityRefused("DIAGNOSTIC_EVIDENCE_NOT_CURRENT", str(fact["reason"]))
        if fact["evidence"]["satisfied"] is not False:
            raise AuthorityRefused("DIAGNOSTIC_NOT_A_FAILURE")
        self._source_and_snapshot_tx(db, run, fact, seed)
        return binding, fact

    def _source_and_snapshot_tx(self, db, run, fact, seed, *, recovery=False):
        """The original source identity and the demand snapshot/frontier digest
        recomputed against the seed. In recovery typing a source change stays a
        source-identity conflict while a moved snapshot becomes the named
        DIAGNOSTIC_RECOVERY_STALE stop."""
        try:
            sources = self.repair_feedback._raw_sources(db, run, fact["evidence"])
        except AuthorityRefused as exc:
            if recovery:
                raise AuthorityRefused("DIAGNOSTIC_IDENTITY_CONFLICT", exc.code) from None
            raise
        source_digest = hashlib.sha256(_canonical(dict(
            sources=[{key: source.get(key) for key in ("artifact_id", "stream", "sha256", "size_bytes",
                                                       "capture_complete")} for source in sources],
            selected_artifact_id=seed["selected_stream"]["artifact_id"])).encode()).hexdigest()
        if source_digest != seed["source_digest"]:
            raise AuthorityRefused("DIAGNOSTIC_IDENTITY_CONFLICT", "the original source identity changed")
        snapshot_digest = hashlib.sha256(_canonical(dict(
            snapshot=fact["demand"]["snapshot"],
            mutation_frontier=fact["demand"]["mutation_frontier"])).encode()).hexdigest()
        if snapshot_digest != seed["current_snapshot_digest"]:
            if recovery:
                raise AuthorityRefused("DIAGNOSTIC_RECOVERY_STALE", "the demand snapshot or mutation frontier moved")
            raise AuthorityRefused("DIAGNOSTIC_SNAPSHOT_STALE")

    # -- Task 3: first issue (Design 7.2) --------------------------------------

    def issue(self, run, holder, epoch, request, *, authority_epoch):
        """Design 7.2: the first and only body. One authority transaction
        verifies the original seed/page identity, the current facts, the
        original resource_intent/authorization and the byte-equal page
        recompute, then CASes PREPARED -> ISSUED with issued_at; the response
        leaves only after that commit and the same request never returns a
        body again (recovery answers through prepare, never through issue)."""
        payload = request.model_dump(mode="json") if isinstance(request, Wire) else request
        req = RepairDiagnosticIssueV1.model_validate(payload)
        if (req.run_id, req.holder, req.owner_epoch) != (run, holder, epoch):
            raise AuthorityRefused("DIAGNOSTIC_IDENTITY_CONFLICT")
        with self.store._tx() as db:
            binding = self.acceptance._binding(db, run, holder, epoch)
            if type(authority_epoch) is not int or authority_epoch != binding["authority_revision"]:
                raise AuthorityRefused("AUTHORITY_STALE")
            row = db.execute("SELECT * FROM native_repair_diagnostic_pages WHERE invocation_id=?",
                             (req.invocation_id,)).fetchone()
            if row is None or row["run_id"] != run:
                raise AuthorityRefused("DIAGNOSTIC_IDENTITY_CONFLICT")
            if (req.reservation_id != row["reservation_id"]
                    or req.diagnostic_page_identity_digest != row["page_identity_digest"]):
                raise AuthorityRefused("DIAGNOSTIC_IDENTITY_CONFLICT")
            if row["state"] in ("ISSUED", "UNKNOWN", "SETTLED_KNOWN"):
                raise AuthorityRefused("DIAGNOSTIC_PREVIOUS_UNKNOWN")
            if row["state"] != "PREPARED":
                raise AuthorityRefused("DIAGNOSTIC_IDENTITY_CONFLICT")
            seed = json.loads(row["seed"])
            binding, fact = self._current_fact_tx(db, run, holder, epoch, row, seed)
            self._cycle_tx(db, run, binding, fact)
            reservation = self.store._bound_reservation(db, row["reservation_id"], run)
            if _expiry(reservation["expires_at"]) <= self.store.clock():
                raise AuthorityRefused("EXPIRED")
            self._original_authorization_tx(db, run, epoch, row, seed)
            _, body = self.acceptance._artifact(db, run, seed["selected_stream"]["artifact_id"], binding,
                                                require_complete=False)
            wire = self._page(body, RepairDiagnosticArgsV1.model_validate(seed["actual_args"]),
                              BudgetBounds.model_validate(seed["requested_bounds"]))
            if wire != row["public_page"]:
                raise AuthorityRefused("DIAGNOSTIC_PAGE_CONFLICT")
            issued_at = self.store.clock().strftime("%Y-%m-%dT%H:%M:%SZ")
            changed = db.execute("UPDATE native_repair_diagnostic_pages SET state='ISSUED',issued_at=? "
                                 "WHERE invocation_id=? AND state='PREPARED' AND reservation_id=?",
                                 (issued_at, req.invocation_id, row["reservation_id"])).rowcount
            if changed != 1:
                raise AuthorityRefused("DIAGNOSTIC_IDENTITY_CONFLICT")
            row = db.execute("SELECT * FROM native_repair_diagnostic_pages WHERE invocation_id=?",
                             (req.invocation_id,)).fetchone()
            return RepairDiagnosticIssuedV1(version=1, state="ISSUED", invocation_id=req.invocation_id,
                reservation_id=row["reservation_id"],
                diagnostic_page_identity_digest=row["page_identity_digest"], wire_payload=row["public_page"],
                wire_output_bytes=row["wire_output_bytes"], wire_output_digest=row["wire_output_digest"],
                raw_bytes=row["raw_bytes"]).model_dump(mode="json")

    def _original_authorization_tx(self, db, run, epoch, row, seed):
        """Design 7.2: the original authorization facts — the recorded
        resource_intent/action/descriptor/admission and the really-allowed,
        started, unsettled original effect."""
        intent = db.execute("SELECT * FROM resource_intents WHERE invocation_id=? AND run_id=?",
                            (row["invocation_id"], run)).fetchone()
        if intent is None or intent["reservation_id"] != row["reservation_id"]:
            raise AuthorityRefused("DIAGNOSTIC_NOT_AUTHORIZED")
        payload = json.loads(intent["payload"])
        action = payload["action"]
        if (action.get("action") != "read_repair_diagnostic" or action.get("effect_class") != "PURE_READ"
                or action.get("args_digest") != seed["args_digest"]
                or action.get("binding_digest") != seed["binding_digest"]
                or action.get("reservation_id") != row["reservation_id"]
                or payload.get("owner_epoch") != epoch
                or payload.get("holder") != seed["recorded_binding"]["holder"]):
            raise AuthorityRefused("DIAGNOSTIC_RECORDED_BINDING_STALE")
        admission = payload["admission"]
        if (admission.get("requires_exact_approval") is not False or admission.get("process_plan") is not None
                or admission.get("repair_diagnostic", {}).get("diagnostic_page_identity_digest")
                != row["page_identity_digest"]
                or admission.get("repair_diagnostic", {}).get("evidence_id") != row["evidence_id"]):
            raise AuthorityRefused("DIAGNOSTIC_IDENTITY_CONFLICT")
        effect = db.execute("SELECT * FROM effect_bindings WHERE invocation_id=? AND run_id=?",
                            (row["invocation_id"], run)).fetchone()
        if effect is None or effect["settled"] or effect["reservation_id"] != row["reservation_id"]:
            raise AuthorityRefused("DIAGNOSTIC_NOT_AUTHORIZED")
        reservation = self.store._bound_reservation(db, row["reservation_id"], run)
        if reservation["owner_epoch"] != epoch:
            raise AuthorityRefused("RESERVATION_OWNER_STALE")
        if not reservation["started"]:
            # ASK not consumed, no allow decision, or nothing was dispatched.
            raise AuthorityRefused("DIAGNOSTIC_NOT_AUTHORIZED")
        if reservation["settlement"]:
            raise AuthorityRefused("DIAGNOSTIC_RESERVATION_CONFLICT")

    # -- Task 3: effect report settlement (Design 7.3.1) -----------------------

    def validate_report(self, run, holder, epoch, data, report):
        """Design 7.3.1: the C2 gate ahead of generic_prior and the original
        read-result prevalidation. The exact issued wire bytes/digest, a
        SUCCEEDED complete report and no affected paths are required; any
        mismatch refuses, malformed/incomplete reports refuse and keep the
        fence, only OUTCOME_UNKNOWN records UNKNOWN and never seals known, and
        a repeated success still faces the full current-facts gate before the
        prior result may replay."""
        if data.get("tool") != "read_repair_diagnostic":
            return
        with self.store._tx() as db:
            try:
                row = db.execute("SELECT * FROM native_repair_diagnostic_pages WHERE invocation_id=? AND run_id=?",
                                 (data["invocation_id"], run)).fetchone()
            except sqlite3.OperationalError:
                return
            if row is None:
                return
            seed = json.loads(row["seed"])
            if (data.get("effect_class") != "PURE_READ" or data.get("args_digest") != seed["args_digest"]
                    or data.get("binding_digest") != seed["binding_digest"]):
                raise AuthorityRefused("DIAGNOSTIC_IDENTITY_CONFLICT")
            if data.get("affected_paths"):
                raise AuthorityRefused("READ_RESULT_REQUIRES_PURE_READ_NO_WRITES")
            if data.get("outcome") == "SUCCEEDED" and isinstance(report, dict) \
                    and report.get("capture_complete") is True:
                if (type(report.get("output_bytes")) is not int
                        or report["output_bytes"] != row["wire_output_bytes"]
                        or report.get("output_digest") != row["wire_output_digest"]):
                    raise AuthorityRefused("DIAGNOSTIC_REPORT_CONFLICT")
            elif data.get("outcome") != "OUTCOME_UNKNOWN":
                raise AuthorityRefused("DIAGNOSTIC_REPORT_CONFLICT")
            self._current_fact_tx(db, run, holder, epoch, row, seed)
            if row["state"] == "SETTLED_KNOWN":
                raise AuthorityRefused("DIAGNOSTIC_ALREADY_SEALED")
            if row["state"] == "UNKNOWN":
                raise AuthorityRefused("DIAGNOSTIC_PREVIOUS_UNKNOWN")
            if row["state"] != "ISSUED":
                raise AuthorityRefused("DIAGNOSTIC_NOT_ISSUED")

    def note_effect_result(self, run, invocation, result):
        """Design 7.3.1: an OUTCOME_UNKNOWN read result records UNKNOWN on the
        issued row (malformed/incomplete SUCCEEDED reports were already refused
        by validate_report and never reach this point); a known settlement
        leaves the fence intact."""
        if result.get("settlement_state") == "SETTLED" and result.get("outcome") != "OUTCOME_UNKNOWN":
            return
        with self.store._tx() as db:
            # The C2 table is created only by the C2 write path (first prepare).
            # An ordinary read effect never issued a diagnostic page, so there
            # is no ISSUED row to mark: a missing table is a no-op, not a schema
            # error. Creating it here would let a plain settlement write schema
            # state and would break the read-only receipt path's "never ensures
            # the table" contract. The UNKNOWN settlement itself is decided
            # upstream by _settle_read_result and is left untouched.
            if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
                              ("native_repair_diagnostic_pages",)).fetchone():
                return
            db.execute("UPDATE native_repair_diagnostic_pages SET state='UNKNOWN',"
                       "stop_reason='DIAGNOSTIC_REPORT_UNKNOWN' WHERE invocation_id=? AND run_id=? "
                       "AND state='ISSUED'", (invocation, run))

    # -- Task 3: usage settlement and the wire floor (Design 7.3.2) ------------

    def c2_invocation(self, run, reservation):
        """The C2 invocation bound to this reservation, or None (a pure read)."""
        with self.store._tx() as db:
            try:
                row = db.execute("SELECT invocation_id FROM native_repair_diagnostic_pages "
                                 "WHERE reservation_id=? AND run_id=?", (reservation, run)).fetchone()
            except sqlite3.OperationalError:
                return None
        return row["invocation_id"] if row is not None else None

    def output_floor(self, run, reservation):
        """Design 7.3.2: the issued page's wire bytes join the original floor.
        It applies while the usage is being settled and on replays after the
        seal, so the settled request stays byte-identical."""
        with self.store._tx() as db:
            try:
                row = db.execute("SELECT state,wire_output_bytes FROM native_repair_diagnostic_pages "
                                 "WHERE reservation_id=? AND run_id=?", (reservation, run)).fetchone()
            except sqlite3.OperationalError:
                return 0
        if row is None or row["state"] not in ("ISSUED", "SETTLED_KNOWN"):
            return 0
        return row["wire_output_bytes"]

    def validate_usage(self, run, holder, epoch, invocation, data):
        """Design 7.3.2: the C2 gate before the original completion fence —
        the same current checks plus the original generic/effect/read_result
        consistency; a started page is never released through usage."""
        with self.store._tx() as db:
            try:
                row = db.execute("SELECT * FROM native_repair_diagnostic_pages WHERE invocation_id=? AND run_id=?",
                                 (invocation, run)).fetchone()
            except sqlite3.OperationalError:
                return
            if row is None:
                raise AuthorityRefused("DIAGNOSTIC_IDENTITY_CONFLICT")
            if data.get("release"):
                raise AuthorityRefused("DIAGNOSTIC_PAGE_NOT_RELEASABLE")
            if data.get("outcome_certainty") != "known":
                return
            if row["state"] not in ("ISSUED", "SETTLED_KNOWN"):
                raise AuthorityRefused("DIAGNOSTIC_SETTLEMENT_UNKNOWN", "the page effect chain is not known-done")
            seed = json.loads(row["seed"])
            self._current_fact_tx(db, run, holder, epoch, row, seed)
            effect = db.execute("SELECT * FROM effect_bindings WHERE invocation_id=? AND run_id=?",
                                (invocation, run)).fetchone()
            if effect is None or not effect["settled"] or effect["reservation_id"] != row["reservation_id"]:
                raise AuthorityRefused("DIAGNOSTIC_SETTLEMENT_UNKNOWN", "the original effect is not settled")
            read_result = json.loads(effect["content"]).get("read_result")
            if (not isinstance(read_result, dict) or read_result.get("capture_complete") is not True
                    or read_result.get("output_bytes") != row["wire_output_bytes"]
                    or read_result.get("output_digest") != row["wire_output_digest"]):
                raise AuthorityRefused("DIAGNOSTIC_REPORT_CONFLICT")
            from .completion_finality import exists
            completion = db.execute("SELECT * FROM native_generic_completion WHERE invocation_id=? AND run_id=?",
                                    (invocation, run)).fetchone() if exists(db, "native_generic_completion") else None
            intent = db.execute("SELECT * FROM native_generic_intents WHERE invocation_id=? AND run_id=?",
                                (invocation, run)).fetchone() if exists(db, "native_generic_intents") else None
            finality = db.execute("SELECT * FROM native_completion_finality WHERE invocation_id=?",
                                  (invocation,)).fetchone() if exists(db, "native_completion_finality") else None
            if (completion is None or intent is None or intent["phase"] != "DONE" or finality is None
                    or finality["state"] != "KNOWN"):
                raise AuthorityRefused("DIAGNOSTIC_SETTLEMENT_UNKNOWN",
                                       "the generic completion chain is not known-done")

    def note_unknown_usage(self, run, invocation):
        """Design 7.3.2: an unknown usage keeps the original reservation and
        flips the C2 row to UNKNOWN; a started page is never released."""
        with self.store._tx() as db:
            db.execute("UPDATE native_repair_diagnostic_pages SET state='UNKNOWN',"
                       "stop_reason='USAGE_OUTCOME_UNKNOWN' WHERE invocation_id=? AND run_id=? "
                       "AND state IN ('PREPARED','ISSUED')", (invocation, run))

    # -- Task 3: the final sealed receipt (Design 7.3.3/7.4) -------------------

    def seal(self, run, holder, epoch, invocation, *, authority_epoch):
        """Design 7.3.3: verify the persistent known facts and seal the unique
        settled receipt; the usage comes from the original persistent
        settlement with no new measurement and no new settle. An already-sealed
        row returns the same receipt without a new CAS."""
        with self.store._tx() as db:
            binding = self.acceptance._binding(db, run, holder, epoch)
            if type(authority_epoch) is not int or authority_epoch != binding["authority_revision"]:
                raise AuthorityRefused("AUTHORITY_STALE")
            row = db.execute("SELECT * FROM native_repair_diagnostic_pages WHERE invocation_id=? AND run_id=?",
                             (invocation, run)).fetchone()
            if row is None:
                raise AuthorityRefused("DIAGNOSTIC_IDENTITY_CONFLICT")
            seed = json.loads(row["seed"])
            if seed.get("profile_binding_digest") is not None:
                if seed["profile_binding_digest"] != self._profile_binding_digest():
                    raise AuthorityRefused("DIAGNOSTIC_PROFILE_CHANGED")
            if row["state"] == "SETTLED_KNOWN":
                return RepairDiagnosticSettledReceiptV1.model_validate_json(
                    row["settled_receipt"]).model_dump(mode="json")
            if row["state"] != "ISSUED":
                raise AuthorityRefused("DIAGNOSTIC_SETTLEMENT_UNKNOWN", "only an issued page can seal")
            self._require_double_known_tx(db, run, row)
            self._seal_tx(db, run, row)
            row = db.execute("SELECT * FROM native_repair_diagnostic_pages WHERE invocation_id=?",
                             (invocation,)).fetchone()
            return RepairDiagnosticSettledReceiptV1.model_validate_json(
                row["settled_receipt"]).model_dump(mode="json")

    def _require_double_known_tx(self, db, run, row):
        """Design 7.4 rows 1/6: the complete known chain (original usage, effect
        and read_result, generic DONE, finality KNOWN) is the only window that
        may seal; every other window is the named settlement-unknown fence."""
        reservation = self.store._bound_reservation(db, row["reservation_id"], run)
        if reservation["settlement"] is None or reservation["settlement_request"] is None:
            raise AuthorityRefused("DIAGNOSTIC_SETTLEMENT_UNKNOWN", "the original usage settlement is missing")
        settlement = json.loads(reservation["settlement"])
        if (settlement.get("outcome_certainty") != "known" or settlement.get("released") is not False
                or settlement.get("overrun") is not False):
            raise AuthorityRefused("DIAGNOSTIC_SETTLEMENT_UNKNOWN", "the original usage is not a known kept settlement")
        actual = settlement.get("actual")
        dimensions = ("requests", "tool_calls", "tokens", "output_bytes", "wall_seconds")
        if (not isinstance(actual, dict) or set(actual) != set(dimensions)
                or any(type(actual[key]) is not int or actual[key] < 0 for key in dimensions)
                or actual["tool_calls"] < 1 or actual["output_bytes"] < row["wire_output_bytes"]
                or type(settlement.get("measured_wall_seconds")) is not int
                or not isinstance(settlement.get("usage_source"), dict)
                or settlement["usage_source"].get("wall_seconds") != "core_interval"):
            raise AuthorityRefused("DIAGNOSTIC_SETTLEMENT_UNKNOWN", "the original measurement facts are incomplete")
        effect = db.execute("SELECT * FROM effect_bindings WHERE invocation_id=? AND run_id=?",
                            (row["invocation_id"], run)).fetchone()
        if effect is None or not effect["settled"] or effect["reservation_id"] != row["reservation_id"]:
            raise AuthorityRefused("DIAGNOSTIC_SETTLEMENT_UNKNOWN", "the original effect is not settled")
        read_result = json.loads(effect["content"]).get("read_result")
        if (not isinstance(read_result, dict) or read_result.get("capture_complete") is not True
                or read_result.get("output_bytes") != row["wire_output_bytes"]
                or read_result.get("output_digest") != row["wire_output_digest"]):
            raise AuthorityRefused("DIAGNOSTIC_SETTLEMENT_UNKNOWN", "the original read result is not the issued wire")
        from .completion_finality import exists
        completion = db.execute("SELECT * FROM native_generic_completion WHERE invocation_id=? AND run_id=?",
                                (row["invocation_id"], run)).fetchone() if exists(db, "native_generic_completion") else None
        intent = db.execute("SELECT * FROM native_generic_intents WHERE invocation_id=? AND run_id=?",
                            (row["invocation_id"], run)).fetchone() if exists(db, "native_generic_intents") else None
        finality = db.execute("SELECT * FROM native_completion_finality WHERE invocation_id=?",
                              (row["invocation_id"],)).fetchone() if exists(db, "native_completion_finality") else None
        if (completion is None or intent is None or intent["phase"] != "DONE" or finality is None
                or finality["state"] != "KNOWN" or finality["reservation_id"] != row["reservation_id"]
                or json.loads(finality["fact"]) != dict(generic_effect=json.loads(completion["payload"]))):
            raise AuthorityRefused("DIAGNOSTIC_SETTLEMENT_UNKNOWN", "the generic completion chain is not known-done")

    def _seal_tx(self, db, run, row):
        """Design 7.3.3: CAS ISSUED -> SETTLED_KNOWN with the one receipt whose
        usage is the original persistent settlement."""
        reservation = self.store._bound_reservation(db, row["reservation_id"], run)
        settlement = json.loads(reservation["settlement"])
        receipt = RepairDiagnosticSettledReceiptV1(version=1, invocation_id=row["invocation_id"],
            reservation_id=row["reservation_id"], diagnostic_page_identity_digest=row["page_identity_digest"],
            wire_payload=row["public_page"], wire_output_bytes=row["wire_output_bytes"],
            wire_output_digest=row["wire_output_digest"], raw_bytes=row["raw_bytes"],
            usage=RepairDiagnosticUsageV1(reservation_id=row["reservation_id"],
                actual=BudgetBounds.model_validate(settlement["actual"]), outcome_certainty="known",
                released=False, overrun=False, measured_wall_seconds=settlement["measured_wall_seconds"],
                usage_source=dict(settlement["usage_source"])))
        changed = db.execute("UPDATE native_repair_diagnostic_pages SET state='SETTLED_KNOWN',settled_receipt=? "
                             "WHERE invocation_id=? AND state='ISSUED'",
                             (_json(receipt.model_dump(mode="json")), row["invocation_id"])).rowcount
        if changed != 1:
            raise AuthorityRefused("DIAGNOSTIC_IDENTITY_CONFLICT")

    def _recovery_freshness_tx(self, db, run, binding, row, seed):
        """Design 7.4: the retrieval/seal freshness re-check. Identity conflicts
        keep their own names; a moved snapshot/frontier, a superseded demands
        batch or an expired demand stop with DIAGNOSTIC_RECOVERY_STALE and
        never return wire."""
        fact = self.repair_feedback.inspect_tx(db, run, binding["holder"], binding["owner_epoch"],
                                               row["evidence_id"],
                                               authority_epoch=binding["authority_revision"],
                                               migration_checked=True)
        if fact["evidence"]["evidence_id"] != row["evidence_id"]:
            raise AuthorityRefused("DIAGNOSTIC_IDENTITY_CONFLICT")
        if fact["finality"] == "CONFLICT" or str(fact["reason"]) == "CHECKER_IDENTITY_CHANGED":
            raise AuthorityRefused("DIAGNOSTIC_IDENTITY_CONFLICT", str(fact["reason"]))
        if fact["freshness"] != "CURRENT" or fact["finality"] != "FINAL_KNOWN":
            raise AuthorityRefused("DIAGNOSTIC_RECOVERY_STALE", str(fact["reason"]))
        if fact["evidence"]["satisfied"] is not False:
            raise AuthorityRefused("DIAGNOSTIC_NOT_A_FAILURE")
        self._source_and_snapshot_tx(db, run, fact, seed, recovery=True)
        rows = db.execute("SELECT rowid AS batch_rowid,* FROM native_receipts WHERE run_id=? "
                          "AND operation='demands' ORDER BY rowid", (run,)).fetchall()
        containing = [item for item in rows
                      if any(demand.get("demand_id") == seed["demand_id"]
                             for demand in json.loads(item["result"]).get("demands", []))]
        if (len(containing) != 1 or containing[0]["idem"] != seed["demands_receipt"]["idem"]
                or containing[0]["digest"] != seed["demands_receipt"]["digest"]
                or not rows or rows[-1]["batch_rowid"] != containing[0]["batch_rowid"]):
            raise AuthorityRefused("DIAGNOSTIC_RECOVERY_STALE", "the original demands batch is superseded")
        if _expiry(fact["demand"]["expires_at"]) <= self.store.clock():
            raise AuthorityRefused("DIAGNOSTIC_RECOVERY_STALE", "the original demand expired")
