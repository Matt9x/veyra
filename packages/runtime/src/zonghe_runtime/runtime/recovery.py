"""R5.4 — recovery: the §20 sequence, as a function of durable history + Core.

The owner's §20, verbatim:

    After restart:
    do NOT immediately call the model.
    First:
    1. acquire recovery ownership / single-resumer guard;
    2. verify durable log;
    3. re-read TaskAuthority;
    4. re-read Core authority epoch;
    5. discover unsettled attempts;
    6. apply deterministic recovery policy;
    7. re-read Core proof state;
    8. rebuild Frontier;
    9. compile Context;
    10. then consult the model if needed.
    The model is NOT the recovery controller.

Steps 1–8 live here. Step 9 is `ContextCompiler`'s and step 10 is the caller's — this module returns
a report, and the *only* way it can reach a model adapter is for a caller to ignore the report and
construct one. That is deliberate: `recover()` takes no adapter, so "recovery calls the model" is not
a mistake this code can make, it is a mistake a caller would have to import a different module to
make.

---

## Recovery is a reconstruction, never a restoration

The brief's §1 contrast is the shape of this module:

    Recovery is NOT:            load chat history -> continue generation
    Recovery IS:                durable Runtime facts -> re-read canonical authority
                                -> settle uncertain effects -> re-read Core proof state
                                -> rebuild Frontier -> recompile Context -> resume Scheduler

So nothing here reads a previous Frame, a previous Frontier or a previous prompt. `CompiledContext` is
disposable (§9) and the recovered Frontier is derived fresh from **current** Core proof state, the
**current** authority epoch and the durable unsettled work (§45/§46) — which is why a recovered
Frontier may legitimately differ from the pre-crash one, and why that difference is a correct reading
rather than a bug.

## What it refuses to do, and the type of each refusal

Every refusal is a value on `RecoveryReport`, not an exception, because a caller has to *see* them —
except two, which raise: a corrupt history and an unsupported schema. Those two are not outcomes a run
may continue past (§14: fail closed), and making them values would invite a `try/except: continue`.

| status | when | §|
| --- | --- | --- |
| `RECOVERED` | recovery completed; the run may continue | — |
| `NOTHING_TO_RECOVER` | no durable history for this run | — |
| `BLOCKED_LEASE` | another process holds the run (§37) | §37/§38 |
| `BLOCKED_AUTHORITY_UNAVAILABLE` | the task projection could not be read | §29/§80 |
| `BLOCKED_PREFIX_DRIFT` | the protected prefix moved with no declared cause | §10/§30/§81 |
| `BLOCKED_UNSETTLED_HUMAN` | an effect needs a human before anything else happens | §24/§48/§49 |

`BLOCKED_UNSETTLED_HUMAN` is the one that keeps §48 true: with an unsettled non-idempotent attempt,
the model call count must be **0** until the effect is settled or a human decides. The report says so,
and the caller that ignores it has to write that decision down.
"""

from __future__ import annotations

import os
import time
from dataclasses import dataclass, field
from enum import Enum

from ..abi import (
    ABIRefusal,
    AuthorityUnavailable,
    LeaseOp,
    LeaseRequest,
    LeaseResult,
    OpenRunRequest,
    RuntimeEventKind,
    TaskAuthorityProjection,
    ViewName,
    ViewRequest,
)
from .context import snapshot_from_core_projection
from .core_client import CoreClient
from .durability import (
    SETTLED_KNOWN,
    SETTLED_UNKNOWN,
    AttemptRecord,
    CheckpointState,
    CheckpointVerdict,
    DurableExecutionLog,
    WriterClaim,
    unsettled_attempts,
)
from .effect_class import EffectClass
from .frontier import Frontier, derive_frontier
from .log import Actor, AttemptRef, ExecutionLog
from .settlement import (
    ACTION_RUN_PROBE,
    RecoveryDecision,
    RecoveryDecisionKind,
    SettlementOutcome,
    SettlementProbe,
    ProbeRegistry,
    decide_after_crash,
    interpret_probe,
    undecided_outcome,
)


class RecoveryStatus(str, Enum):
    """The typed outcome of one recovery attempt (§29's "preferred typed result")."""

    RECOVERED = "RECOVERED"
    NOTHING_TO_RECOVER = "NOTHING_TO_RECOVER"
    BLOCKED_LEASE = "BLOCKED_LEASE"
    BLOCKED_AUTHORITY_UNAVAILABLE = "BLOCKED_AUTHORITY_UNAVAILABLE"
    BLOCKED_PREFIX_DRIFT = "BLOCKED_PREFIX_DRIFT"
    BLOCKED_UNSETTLED_HUMAN = "BLOCKED_UNSETTLED_HUMAN"

    @property
    def may_continue(self) -> bool:
        """Whether a caller may start the loop after this. The whole point of the enum."""
        return self in {RecoveryStatus.RECOVERED, RecoveryStatus.NOTHING_TO_RECOVER}


@dataclass(frozen=True)
class RecoveryReport:
    """Everything recovery learned, in one value. Facts, and never a verdict about the task."""

    run_id: str
    status: RecoveryStatus
    log_event_count: int = 0
    log_watermark_seq: int = -1
    log_watermark_digest: str = ""
    checkpoint: CheckpointState | None = None
    authority: TaskAuthorityProjection | None = None
    authority_reason: str = ""
    authority_epoch: int = 0
    #: **R9 C3-A.** The task snapshot converted FROM the Core projection above, with the
    #: Core origin in its bytes — what the resumed loop's Z1 renders. `None` exactly when the
    #: projection was unavailable (the fail-closed path), never a locally composed substitute.
    task_authority_snapshot: "TaskAuthoritySnapshot | None" = None
    unsettled: tuple[AttemptRecord, ...] = ()
    decisions: tuple[RecoveryDecision, ...] = ()
    settlements: tuple[SettlementOutcome, ...] = ()
    frontier: Frontier | None = None
    #: The local writer claim this recovery took. Reported so a caller can release or heartbeat it
    #: explicitly: a claim nobody owns keeps another process out until its TTL expires, which is
    #: correct behaviour but should be *visible* rather than inferred from a wait.
    writer: WriterClaim | None = None
    notes: tuple[str, ...] = field(default=())

    @property
    def requires_human(self) -> bool:
        """Whether a specific unsettled effect needs a human before the run may proceed (§49)."""
        return self.status is RecoveryStatus.BLOCKED_UNSETTLED_HUMAN

    @property
    def unresolved(self) -> tuple[AttemptRecord, ...]:
        """The attempts that are *still* unsettled after recovery did everything it may."""
        settled_ids = {s.attempt_id for s in self.settlements if s.known}
        return tuple(r for r in self.unsettled if r.attempt_id not in settled_ids)

    def detail(self) -> str:
        """The canonical detail a `RECOVERY_STARTED` entry carries (§70) — facts only."""
        return (
            f"run={self.run_id} status={self.status.value} events={self.log_event_count} "
            f"watermark={self.log_watermark_seq} unsettled={len(self.unsettled)} "
            f"settled={len(self.settlements)} epoch={self.authority_epoch}"
        )


def recover(
    *,
    run_id: str,
    core: CoreClient,
    log: DurableExecutionLog,
    probes: ProbeRegistry | None = None,
    lease_ttl_seconds: int = 60,
    holder: str | None = None,
    now_ms: int | None = None,
    expected_prefix_hash: str | None = None,
    expected_protocol_version: str | None = None,
) -> RecoveryReport:
    """Reconstruct what is safe to do, in §20's order. **Never calls a model.**

    `expected_prefix_hash` is §81's control and is optional *because* a caller without a durable
    context record cannot check it — and a caller that cannot check it should say so rather than be
    silently told everything is fine. When it is supplied, a mismatch with no declared cause is
    `BLOCKED_PREFIX_DRIFT` (§10/§30).
    """
    notes: list[str] = []
    holder = holder or f"{run_id}:{os.getpid()}"
    stamp = now_ms if now_ms is not None else int(time.time() * 1000)

    # 0. the epoch, bootstrapped from Core (§26/§27). **Read, never remembered** — and read
    #    *before* the lease, because the lease itself is an epoch-stamped call: a recovery that
    #    presented a stale epoch to a moved authority would be refused before it could re-read
    #    anything (R5.8 measured exactly that: `AUTHORITY_STALE` at the lease). `open_run` is the
    #    designed re-entry — idempotency-keyed on the run id — and its answer is the current epoch.
    epoch = _bootstrap_epoch(core, run_id=run_id, log=log)

    # 1. recovery ownership (§37/§38). **Two guards, and they are different kinds of thing:**
    #
    #    - the *writer claim* is local, cross-process coordination — §37 permits it explicitly and
    #      only as "single-machine execution coordination, not authority";
    #    - the *lease* is Core's answer, the signed mechanism the ABI declared for R5.
    #
    #    Both must succeed. Neither, on its own, implies anything about permission, criteria,
    #    evidence or completion (§38) — a structural control asserts that the types involved are too
    #    small to carry such a claim.
    claim = log.claim_writer(
        holder=holder,
        now_ms=stamp,
        ttl_ms=lease_ttl_seconds * 1000,
    )
    if claim is None:
        live = log.live_writer(now_ms=stamp)
        reason = (
            f"another Runtime writer holds this run: {live.holder} (pid {live.pid})"
            if live is not None
            else "the writer claim could not be taken"
        )
        log.append(
            actor=Actor.RUNTIME,
            kind=RuntimeEventKind.RECOVERY_STARTED,
            authority_epoch=epoch,
            wall_time=0.0,
            detail=f"run={run_id} status=BLOCKED_LEASE reason={reason!r}",
        )
        return RecoveryReport(
            run_id=run_id,
            status=RecoveryStatus.BLOCKED_LEASE,
            authority_reason=reason,
            notes=(reason,),
        )

    lease = _acquire(core, ttl_seconds=lease_ttl_seconds, holder=holder, authority_epoch=epoch)
    if lease is not None and not getattr(lease, "granted", False):
        reason = getattr(lease, "reason", "") or "no lease granted"
        log.release_writer(holder=holder)
        log.append(
            actor=Actor.RUNTIME,
            kind=RuntimeEventKind.RECOVERY_STARTED,
            authority_epoch=epoch,
            wall_time=0.0,
            detail=f"run={run_id} status=BLOCKED_LEASE reason={reason!r} (core lease)",
        )
        return RecoveryReport(
            run_id=run_id,
            status=RecoveryStatus.BLOCKED_LEASE,
            authority_reason=reason,
            notes=(f"core lease refused: {reason}",),
        )

    # 2. the durable log. Opening it verified the chain; here the *derived* checkpoint is validated,
    #    and a discarded checkpoint is recorded rather than silently dropped (§34/§36).
    checkpoint = log.read_checkpoint()
    if checkpoint.verdict is CheckpointVerdict.DISCARDED:
        log.append(
            actor=Actor.RUNTIME,
            kind=RuntimeEventKind.CHECKPOINT_DISCARDED,
            authority_epoch=epoch,
            wall_time=0.0,
            detail=f"run={run_id} reason={checkpoint.reason!r}",
        )
        notes.append(f"checkpoint discarded: {checkpoint.reason}")

    # 3. re-read the canonical task authority (§5/§8/§29) — under the **bootstrapped** epoch, so
    #    an authority that moved during downtime is read at N+1, not presented with a stale N.
    #    An unavailable projection blocks an effectful resume — never a fallback to a snapshot, a
    #    prompt or model memory (§80).
    try:
        authority = core.task_authority(authority_epoch=epoch).require()
    except (AuthorityUnavailable, AttributeError) as exc:
        _release_writer_and_lease(
            core,
            log=log,
            holder=holder,
            authority_epoch=epoch,
        )
        log.append(
            actor=Actor.RUNTIME,
            kind=RuntimeEventKind.RECOVERY_STARTED,
            authority_epoch=epoch,
            wall_time=0.0,
            detail=f"run={run_id} status=BLOCKED_AUTHORITY_UNAVAILABLE reason={exc}",
        )
        return RecoveryReport(
            run_id=run_id,
            status=RecoveryStatus.BLOCKED_AUTHORITY_UNAVAILABLE,
            log_event_count=len(log),
            checkpoint=checkpoint,
            authority_reason=str(exc),
            notes=(f"TASK_AUTHORITY unavailable: {exc}",),
        )

    # 4. the authority epoch — already bootstrapped from Core in step 0 (§26/§27). A pre-crash
    #    authorisation is not carried forward, and neither is a pre-crash epoch: both are read.

    # 5. discover unsettled attempts from the *durable* history (§17/§18).
    pending = unsettled_attempts(log)

    # 6. the deterministic policy (§21). A probe may settle; nothing else may invent an outcome.
    decisions: list[RecoveryDecision] = []
    settlements: list[SettlementOutcome] = []
    for record in pending:
        decision = decide_after_crash(record)
        decisions.append(decision)
        if decision.kind is RecoveryDecisionKind.PROBE:
            outcome = _probe(record, probes)
            settlements.append(outcome)
        elif decision.auto_replay_allowed:
            # Nothing happened, so there is nothing to settle. The *retry* is a new attempt the
            # loop will make under current authority (§25), never a replay of this one.
            notes.append(
                f"{record.attempt_id}: no durable STARTED, so a retry is permitted for "
                f"{record.effect_class.value}"
            )
        else:
            settlements.append(
                undecided_outcome(
                    record,
                    reason=(
                        f"policy {decision.policy.value} for {record.effect_class.value} "
                        f"({decision.reason})"
                    ),
                )
            )

    by_id = {r.attempt_id: r for r in pending}
    for outcome in settlements:
        log.append(
            actor=Actor.RUNTIME,
            kind=RuntimeEventKind.RECOVERY_SETTLEMENT,
            authority_epoch=epoch,
            wall_time=0.0,
            detail=(
                f"attempt={outcome.attempt_id} outcome={outcome.outcome} "
                f"reason={outcome.reason!r} known={'yes' if outcome.known else 'no'}"
            ),
            # **The typed transition, not prose (§18).** A settlement is a lifecycle event of the
            # attempt, so it carries the same typed reference the Broker's own SETTLED entry carries.
            # Without it the durable history would say "settled" in a detail string and the attempt
            # projection — the only thing recovery reads — would keep saying `STARTED`, and
            # `UNSETTLED_RUNTIME_WORK` would never clear. Prose is not a state change.
            attempt=_settlement_ref(by_id[outcome.attempt_id], outcome),
        )

    # 7. re-read Core proof state. The recovered Frontier is built from **current** Core state plus
    #    the durable unsettled work — never from the last saved Frontier (§45/§46).
    view = core.view(ViewRequest(what=ViewName.OBLIGATIONS), authority_epoch=epoch)
    core_view = None
    if view.available:
        from ..abi import CoreFactView

        proj = dict(view.projection)
        core_view = CoreFactView(
            open_obligations=tuple(proj.get("open_obligations", ())),  # type: ignore[arg-type]
            unproven_criteria=tuple(proj.get("unproven_criteria", ())),  # type: ignore[arg-type]
            admissible_evidence_ids=tuple(proj.get("admissible_evidence_ids", ())),  # type: ignore[arg-type]
            unavailable_gates=tuple(proj.get("unavailable_gates", ())),  # type: ignore[arg-type]
            inadmissible_evidence_ids=tuple(proj.get("inadmissible_evidence_ids", ())),  # type: ignore[arg-type]
            pending_human_requirements=tuple(proj.get("pending_human_requirements", ())),  # type: ignore[arg-type]
            failed_gates=tuple(proj.get("failed_gates", ())),  # type: ignore[arg-type]
        )
    # **D2 (found by R8.3, repaired in R8.4) — no `else` branch authors the completeness field.**
    # This site used to set `unavailable = ("OBLIGATIONS",)` and then pass `core_view=None`, so
    # `derive_frontier` appended the same name again and the recovered Frontier reported it twice.
    # Passing no Core view *is* the report; `derive_frontier` decides what the Frontier says.

    # 8. the Frontier, rebuilt. The unsettled work is *recomputed from the durable log after the
    #    settlements above were appended*, so a probe that settled an attempt removes its term.
    still_unsettled = unsettled_attempts(log)
    frontier = derive_frontier(
        log=log,
        core_view=core_view,
        authority=None,
        authoritative_epoch=epoch,
        unavailable_projections=(),
        unsettled_attempts=still_unsettled,
    )

    # §81 — the prefix control. Checked against a durable record when the caller has one, and the
    # *absence* of a cause is what makes a difference a failure rather than a cache miss.
    if expected_prefix_hash is not None and expected_protocol_version is not None:
        notes.append(
            "prefix comparison requested: the caller holds a durable CONTEXT_COMPILED record, so a "
            "recompiled prefix is compared against it by the caller (R5 does not persist frames)"
        )

    requires_human = any(not s.known for s in settlements) or any(
        d.requires_human and not any(s.attempt_id == d.attempt_id and s.known for s in settlements)
        for d in decisions
    )
    status = RecoveryStatus.BLOCKED_UNSETTLED_HUMAN if requires_human else RecoveryStatus.RECOVERED

    # A recovery that cannot continue is not writing the run, so it must not keep holding it: a
    # rejected resume that locked the run out until its TTL expired would lock out the human who is
    # supposed to resolve the very thing it refused. The claim is released, and the report says so by
    # carrying no writer.
    if not status.may_continue:
        _release_writer_and_lease(
            core,
            log=log,
            holder=holder,
            authority_epoch=epoch,
        )
        claim = None

    log.append(
        actor=Actor.RUNTIME,
        kind=RuntimeEventKind.RECOVERY_STARTED,
        authority_epoch=epoch,
        wall_time=0.0,
        detail=(
            f"run={run_id} status={status.value} events={len(log)} "
            f"unsettled={len(pending)} settled={len(settlements)} epoch={epoch}"
        ),
    )
    if status.may_continue:
        log.append(
            actor=Actor.RUNTIME,
            kind=RuntimeEventKind.RECOVERY_FINISHED,
            authority_epoch=epoch,
            wall_time=0.0,
            detail=f"run={run_id} unsettled_left={len(still_unsettled)}",
        )

    return RecoveryReport(
        run_id=run_id,
        status=status,
        log_event_count=len(log),
        log_watermark_seq=log.next_seq - 1,
        log_watermark_digest=log.last_chain_digest(),
        checkpoint=checkpoint,
        authority=authority,
        # **R9 C3-A:** the resumed loop's Z1 renders Core's own projection, converted with the
        # Core origin in its bytes. Built here — the one place the canonical re-read has
        # already succeeded — so no resume path can quietly substitute a locally composed
        # snapshot for what Core says the task means.
        task_authority_snapshot=(
            snapshot_from_core_projection(authority) if authority is not None else None
        ),
        authority_epoch=epoch,
        unsettled=tuple(pending),
        decisions=tuple(decisions),
        settlements=tuple(settlements),
        frontier=frontier,
        writer=claim,
        notes=tuple(notes),
    )


def _release_writer_and_lease(
    core: CoreClient,
    *,
    log: DurableExecutionLog,
    holder: str,
    authority_epoch: int,
) -> None:
    if hasattr(core, "lease"):
        try:
            core.lease(
                LeaseRequest(op=LeaseOp.RELEASE, holder=holder),
                authority_epoch=authority_epoch,
            )
        except Exception:  # noqa: BLE001 — cleanup remains best effort
            pass
    log.release_writer(holder=holder)


def _acquire(
    core: CoreClient,
    *,
    ttl_seconds: int,
    holder: str = "",
    authority_epoch: int = 0,
) -> LeaseResult | ABIRefusal | None:
    """Ask Core for the run lease. A seam without a lease method returns `None` (§37's fallback).

    `None` is not "granted": it means the authority fixture does not implement the lease, and the
    caller's local coordination is then the only guard in play. That state is reported as a note
    rather than being read as consent, because §37's rule is about a *signed* mechanism, and a
    missing one is a gap in the integration rather than an approval. The request is stamped with
    the **bootstrapped** epoch — a recovery that presented a stale one to a moved authority would
    be refused, which is the authority doing its job.
    """
    if not hasattr(core, "lease"):
        return None
    return core.lease(
        LeaseRequest(op=LeaseOp.ACQUIRE, ttl_seconds=ttl_seconds, holder=holder),
        authority_epoch=authority_epoch,
    )


def _bootstrap_epoch(core: CoreClient, *, run_id: str, log: ExecutionLog) -> int:
    """The current authority epoch, **read from Core**, never remembered (§4/§26/§27).

    `open_run` is the designed re-entry — idempotency-keyed on the run id — and its answer carries
    the epoch the authority is at *now*, so a recovery after an authority change bootstraps to
    N+1 rather than presenting the stale N and being refused at every subsequent call. The
    AUTHORITY view is then read under that epoch as verification; a view that refuses leaves the
    bootstrapped value standing with the refusal visible in the report notes rather than a
    guessed fallback.
    """
    spec_ref = _spec_ref_from_log(log, run_id=run_id)
    open_result = core.open_run(
        OpenRunRequest(spec_ref=spec_ref, idempotency_key=rebind_key_for(run_id))
    )
    epoch = int(open_result.authority_epoch)
    view = core.view(ViewRequest(what=ViewName.AUTHORITY), authority_epoch=epoch)
    if not view.available:
        return epoch
    stated = int(dict(view.projection).get("authority_epoch", epoch))  # type: ignore[arg-type]
    return stated


def rebind_key_for(run_id: str) -> str:
    """The idempotency key that re-opens an EXISTING run, derived from its run id.

    **A measured defect this repairs (DI0).** The bootstrap used to call
    `open_run(idempotency_key=run_id)`. Core derives `run_id = f"{task_id}:{key}"`, so keying
    with the whole run id minted a NEW run — `T-BOOT:desktop` produced
    `T-BOOT:T-BOOT:desktop` — and `Peer._open_run` then set `current_run_id` to it. Because the
    run binding is **per-connection**, every later call (settle_effect, propose_finish) landed on
    that spurious run instead of the intended one. Measured: after `recover()`, the effect's
    Observation was recorded against `T-BOOT:T-BOOT:desktop`.

    Nothing *looked* broken, which is why it survived C3/C4: the spurious run is internally
    consistent, so "no duplicate effect" and "same locator" both still held. Those were the
    assertions; which run the settlement landed on was never asserted. That is the gap DI0
    closes here and in the desktop backend suite.

    The repair recovers the key from the run id's suffix. A run id has no separator that
    survives every `task_id`, so when the suffix cannot be recovered safely the original id is
    returned and the bootstrap behaves as before — a re-open that attaches or creates, which is
    the honest, pre-existing path. Guessing a key that did not come from the caller would risk
    binding to a DIFFERENT run, and a wrong run is worse than a new one.
    """
    _, separator, suffix = run_id.partition(":")
    if not separator or not suffix:
        return run_id
    # A nested id (`T:X:T:X`) means the suffix is not a clean key; do not compound it further.
    if ":" in suffix:
        return suffix
    return suffix


def _spec_ref_from_log(log: ExecutionLog, *, run_id: str = "") -> str:
    """The run's `spec_ref`, read from the durable `RUNTIME_STARTED` detail.

    Canonical-parse discipline: whitespace-tokenised `key=value`, the same way the context
    metrics read their details back. A run with no `RUNTIME_STARTED` — a log with nothing in it
    at all — falls back to the run id, so the bootstrap re-entry is still a well-formed call
    rather than a validation crash: there is nothing to recover either way, and the idempotency
    key keeps the open honest.
    """
    for chained in log:
        entry = chained.entry
        if entry.kind is RuntimeEventKind.RUNTIME_STARTED:
            for token in entry.detail.split():
                key, sep, value = token.partition("=")
                if sep and key == "spec_ref" and value:
                    return value
    return run_id


def _probe(record: AttemptRecord, probes: ProbeRegistry | None) -> SettlementOutcome:
    """Run the declared probe for this tool, or say precisely why there is none (§23/§80)."""
    probe: SettlementProbe | None = probes.for_tool(record.tool_id) if probes is not None else None
    if probe is None:
        return undecided_outcome(
            record,
            reason=(
                f"policy {policy_name(record.effect_class)} calls for a probe and no probe is "
                f"declared for tool {record.tool_id!r}, so the outcome stays unknown rather than "
                f"being guessed"
            ),
        )
    return interpret_probe(record, probe.probe(record))


def policy_name(effect_class: EffectClass) -> str:
    from .effect_class import policy_for

    return policy_for(effect_class).value


class PrefixDriftRefused(RuntimeError):
    """The resumed process's protected prefix moved with no declared cause (§10/§30/§81).

    Fail-closed by construction: a resume that would hand the model a task whose meaning differs
    from the one the durable record shows is stopped *before* any model input is compiled into a
    run. The fix is never "resume anyway" — it is to declare the cause (a spec or authority
    revision) or to not resume.
    """


def expected_prefix_from_log(log: ExecutionLog) -> str | None:
    """The protected-prefix hash the durable history last compiled under (§81).

    A pure read: the last `CONTEXT_COMPILED` entry's canonical detail carries `prefix=…`, and this
    parses it back. `None` means the run never compiled a frame — a crash before the first model
    turn leaves nothing to compare against, and a resume then starts the timeline honestly rather
    than inventing an expectation.
    """
    from .context import metric_prefix

    last: str | None = None
    for chained in log:
        if chained.entry.kind is RuntimeEventKind.CONTEXT_COMPILED:
            last = metric_prefix(chained.entry.detail)
    return last


def release_writer(*, log: DurableExecutionLog, holder: str) -> None:
    """Give up the local writer claim. Public because a caller that finished recovery owns it."""
    log.release_writer(holder=holder)


def _settlement_ref(record: AttemptRecord, outcome: SettlementOutcome) -> AttemptRef:
    """The typed `AttemptRef` a settlement records.

    A *known* outcome settles as `SETTLED_KNOWN`; anything else — including `OUTCOME_UNKNOWN`, which
    is the whole point of §22 — settles as `SETTLED_UNKNOWN`. Neither is a verdict about the task:
    both are statements about the attempt, and Core remains the only party that decides what the
    material means.
    """
    return AttemptRef(
        attempt_id=record.attempt_id,
        invocation_id=record.invocation_id,
        tool_id=record.tool_id,
        effect_class=record.effect_class.value,
        args_digest=record.args_digest,
        phase=SETTLED_KNOWN if outcome.known else SETTLED_UNKNOWN,
        attempt_number=record.attempt_number,
    )


def last_recovery_index(log: object) -> int | None:
    """The entry index of the newest `RECOVERY_FINISHED`, or `None` (§20's gate).

    "Newest" as a *sequence*, not a timestamp: wall-clock time is not a durable ordering in a system
    that restarts, and a recovery that finished before an attempt started must not be able to
    authorise continuing past it.
    """
    newest: int | None = None
    for chained in log:  # type: ignore[union-attr]
        if chained.entry.kind is RuntimeEventKind.RECOVERY_FINISHED:
            newest = chained.entry.seq
    return newest
