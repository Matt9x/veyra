"""R2 — the ToolAdapter seam and the tool registry: where an effect class is *bound*.

The owner's §17:

    "ToolAdapter should expose the smallest neutral interface. Avoid provider/tool-framework
     vocabulary leaking into Broker. At least one deterministic adapter for: READ-like operation,
     and one deterministic adapter for: effectful operation, may be used. Do not build a generic
     plugin marketplace."

The owner's §9:

    "Effect class is a property of the ToolAdapter/tool registration, not of model output."

The owner's §20:

    "UNDECLARED EFFECT CLASS. This is a mandatory negative control. Tool has no declared effect
     class. Expected: execution does NOT start. The Runtime must not choose 'probably safe' or
     default retryable. Preferred: typed refusal / HUMAN_REQUIRED. No STARTED record."

---

**Two axes, two types, and a structural control that stops them being confused (§18).** A tool's
*permission* class (`read`/`write`/`command`) answers *"may this run?"*. Its *effect* class
(`EffectClass`) answers *"may this be repeated, and how is it settled?"*. A read may need
permission; a command may be allowed yet non-idempotent. Core already keeps these apart (see
`effect_class.py`'s header), and `PermissionClass` vs `EffectClass` is that separation as two
enums with **no shared member value**, checked by
`tests/structural/test_permission_axis_is_not_effect_axis.py`.

**Why registration is a declaration rather than a detection.** §9 requires the class to be a
property of the tool. There is no inference from the tool's name — Core's own wording is *"There
is no automatic detection: guessing that a command is safe to repeat is the defect, not the
fix."* A tool either declares, or it is `UNKNOWN` and does not run.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Protocol, runtime_checkable

from .effect_class import EffectClass, PermissionClass

# ======================================================================================
# The registration record
# ======================================================================================


@dataclass(frozen=True)
class ToolRegistration:
    """A tool's *declaration about itself*. The only source of an effect class (§9).

    Note the shape: `effect_class` is required and has **no default**. There is no
    `ToolRegistration` with an implied class, because a defaulted effect class is exactly the
    "probably safe" the owner's §20 forbids.
    """

    tool_id: str
    effect_class: EffectClass
    permission_class: PermissionClass
    #: Free-form, for the log and for a human reading the refusal. Never parsed for control flow.
    description: str = ""

    def __post_init__(self) -> None:
        if self.effect_class is EffectClass.UNKNOWN:
            # A tool *may* declare UNKNOWN — that is an honest declaration, and it means
            # REQUIRE_HUMAN. What is forbidden is *not declaring at all* (see `ToolRegistry.get`,
            # which raises for an unregistered tool rather than defaulting to a class).
            pass


class UnknownTool(Exception):
    """An action named a tool that is not registered — i.e. its effect class is undeclared.

    This is the §20 refusal, and it is deliberately **raised at lookup rather than defaulted at
    execution**. Returning a default registration would be the "probably safe" the owner forbids;
    raising means the caller cannot proceed without having addressed the absence.
    """


class ToolRegistry:
    """The declaration table. Small, total, and fail-closed.

    Not a plugin system: there is no discovery, no entry point, no dynamic import. §17 says
    *"do not build a generic plugin marketplace"*, and a registry that can only be populated by
    an explicit `register` call in code is the smallest thing that satisfies §9.
    """

    def __init__(self, registrations: tuple[ToolRegistration, ...] = ()) -> None:
        self._by_id: dict[str, ToolRegistration] = {}
        for reg in registrations:
            self.register(reg)

    def register(self, registration: ToolRegistration) -> None:
        if registration.tool_id in self._by_id:
            raise ValueError(f"tool {registration.tool_id!r} is already registered")
        self._by_id[registration.tool_id] = registration

    def get(self, tool_id: str) -> ToolRegistration:
        """Look up a tool's declaration. **Raises for an undeclared tool** (§20).

        This method is the effect-class binding the R2.1 red control proved absent. It is the
        single place a class enters the system, and it is consulted before an attempt is created
        — so an action with no declared class cannot reach `ActionAttempt` at all, and therefore
        cannot reach `STARTED`.
        """
        try:
            return self._by_id[tool_id]
        except KeyError:
            raise UnknownTool(
                f"tool {tool_id!r} is not registered, so its effect class is undeclared. "
                "The runtime will not execute it and will not assume it is safe: either register "
                "the tool with an explicit effect_class, or declare it UNKNOWN to get a typed "
                "HUMAN_REQUIRED refusal."
            ) from None

    def declared_ids(self) -> tuple[str, ...]:
        return tuple(sorted(self._by_id))

    def __len__(self) -> int:
        return len(self._by_id)


# ======================================================================================
# The adapter seam (§17)
# ======================================================================================


@dataclass(frozen=True)
class ToolInvocation:
    """What the adapter is asked to do. Carries the attempt's identity, nothing verdict-shaped.

    The adapter receives the identity so it can key its own fixtures deterministically, and
    receives **no** effect class — the class is the registry's, and an adapter that could change
    it would be a second owner of the same decision.
    """

    attempt_id: str
    tool_id: str
    args_digest: str
    #: **DD1.** The arguments the adapter is to execute, opaque and downward-only.
    #:
    #: Before DD1 this type carried only the digest, so an adapter could not see the path it was
    #: asked to read. The one real tool worked around it by being *configured* with the same
    #: literals `run_hello_effect` digested locally -- they agreed because an author kept them in
    #: step, which is exactly the "asserted beside the effect rather than derived from it" shape
    #: this module's `FileWriteAdapter` docstring forbids for receipts.
    #:
    #: `dict` rather than the `ToolCallArgs` value object, because an adapter is the boundary that
    #: *executes* and should not have to know the Runtime's wrapper type; the digest stays on
    #: `args_digest` where the lifecycle already binds it.
    args: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ToolOutcome:
    """What an adapter returns. **`UNKNOWN` is a first-class outcome, not an exception mapped late.**

    §14: *"no absence of a response can prove absence of an effect."* So an adapter whose response
    was lost reports `outcome_unknown=True` with a `effect_receipt` describing what it did — and
    the Broker records `SETTLED_UNKNOWN`. An adapter that raises is a *programming* failure and is
    not how timeout-after-effect is expressed.

    `effect_receipt` is the B9 load-bearing field: it is the adapter's own statement that a world
    effect occurred, produced **even when the acknowledgement was lost**. §22 requires exactly
    this, so that B9 proves "the effect really happened" rather than "an exception was mapped".
    """

    attempt_id: str
    payload: str
    payload_digest: str
    #: Did the adapter fail to learn the outcome? Not "did it fail" — those are different (§14).
    outcome_unknown: bool = False
    #: True when the tool ran and reported failure. Only meaningful when not UNKNOWN.
    failed: bool = False
    #: Evidence the adapter performed a world effect. Present on UNKNOWN too, if one happened.
    effect_receipt: str = ""
    #: **R9 C2-R2A (settlement input).** Workspace-relative paths the effect is reported to
    #: have touched — the raw facts Core needs to verify the result against its own workspace
    #: and derive canonical locators. Additive and optional; a read-like adapter reports none.
    affected_paths: tuple[str, ...] = ()
    # Raw capture facts. Missing values are UNKNOWN, never inferred from a preview.
    capture_complete: bool | None = None
    output_bytes: int | None = None
    output_digest: str | None = None


@runtime_checkable
class ToolAdapter(Protocol):
    """The smallest neutral interface (§17). One method, and its vocabulary is the Runtime's.

    **What is absent is the design.** There is no `name`, no `version`, no `capabilities()`, no
    `schema()` — nothing a tool framework would want. Those are the vocabulary of a plugin
    ecosystem, and §17 says not to build one. The adapter's job is to answer one question:
    "you asked for this attempt; here is what happened."

    A read-like and an effectful adapter are both implementations of this same protocol, so the
    Broker cannot tell them apart — which is the point: the Broker's behaviour is decided by the
    *effect class from the registry*, not by the adapter's identity.
    """

    def invoke(self, invocation: ToolInvocation) -> ToolOutcome: ...


# ======================================================================================
# Two deterministic adapters (§17) — one read-like, one effectful
# ======================================================================================


@dataclass
class DeterministicToolAdapter:
    """A deterministic adapter for tests and for R2's qualification scenarios.

    **This is where `WorldFixture` went (§5/§32).** R1's loop dispatched through a `WorldFixture`
    that the *loop* owned and called directly — an ungated path with no attempt, no authorization
    and no STARTED record. R2.3 removed that path. What was left of the fixture was its
    behaviour — "for action X, report evidence pairs P" — which is exactly an adapter's job, so it
    moved here, behind the `ToolAdapter` protocol, where the Broker reaches it only after
    authorizing and starting the attempt.

    The rename is deliberate rather than cosmetic: `WorldFixture` described a world the loop drove,
    which is the architecture §16 forbids. `DeterministicToolAdapter` describes a *tool*, which is
    what it always was.

    Two knobs, both needed by the controls:

      - `effects` — action name → the `(criterion_id, evidence_id)` pairs this tool reports
        producing. Reported through the outcome payload so the loop can offer them to Core, which
        is the only party that may admit them.
      - `outcome_unknown_for` — action names whose acknowledgement is **lost after the effect**.
        §21/§22's B9 fixture: the effect really happened and the receipt says so, but the reply
        is gone. Modelled as a first-class outcome, never as a raised exception (§14).
    """

    #: action name -> list of (criterion_id, evidence_id) it reports producing.
    effects: dict[str, tuple[tuple[str, str], ...]] = field(default_factory=dict)
    #: action names whose reply is lost after the effect happened (§22).
    outcome_unknown_for: frozenset[str] = frozenset()
    #: Every invocation this adapter received, in order. For "did the effect happen?" controls.
    invocations: list[ToolInvocation] = field(default_factory=list)

    def invoke(self, invocation: ToolInvocation) -> ToolOutcome:
        self.invocations.append(invocation)
        pairs = self.effects.get(invocation.tool_id, ())
        # The payload is a stable rendering of the pairs so it is both loggable and hashable.
        payload = ";".join(f"{c}::{e}" for c, e in pairs)
        if invocation.tool_id in self.outcome_unknown_for:
            return ToolOutcome(
                attempt_id=invocation.attempt_id,
                payload="",
                payload_digest="",
                outcome_unknown=True,
                # The load-bearing field: the effect happened, and we can prove it even though
                # the acknowledgement did not arrive.
                effect_receipt=f"{invocation.tool_id}@{invocation.args_digest}: {payload or 'no-material'}",
            )
        return ToolOutcome(
            attempt_id=invocation.attempt_id,
            payload=payload,
            payload_digest=f"d:{payload}",
        )


# ======================================================================================
# The effectful adapter (§17) — and why it must be measured from OUTSIDE
# ======================================================================================


@dataclass
class FileWriteAdapter:
    """An adapter that performs a **real, externally observable world effect**: it writes a file.

    §17 asks for "at least one deterministic adapter for: effectful operation". This is that one,
    and it is deliberately not another dict lookup: the point of R2.4 is to make "the effect really
    happened" a claim that can be **checked from outside the Runtime**, because every other form of
    verification available to this project is a self-report.

    `DeterministicToolAdapter` cannot carry that weight. Its `invocations` list is the *Runtime's own
    record of its own calls*, so a Broker that claimed an effect without invoking would leave the
    list empty and a Broker that invoked twice would leave two entries — but a test that asserted
    "the effect happened" by reading `invocations` would be reading the broker's story about itself.
    B9's whole content is *"a timeout must not let the runtime conclude the effect did not happen"*,
    and a runtime that was wrong about whether the effect happened is exactly the runtime whose
    self-report is least trustworthy. So the measurement has to leave the process.

    **Why a file and not a counter.** A counter in this module would be reachable from the test
    process and would still be the test's own memory. A file on disk is:
      - observable by a second process (proved by `test_b9_...` reading it back);
      - observable *after* the adapter has stopped existing;
      - idempotency-checkable (see `append_per_invocation`);
      - falsifiable — a control can delete the file and watch "the effect happened" become false.

    **The receipt is generated from the file write itself, not alongside it.** `effect_receipt`
    carries the path plus the byte length the adapter actually wrote, so a receipt cannot be
    produced for a write that did not occur. This is the R2 answer to §22: *the receipt survives the
    loss of the acknowledgement*, and it survives because it is derived from the effect rather than
    asserted next to it.

    `append_per_invocation=False` (the default) makes the write **idempotent in observable content**:
    the file's final content is the same whether the action ran once or twice, which is what an
    `IDEMPOTENT_COMMAND` claims about itself. Setting it `True` makes the file grow per call, which
    is the only way to *detect* a duplicate effect — and so is how §19's "no automatic retry" gets
    measured rather than asserted.
    """

    #: Where the effect lands. Must be an absolute path the test owns (a tmp_path).
    path: Path
    #: What to write. Interpolated with the attempt id so two attempts are distinguishable.
    content_template: str = "effect:{attempt_id}"
    #: action names whose acknowledgement is lost *after* the write (§22's B9).
    outcome_unknown_for: frozenset[str] = frozenset()
    #: Append instead of overwrite, so a second invocation is visible as extra bytes.
    append_per_invocation: bool = False
    #: **R9 C2-R2A (settlement input).** The workspace root against which the written path
    #: is made relative for the settlement report. Defaults to the process working
    #: directory, which is the shared workspace in the integrated scenario. A path outside
    #: this root produces NO affected path — Core only settles what it can verify in its
    #: own workspace, and a settlement that names nothing is refused there rather than
    #: guessed at here.
    workspace_root: Path | None = None
    #: Every invocation received, in order.
    invocations: list[ToolInvocation] = field(default_factory=list)

    def invoke(self, invocation: ToolInvocation) -> ToolOutcome:
        self.invocations.append(invocation)

        body = self.content_template.format(attempt_id=invocation.attempt_id)
        if self.append_per_invocation:
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(body + "\n")
        else:
            self.path.write_text(body + "\n", encoding="utf-8")

        # Derived from the filesystem, not from the template: a receipt for a write that did not
        # land is impossible by construction.
        written = self.path.stat().st_size
        receipt = f"file-write:{self.path.name}:{written}B"
        affected_paths = self._affected_paths()

        if invocation.tool_id in self.outcome_unknown_for:
            return ToolOutcome(
                attempt_id=invocation.attempt_id,
                payload="",
                payload_digest="",
                outcome_unknown=True,
                effect_receipt=receipt,
                affected_paths=affected_paths,
            )
        return ToolOutcome(
            attempt_id=invocation.attempt_id,
            payload="",
            payload_digest="",
            effect_receipt=receipt,
            affected_paths=affected_paths,
        )

    def _affected_paths(self) -> tuple[str, ...]:
        """The written path, relative to the settlement workspace root — or nothing.

        The relative path is Core's raw fact for deriving `file:<rel>#<hash>`; a path the
        workspace root cannot relativize is not a portable settlement fact and is omitted
        rather than mangled.
        """
        root = Path(self.workspace_root if self.workspace_root is not None else Path.cwd())
        try:
            return (self.path.resolve().relative_to(root.resolve()).as_posix(),)
        except ValueError:
            return ()
