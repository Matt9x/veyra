"""The ModelAdapter seam — one narrow interface, and nothing provider-specific above it.

The owner's §11 ruling:

    "One provider adapter only. Prefer a deterministic/scripted provider first. If a real
     model adapter is necessary: one provider, one narrow interface. No provider-specific
     semantics may leak into kernel types."

**The narrowness is the design.** The adapter returns a `Proposal` — a *suggestion* in the
Runtime's own vocabulary — and never a provider's native object. There is no `messages` param,
no `tools` param, no `temperature`, no `stream`, no finish-reason: those are the vocabulary of
one vendor, and admitting them here is how a kernel acquires a provider.

Since R4 the input side is equally narrow and, more importantly, **derived**: the adapter is handed
one compiled context frame (`ModelTurnInput.context`) rather than a hand-assembled summary of the
Runtime's state. It cannot inspect the log, cannot read Core, cannot see another adapter's output, and
cannot ask the Runtime for a second opinion about what to do — the frame is the only channel.

The scripted adapter is the only R1 implementation. A real provider would be a second
implementation of the same three-method interface, and R7 owns that.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import TYPE_CHECKING, Protocol, Sequence

if TYPE_CHECKING:  # pragma: no cover - import cycle guard, resolved only for type checkers
    from .context import CompiledContext

from .tool_args import ToolCallArgs  # noqa: E402  (kept below the TYPE_CHECKING block deliberately)

# ======================================================================================
# What the model may propose. Closed, and deliberately small.
# ======================================================================================


class ProposalKind(str, Enum):
    """The only three things a model turn may produce in R1.

    Note the vocabulary. A model **proposes**; it does not *act*, *verify* or *complete*.
    `PROPOSE_FINISH` is named after Core's own `ActorDecisionKind` value (`contracts.py:37`)
    because the proposal/decision asymmetry must survive all the way to the wire.
    """

    TOOL_CALL = "TOOL_CALL"
    REQUEST_INPUT = "REQUEST_INPUT"
    PROPOSE_FINISH = "PROPOSE_FINISH"


@dataclass(frozen=True)
class Proposal:
    """A suggestion. Carries no authority, and no verdict.

    `args_digest` rather than raw args: the digest is what duplicate detection runs on, and
    keeping only the digest here prevents a provider from smuggling structured state upward
    through an untyped field.

    **`resource` is R6.3's one addition**, and it exists because a scope must be checkable. A
    delegation's `DelegationScope` restricts *paths* as well as tools (brief §22), and a path
    restriction cannot be evaluated against a tool id — the proposal has to say **which resource it
    means**. The child execution originally passed the tool name as the resource, which made every
    delegated read fail its path check; that defect is recorded in
    `docs/r6/R6.3-BOUNDED-CHILD-EXECUTION.md` §4 because it is the kind of mistake the attenuation
    gate exists to surface rather than hide.

    Leaving it empty is the honest default: a proposal that names no resource is never checked
    against a path set (and, importantly, never *passes* one by being unparseable) — the scope's
    tool-id and effect-class rules still apply in full. It is deliberately a plain string and not a
    structured object: the ABI's own vocabulary for a tool argument is a body digest, and inventing
    a richer type here would be the provider-specific leak this seam exists to prevent.
    """

    kind: ProposalKind
    #: A stable identifier for the proposed action, e.g. a tool name.
    action: str = ""
    args_digest: str = ""
    #: The resource this action means (a path, a table, a key). `""` = the proposal names none.
    resource: str = ""
    #: Free-form model reasoning, for the log only. Never parsed for control flow.
    rationale: str = ""
    #: **DD1.** The tool call's arguments, carrying their own derived digest. When supplied, it is
    #: authoritative over `args_digest` and the caller must not set both to different values.
    #:
    #: Why an arguments channel now exists at all: DD1 §3 asks for real tools (`read_file`,
    #: `grep`, `apply_patch`, `run_command`), and an adapter cannot read a file or run a command
    #: without the path, pattern, content or argv. Before DD1 the chain carried only the digest,
    #: and the one real tool worked around it by having `run_hello_effect` build the body locally
    #: while the adapter was configured with the same literals elsewhere -- the two agreed only
    #: because an author kept them in step.
    #:
    #: The original objection to carrying arguments is preserved, not discarded: `adapter.py`'s
    #: header warns that a free-form field lets "a provider smuggle structured state upward". That
    #: is answered by constraining *direction and use* rather than by omission -- `args` flows
    #: **down only**, and no Runtime control-flow decision may read it. Effect class comes from the
    #: registry, permission from Core, completion from Core; `args` reaches the adapter and stops.
    call: "ToolCallArgs | None" = None

    def __post_init__(self) -> None:
        """Make `args_digest` and `call` unable to disagree.

        Two ways in, one invariant out:

        * **`call` supplied** -- it wins. `args_digest` is overwritten with `call.digest`, so a
          caller that passes a stale or mismatched digest cannot smuggle body A under the digest
          of body B. This is the DD1 guarantee: the digest is derived from the arguments rather
          than asserted beside them.
        * **`call` absent** -- nothing changes. Every pre-DD1 call site keeps its explicit
          `args_digest` and its exact current behaviour, including `args_digest=""`.

        The asymmetry is deliberate: deriving from nothing would rewrite a hundred existing call
        sites' digests to the digest of `{}` and quietly re-bind them.
        """
        if self.call is not None and self.call.digest != self.args_digest:
            object.__setattr__(self, "args_digest", self.call.digest)


@dataclass(frozen=True)
class ModelTurnInput:
    """What the adapter is given: **the compiled context frame**, and nothing else.

    **R4 §17/§42/§43 replaced this type's shape.** From R1 to R3.7 it carried three fields the loop
    assembled inline — `frontier_digest_summary`, `requested_step`, `recent_actions` — which made the
    model's input a second, lossy representation of the task rather than a projection of it. The
    measurement is in `docs/r4/R4-1-RED-MEASUREMENTS.md`: the bytes were one line of frontier keys, and
    they carried no criterion evidence method, no `must_not_modify`, no task or authority revision, no
    gate reason, no unsettled status, and no observation material at all.

    The compiled frame is now the only thing that crosses this seam. The retired fields are *derived*
    inside it rather than passed as parallel summaries: the scheduled step and the frontier live in
    Z2, the recent actions in Z4, the protected task material in Z1. §43's preference is honoured
    literally — the duplicate representation is retired, not kept beside the compiler, and a structural
    control (`tests/structural/test_r4_one_model_input_path.py`) proves there is exactly one
    production construction site.
    """

    run_id: str
    #: Turn counter, so a scripted adapter can be deterministic without a global.
    turn: int
    #: The compiled frame. The adapter sees bytes and their hashes; it cannot reach the Frontier, the
    #: log, Core or another adapter's output, because this type has no path to any of them.
    context: "CompiledContext"

    @property
    def text(self) -> str:
        """The provider-neutral bytes of the compiled frame."""
        return self.context.text

    def with_vision(self, images: tuple, advice: tuple[str, tuple[str, ...]]) -> ModelTurnInput:
        if images:
            return _VisionTurnInput(self.run_id, self.turn, self.context, *advice, images)
        return self.with_advisory(*advice)

    def with_advisory(self, data: str, echoes: tuple[str, ...]) -> ModelTurnInput:
        if not data:
            return self
        return _AdvisoryTurnInput(self.run_id, self.turn, self.context, data, echoes)


@dataclass(frozen=True)
class _AdvisoryTurnInput(ModelTurnInput):
    """The original frame and transient data for Native V2's dynamic user slot."""

    advisory_data: str = field(repr=False)
    advisory_echoes: tuple[str, ...] = field(repr=False)


@dataclass(frozen=True)
class _VisionTurnInput(_AdvisoryTurnInput):
    """Host-verified in-memory images for the single dynamic user item."""

    images: tuple = field(repr=False)


class ModelAdapter(Protocol):
    """The narrow interface. Three methods, and a provider is one implementation of them.

    A `Protocol` rather than an ABC so a test double needs no inheritance — but more
    importantly so the *shape* is minimal. Every method here is a question the Runtime asks;
    none of them lets a provider tell the Runtime what to do with its answer.
    """

    def name(self) -> str: ...

    def propose(self, turn_input: ModelTurnInput) -> Proposal: ...


# ======================================================================================
# The scripted adapter — R1's only implementation
# ======================================================================================


@dataclass(frozen=True)
class ScriptedTurn:
    """One pre-declared turn. The R1 substitute for a model.

    A `ScriptedTurn` is a `Proposal` *plus* the fixture-only payload the scripted world reads
    (`produces`). Attribute reads for anything the wrapped proposal carries (`kind`, `action`,
    `args_digest`, `rationale`) delegate to it, so a scripted adapter satisfies the
    `ModelAdapter.propose -> Proposal` contract without the loop knowing a fixture type exists.
    The delegation is read-only and one level deep — it is not a general proxy.
    """

    proposal: Proposal
    #: Optional: a value to report as the observation for a TOOL_CALL. The scripted world
    #: fixture interprets this; it is how B1 makes "useful progress" deterministic.
    produces: tuple[tuple[str, str], ...] = ()

    def __getattr__(self, item: str) -> object:
        # Only reached when normal lookup fails, so real fields always win.
        return getattr(self.proposal, item)


class ScriptedModelAdapter:
    """A deterministic "model". No network, no provider, no randomness.

    This is deliberately the *first* adapter, per the owner's §11 ("Prefer a
    deterministic/scripted provider first"). Everything the loop does is therefore reproducible,
    which is what makes B1/B5 qualification meaningful rather than anecdotal.

    **The scripted model cannot propose a completion that Core will accept.** It can propose
    `PROPOSE_FINISH` as often as it likes; acceptance depends on evidence the scripted turns
    either produce or do not. That asymmetry is what B5 exercises.
    """

    def __init__(self, turns: Sequence[ScriptedTurn], *, name: str = "scripted") -> None:
        self._turns = list(turns)
        self._name = name
        self._index = 0

    def name(self) -> str:
        return self._name

    def propose(self, turn_input: ModelTurnInput) -> Proposal:
        """Return the next scripted turn; repeat the last one once exhausted.

        Repeating rather than raising is deliberate: a model that has run out of ideas does not
        raise, it produces another attempt. The Runtime's churn detector is what notices, which
        keeps the termination logic in the Runtime rather than in the adapter.
        """
        if not self._turns:
            raise ValueError("scripted adapter has no turns; refusing to invent one")
        idx = min(self._index, len(self._turns) - 1)
        self._index += 1
        return self._turns[idx]

    def produces_for(self, turn: int) -> tuple[tuple[str, str], ...]:
        if not self._turns:
            return ()
        idx = min(turn, len(self._turns) - 1)
        return self._turns[idx].produces


class ModelV2Adapter(Protocol):
    """Explicit provider-neutral v2 contract; legacy ModelAdapter remains unchanged."""
    contract_version: int
    def next_turn(self, turn_input: ModelTurnInput) -> "ModelTurnResult": ...

from .model_turns import ModelTurnResult, ModelAction
