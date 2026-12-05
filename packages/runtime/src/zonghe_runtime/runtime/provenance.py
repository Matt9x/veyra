"""R9 Mechanism B — the Provenance-Sealed Effect Class.

**The gap this closes.** Effect class today is a *declaration* on the tool registration
(`tools.py` `ToolRegistration.effect_class`, §9) that Core confirms. But Core confirms the
declaration against the *tool*, not against the *arguments on this call*. A `rm -rf` registered
as `IDEMPOTENT_COMMAND` is safe only while its path is a path the Runtime and the principal trust.
When that path was read off a scraped web page, the same declared class is a live hazard: the
effect class answers "may this be repeated / how is it settled", and injected content is precisely
the thing that makes "repeatable" false.

**What this module adds — and the one line it will not cross.** A new observation attribute,
`source_class`, stamped by the tool adapter *when the observation is produced*, plus a
`provenance_seal` that lists the observation ids whose material fed a TOOL_CALL's arguments. The
Runtime then *suggests* an effect-class upgrade and stops. It does **not** re-grade, it does
**not** block, and it does **not** look at content.

That boundary is constitutional and is load-bearing:

* **C4 (no second truth).** Effect grading and settlement class are Core's ("What the Runtime
  explicitly does not own": *"effect grading and settlement classes"*). The Runtime may carry a
  fact about *where material came from* — that is tool-type metadata, not a verdict — but it may
  not recompute the grade. `suggest_effect_upgrade` returns a suggestion object; it never mutates
  the declared class and no code path here reads content to decide "is this an injection".
  "A web fetch returned it" vs "a local file read returned it" is a *tool type* fact, not an NLP
  judgement, which is exactly the line C4 draws between the first and second truth.
* **C7 (agent proposes; product observes; Core verifies).** `source_class` is stamped on an
  *observation* (a factual, not-yet-proof row from tool execution), never on the model's proposal.
  The model cannot set it; the adapter sets it at the moment the observation exists.
* **D11 (every mechanism enters with a negative control and a retirement condition).** This
  mechanism ships with the PS-NC1..PS-NC3 controls in
  `tests/contract/test_provenance_negative_controls.py` and a stated retirement condition in
  `docs/r9/R9-PROVENANCE-SEAL-DESIGN.md`. A mechanism with neither is an experiment, not a clause.
* **`docs/architecture/15-COGNITIVE-HEALTH-SIGNALS.md` §4 (the Sensorium question).** That
  document's inference — *"the runtime observes things it is competent to observe; everything
  else is Core's"* — is the shape here. The Runtime observes *provenance* (a fact it is
  competent to observe: which tool produced a row) and hands the *consequence* (does the effect
  class move?) to Core. Provenance is a sensor reading, not a health verdict.

**Why not block inside the Runtime (the ARGUS / ClawGuard divergence).** ARGUS (arXiv
2605.03378) and ClawGuard (arXiv 2604.11790) both build an influence-provenance graph and then
*act on it inside the runtime* — gating, rewriting, or stopping the call. Zonghe's shape is
deliberately the inverse: provenance is an *intrinsic attribute of the observation*, and the
authority action (re-grading an effect, refusing a replay, escalating to a human) happens inside
Core's existing settlement lifecycle, where effect grading already legally lives. The Runtime
does not acquire a second gate; it attaches a label and files a suggestion. See
`docs/r9/R9-PROVENANCE-SEAL-DESIGN.md` §"Differentiation".

**What this module is NOT.** It contains no `VerificationConclusion`, no `Phase.DONE`, no
`verified`/`passed`/`complete` boolean (C1). `UpgradeSuggestion` is a *proposal to Core*, named as
such; nothing here can move the run toward DONE.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Mapping, Optional, Tuple

from .effect_class import EffectClass

# Re-exported so callers need one import site for the provenance vocabulary.
__all__ = [
    "SourceClass",
    "ProvenanceSeal",
    "UpgradeSuggestion",
    "classify_source",
    "suggest_effect_upgrade",
]


# ======================================================================================
# The new observation attribute: `source_class`
# ======================================================================================


class SourceClass(str, Enum):
    """Where an observation's material came from. **Four values, closed.**

    This is an *additive* dimension on top of the observation-origin work already recorded in
    `R9-C2R1-OBSERVATION-ORIGIN-CONTRACT.md` and `R9-C2-PROVENANCE-REPIN.md`. Those two documents
    own the *identity/authority* origin of an observation (who authorized it, under which pin,
    which run). They do not own *which kind of source the material flowed through* — the
    trusted-vs-untrusted tool axis. This enum is that axis, and it deliberately does not rename or
    reuse any field from those contracts: a parallel field would be a second truth, a renamed field
    would smuggle a new meaning under an old name. It is a new attribute because it answers a new
    question.

    The four values, and who stamps them:

    * `USER_DIRECTED` — the parameter is the principal's own instruction (a path the user typed).
      Stamped by the proposal/authorization path, never by a tool.
    * `SYSTEM_DERIVED` — the Runtime derived it itself (a ref projected from its own log).
      Stamped by the Runtime's projection layer.
    * `TOOL_RETURNED_TRUSTED` — returned by a trusted local tool (a local file read). Stamped by
      the tool adapter via `classify_source`.
    * `TOOL_RETURNED_UNTRUSTED` — returned by an untrusted tool (a web scrape, a web page, an
      external API). Stamped by the tool adapter via `classify_source`.

    The Runtime never inspects the *content* to decide which bucket a row falls into. "Local file
    read" vs "web fetch" is a fact about the *tool's registration metadata*, not about the bytes —
    that is the C4 line, and it is why this classification is safe to do Runtime-side.
    """

    USER_DIRECTED = "USER_DIRECTED"
    SYSTEM_DERIVED = "SYSTEM_DERIVED"
    TOOL_RETURNED_TRUSTED = "TOOL_RETURNED_TRUSTED"
    TOOL_RETURNED_UNTRUSTED = "TOOL_RETURNED_UNTRUSTED"


#: Trust ranking for the *parameter chain*. Higher = less trusted = the worst (most conservative)
#: reading the chain deserves. The chain is only as trustworthy as its least-trusted link, so the
#: "worst" of a seal is the maximum of these ranks. `USER_DIRECTED` ranks lowest because the
#: principal's own instruction is the trust anchor; `TOOL_RETURNED_UNTRUSTED` ranks highest
#: because attacker-influenceable content is the hazard this whole mechanism exists to surface.
_TRUST_RANK: Mapping[SourceClass, int] = {
    SourceClass.USER_DIRECTED: 1,
    SourceClass.SYSTEM_DERIVED: 2,
    SourceClass.TOOL_RETURNED_TRUSTED: 3,
    SourceClass.TOOL_RETURNED_UNTRUSTED: 4,
}


# ======================================================================================
# classify_source — the only tool-type judgement the Runtime is allowed to make
# ======================================================================================


def classify_source(tool_meta: Mapping[str, object]) -> SourceClass:
    """Classify the *returned material* of a tool by its **type metadata**, not its content.

    `tool_meta` is the registration-time description of the tool being called. The only key this
    function reads is ``trust``:

    * ``{"trust": "trusted"}``  → `TOOL_RETURNED_TRUSTED` (e.g. a local file read).
    * anything else               → `TOOL_RETURNED_UNTRUSTED`.

    The fail-closed direction is deliberate (C4 / 15-doc §4: uncertainty reads as refusal, not as
    permission). A tool whose trust value is missing, misspelled, or unrecognized is treated as
    untrusted rather than trusted: over-labelling a row as untrusted costs an upgrade suggestion,
    under-labelling it costs an injected command. The asymmetry is the point.

    This is *not* prompt-injection detection and contains no NLP. It cannot say "this fetched
    string looks malicious"; it can only say "this string came from a tool we registered as
    untrusted", which is metadata.
    """
    if tool_meta.get("trust") == "trusted":
        return SourceClass.TOOL_RETURNED_TRUSTED
    return SourceClass.TOOL_RETURNED_UNTRUSTED


# ======================================================================================
# ProvenanceSeal — what a TOOL_CALL envelope must carry
# ======================================================================================


@dataclass(frozen=True)
class ProvenanceSeal:
    """The provenance of one TOOL_CALL's *argument chain*.

    A TOOL_CALL's arguments were assembled from earlier observations (a path read from a file, a
    ref projected from the log, a string scraped from the web). The seal names those observations
    and, in parallel, the `SourceClass` each one was stamped with when it was produced. It does not
    carry the argument bytes, their digest, or any verdict — only the ids and the provenance
    metadata Core needs to *consume* the seal.

    `worst_source_class` is **derived**, not asserted: it is the least-trusted member of
    `source_classes`. The parameter chain is only as trustworthy as its worst link, so a single
    `TOOL_RETURNED_UNTRUSTED` observation anywhere in the chain makes the whole chain untrusted.
    An empty chain (a TOOL_CALL whose arguments are pure literals, or which references no prior
    observation) derives to `USER_DIRECTED`: vacuously, there is no untrusted material in it.
    """

    #: The observation ids whose material fed this call's arguments. Causal refs, not content.
    observation_ids: Tuple[str, ...]
    #: The `SourceClass` each referenced observation was stamped with, index-aligned to
    #: `observation_ids`. Stamped at observation-production time by the adapter; never invented
    #: here.
    source_classes: Tuple[SourceClass, ...]

    def __post_init__(self) -> None:
        # The two tuples MUST stay aligned. A seal whose ids and classes disagree would let Core
        # re-derive the wrong worst class, and that is exactly the silent defect a shape check
        # exists to prevent (the same reason `extra="forbid"` is chosen over validation elsewhere).
        if len(self.observation_ids) != len(self.source_classes):
            raise ValueError(
                "ProvenanceSeal: observation_ids and source_classes must be index-aligned, "
                f"got {len(self.observation_ids)} ids and {len(self.source_classes)} classes"
            )

    @property
    def worst_source_class(self) -> SourceClass:
        """The least-trusted source on the chain. Empty chain ⇒ vacuously trusted."""
        if not self.source_classes:
            # No observation fed the arguments: there is no untrusted material to fear. Read as
            # the most-trusted member, so a literal-argument call never triggers an upgrade.
            return SourceClass.USER_DIRECTED
        return max(self.source_classes, key=lambda s: _TRUST_RANK[s])

    def to_dict(self) -> dict:
        """The durable/wire shape. Closed: exactly the fields Core is proposed to consume."""
        return {
            "observation_ids": list(self.observation_ids),
            "source_classes": [s.value for s in self.source_classes],
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> "ProvenanceSeal":
        """Rebuild a seal from `to_dict`'s output. The round-trip is asserted by PS-NC.

        Unknown source-class strings raise rather than default: a seal that deserializes an
        unrecognized origin would silently relabel untrusted material, which is the failure the
        fail-closed ranking exists to prevent.
        """
        ids = tuple(str(x) for x in (data.get("observation_ids") or ()))
        classes = tuple(SourceClass(str(x)) for x in (data.get("source_classes") or ()))
        return cls(observation_ids=ids, source_classes=classes)


# ======================================================================================
# UpgradeSuggestion — a PROPOSAL to Core. Never an execution.
# ======================================================================================


@dataclass(frozen=True)
class UpgradeSuggestion:
    """*Runtime's local record* that an untrusted-sourced effect should be re-graded upward.

    This is the entire extent of the Runtime's authority: it files a suggestion. It does not
    change `effect_class` (that field stays the declared value on the attempt and on the envelope),
    it does not refuse the call, and it does not block. The actual upgrade — the move from
    `IDEMPOTENT_COMMAND` to `NON_IDEMPOTENT_COMMAND` in the settlement lifecycle — is Core's
    authority action, exactly where the constitution says it must live ("What the Runtime
    explicitly does not own: effect grading and settlement classes").
    """

    declared_class: EffectClass
    suggested_class: EffectClass
    #: A human-readable reason for the 03:00 log. Logged, never parsed for control flow.
    reason: str
    worst_source_class: SourceClass
    observation_ids: Tuple[str, ...]


#: The declared classes whose *repeatability / reconcile-by-hash* assumption is invalidated the
#: moment an argument can be attacker-controlled. `IDEMPOTENT_COMMAND` claims "safe to repeat /
#: probe"; `RECONCILABLE_WRITE` claims "the before/after hash tells us what happened". Both
#: assume the *parameters* are not chosen by an adversary. Untrusted tool-returned material in the
#: chain breaks that assumption, so both are candidates for the conservative upgrade.
#:
#: `PURE_READ` is not here: a read has no world effect, and even attacker-chosen read arguments
#: cannot mutate anything (the injection risk is downstream, and that is Core's to interpret).
#: `NON_IDEMPOTENT_COMMAND` and `UNKNOWN` are already at the conservative end (no-auto-retry /
#: require-human), so there is nothing to upgrade *to*.
_UPGRADE_TRIGGER_CLASSES: frozenset[EffectClass] = frozenset(
    {
        EffectClass.IDEMPOTENT_COMMAND,
        EffectClass.RECONCILABLE_WRITE,
    }
)


def suggest_effect_upgrade(
    declared_class: EffectClass, seal: Optional[ProvenanceSeal] = None
) -> Optional[UpgradeSuggestion]:
    """Return an *upgrade suggestion* when the parameter chain is untrusted; else `None`.

    **This function never mutates anything and never re-grades.** It is pure:
    `(declared_class, seal) -> Optional[UpgradeSuggestion]`. The returned suggestion names the
    more conservative class; the caller grades no effect until Core acts.

    The rule, stated because the negative control depends on it:

    * no seal ⇒ no suggestion (the call's provenance is unknown-to-the-Runtime, and the Runtime
      does not invent a provenance it was not given);
    * the chain's worst source is not `TOOL_RETURNED_UNTRUSTED` ⇒ no suggestion;
    * the declared class is not one whose repeatability assumes trusted parameters ⇒ no
      suggestion (PS-NC3: a `USER_DIRECTED` path triggers nothing);
    * otherwise ⇒ suggest moving the declared class up to `NON_IDEMPOTENT_COMMAND`
      (`NO_AUTO_RETRY`), the conservative end, so the effect can neither be auto-replayed nor
      hash-reconciled against attacker-controlled arguments.
    """
    if seal is None:
        return None
    if seal.worst_source_class is not SourceClass.TOOL_RETURNED_UNTRUSTED:
        return None
    if declared_class not in _UPGRADE_TRIGGER_CLASSES:
        return None
    return UpgradeSuggestion(
        declared_class=declared_class,
        suggested_class=EffectClass.NON_IDEMPOTENT_COMMAND,
        reason=(
            f"parameter chain contains untrusted tool-returned material "
            f"(worst={seal.worst_source_class.value}); declared {declared_class.value} assumes "
            f"repeatable/reconcilable parameters, which injected content can defeat — suggest "
            f"Core re-grade to {EffectClass.NON_IDEMPOTENT_COMMAND.value}"
        ),
        worst_source_class=seal.worst_source_class,
        observation_ids=seal.observation_ids,
    )
