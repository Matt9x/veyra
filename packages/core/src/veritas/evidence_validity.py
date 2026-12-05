"""Whether a piece of evidence may enter the adjudication at all -- decided once, here.

Why this is a module and not a clause in each gate
-------------------------------------------------
Eleven gates each asking "is this fresh?" would produce eleven slightly different answers
and one shared illusion of coverage. The pre-fix measurement (see
``outputs/ADR-0036-MEASUREMENT-BASELINE-2026-09-20.md``) showed the failure mode exactly:
``EvidenceRecord.fresh`` existed, one gate read it, ten did not, and a report concluded
``PASS`` on proof captured under a superseded spec because no gate was ever asked to
compare spec bindings. The claim ``fresh=True`` was not a measurement; it was the
verified party vouching for itself, with a fail-open default.

So admissibility is evaluated once, against a context, before any gate sees the records:

    scope_valid AND spec_compatible AND environment_compatible AND freshness_valid

Each predicate is a comparison of a recorded binding against the current judging context,
never a self-declared flag. A record that cannot supply a binding is refused rather than
given a default -- the default was half of the original defect.

What deliberately is NOT here
-----------------------------
No clock except for ``VOLATILE_EXTERNAL``, and no global ``max_age`` constant at all
(ADR-0036 §9 rules it out). ``file X @ hash H`` does not become false because thirty
minutes passed; it becomes false when the hash, the scope, or the spec's meaning changes.
Expiring proof that cannot rot looks stricter while turning verification into noise, and
noise gets widened until it is worthless again.

The cost of that choice is stated rather than hidden: environment-bound evidence is
hostage only to the fingerprint digest, and the digest is coarse (OS, interpreter, node,
Qt). An environment-bound observation can therefore outlive a dependency change the
digest cannot see. Registered as D-6 in the defect table of
``outputs/ZONGHE-READY-FOR-RESUME-2026-09-20.md``.

Also separate on purpose: the desktop's ``ProjectionFreshness`` and
``DEFAULT_PROJECTION_TTL_S`` govern how long a *drawing* may stand (ADR-0028 decision 7:
"a display TTL only: it never extends any authority"). Nothing here reads them, and no
gate's verdict may change them.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime

from veritas.contracts import EvidenceRecord, EvidenceVolatility

#: The parts of a machine that an observation's *truth* depends on.
#:
#: ``environment.fingerprint()`` deliberately records more than this: it carries the
#: working directory, the stdout encoding, ``PYTHONDONTWRITEBYTECODE``, credential
#: presence and store policy, because a reproducible *measurement report* has to state
#: them. None of them changes what a test proved, and binding evidence to them would
#: refuse valid proof whenever an unrelated diagnostic variable moved -- strictness that
#: reads as safety while training the reader to widen the gate.
#:
#: ``git_available`` is absent because the digest is taken without the probe: commit
#: identity is already carried separately by the report, so letting it into the binding
#: would make "which branch was checked out" invalidate green evidence.
AUTHORITY_FIELDS = (
    "platform",
    "os_release",
    "python_executable",
    "python_version",
    "pyside6_available",
    "pyside6_version",
    "node_bin",
)


def authority_fingerprint() -> str:
    """Digest of the environment facts that evidence is an observation *of*.

    Producers and the verifier must call this same function: if the recorder and the
    judge computed the binding their own way, every record would look environment-drifted
    and the failure would surface as a suite that cannot verify anything.
    """
    from . import environment

    payload = environment.fingerprint(run_git_probe=False)
    selected = {key: payload.get(key) for key in AUTHORITY_FIELDS}
    return hashlib.sha256(
        json.dumps(selected, sort_keys=True, default=str).encode("utf-8")
    ).hexdigest()


def _parse_instant(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


@dataclass(frozen=True)
class EvidenceContext:
    """What is true *now*, on the machine doing the judging.

    ``now`` is supplied by the caller rather than read from the wall clock here: a
    validity rule that cannot be given a time cannot be tested at a time, and an
    undocumented dependency on ``datetime.now()`` inside a verdict is how a suite
    starts passing on Tuesday and failing on Wednesday.
    """

    spec_version: int
    env_fingerprint: str
    now: datetime | None = None

    @classmethod
    def current(cls, spec_version: int) -> "EvidenceContext":
        """The context a producer stamps with: this machine, under this spec.

        Producers and the verifier build their context from the same function so the
        bindings they write and the bindings they compare cannot be computed two ways.
        No instant is recorded here: only ``VOLATILE_EXTERNAL`` evidence is timed, and the
        producer of such evidence knows the moment of its own observation better than a
        generic helper ever could.
        """
        return cls(spec_version=spec_version, env_fingerprint=authority_fingerprint())

    def bindings(self, locator: str, content_hash: str | None = None) -> dict:
        """The ``EvidenceRecord`` kwargs that say where an observation came from.

        One function, because every producer that classified on its own was a separate
        freshness policy. Volatility follows the locator: an observation of a file at a
        hash is content-addressed proof, anything else is a claim about this environment.

        A producer that observed *remote* state must say so itself -- `volatility`,
        `observed_at` and `max_age_s` then belong to that producer, because nothing here
        can know how long somebody else's answer stays true.
        """
        return {
            "volatility": (
                EvidenceVolatility.CONTENT_ADDRESSED
                if locator.startswith("file:") and content_hash
                else EvidenceVolatility.ENVIRONMENT_BOUND
            ),
            "spec_version": self.spec_version,
            "env_fingerprint": self.env_fingerprint,
        }


@dataclass(frozen=True)
class Admissibility:
    """The four predicates and why. ``reasons`` names only the ones that failed."""

    scope_valid: bool
    spec_compatible: bool
    environment_compatible: bool
    freshness_valid: bool
    reasons: tuple[str, ...] = ()
    #: A record from an older spec is history, not a refutation. Labelling it keeps the
    #: migration visible: it must be re-observed, and nothing may read its absence as
    #: either a pass or a failure of the old run.
    historical_only: bool = False

    @property
    def admissible(self) -> bool:
        return (
            self.scope_valid and self.spec_compatible
            and self.environment_compatible and self.freshness_valid
        )

    @property
    def rejection(self) -> str:
        return "; ".join(self.reasons) or "admissible"


def _scope_valid(record: EvidenceRecord, context: EvidenceContext) -> tuple[bool, str | None]:
    """The record must name the thing it is an observation of.

    This is the loosest of the four predicates on purpose. Whether a ``file:`` locator
    still matches the artifact on disk is a real question with an existing owner -- the
    Final Goal Gate compares recorded content hashes against the workspace -- and asking
    it a second time here would refuse every record from a run whose observation carried
    no hash, turning a scope check into an unrelated outage. What must not be delegated
    is the binding itself: a record with no locator or no artifact refers to nothing.
    """
    if not record.locator:
        return False, "no locator: the record does not say what it observed"
    if not record.artifact_ref:
        return False, "no artifact_ref: the record is not bound to a workspace"
    return True, None


def _spec_compatible(record: EvidenceRecord, context: EvidenceContext) -> tuple[bool, str | None, bool]:
    if record.spec_version == context.spec_version:
        return True, None, False
    if record.spec_version < context.spec_version:
        return False, (
            f"captured under spec_version {record.spec_version}, judged under "
            f"{context.spec_version}: historical, needs re-observation"
        ), True
    return False, (
        f"captured under a newer spec_version {record.spec_version} than this build "
        f"understands ({context.spec_version})"
    ), False


def _environment_compatible(record: EvidenceRecord, context: EvidenceContext) -> tuple[bool, str | None]:
    """Every record is bound to the machine that produced it, whatever it claims.

    Environment-bound proof is what this predicate exists for, but a fingerprint mismatch
    refuses *any* record: if the machine changed, an observation whose volatility said
    "not environment bound" was mislabelled, and refusing is the only direction that
    cannot flatter the proposal.
    """
    if record.env_fingerprint != context.env_fingerprint:
        return False, (
            f"recorded on a different environment fingerprint "
            f"({str(record.env_fingerprint)[:12]}... != {str(context.env_fingerprint)[:12]}...)"
        )
    return True, None


def _freshness_valid(record: EvidenceRecord, context: EvidenceContext) -> tuple[bool, str | None]:
    """The clock is consulted for exactly one volatility class (ADR-0036 §4).

    ``VOLATILE_EXTERNAL`` is the only kind of observation that says something about a world
    that keeps moving without being looked at -- a remote answer, a service state. The
    other three are refused by a *comparison*, never by elapsed time: content-addressed
    proof by its hash, environment-bound proof by the fingerprint, spec-dependent proof by
    ``spec_version``. A global ``max_age`` over all of them was explicitly ruled out (§9),
    because it converts verification into noise that gets widened until it is worthless.
    """
    if record.volatility is not EvidenceVolatility.VOLATILE_EXTERNAL:
        return True, None
    observed = _parse_instant(record.observed_at)
    if observed is None:
        return False, f"unparseable or absent observed_at {record.observed_at!r}"
    if record.max_age_s is None:
        return False, "volatile_external evidence declares no max_age_s, so it cannot be shown current"
    if context.now is None:
        return False, "no judging clock supplied, so age cannot be evaluated"
    age = (context.now - observed).total_seconds()
    if age < 0:
        return False, f"observed_at is {abs(age):.0f}s in the future of the judging clock"
    if age > record.max_age_s:
        return False, f"volatile_external evidence is {age:.0f}s old, past its {record.max_age_s}s bound"
    return True, None


def assess(record: EvidenceRecord, context: EvidenceContext) -> Admissibility:
    """Decide once. Gates consume the result; they do not re-derive it."""
    reasons: list[str] = []
    scope_ok, scope_reason = _scope_valid(record, context)
    spec_ok, spec_reason, historical = _spec_compatible(record, context)
    env_ok, env_reason = _environment_compatible(record, context)
    fresh_ok, fresh_reason = _freshness_valid(record, context)
    for reason in (scope_reason, spec_reason, env_reason, fresh_reason):
        if reason:
            reasons.append(reason)
    return Admissibility(
        scope_valid=scope_ok,
        spec_compatible=spec_ok,
        environment_compatible=env_ok,
        freshness_valid=fresh_ok,
        reasons=tuple(reasons),
        historical_only=historical,
    )


@dataclass(frozen=True)
class Admitted:
    """A partition of evidence. The refused half stays visible, which is the point."""

    admissible: dict[str, list[EvidenceRecord]] = field(default_factory=dict)
    #: (criterion the record was offered for, the record, why it was refused).
    refused: list[tuple[str, EvidenceRecord, Admissibility]] = field(default_factory=list)

    @property
    def refusal_report(self) -> list[str]:
        return [
            f"{criterion_id}/{record.evidence_id}: {why.rejection}"
            for criterion_id, record, why in self.refused
        ]

    @property
    def historical(self) -> list[str]:
        """The refusals that are history rather than contradiction.

        Named separately because the reader's next action differs: a record refused for a
        scope or environment defect says the proposal is wrong, while a record left behind
        by a spec bump says only that the proof has to be gathered again. There is
        deliberately no in-place promotion API -- rewriting `spec_version` on an old
        record would manufacture the re-observation this path exists to demand.
        """
        return [
            f"{criterion_id}/{record.evidence_id}"
            for criterion_id, record, why in self.refused
            if why.historical_only
        ]


def partition(bound: dict[str, list[EvidenceRecord]], context: EvidenceContext) -> Admitted:
    """Filter once for every gate, and carry the refusals rather than dropping them.

    Evidence that vanishes silently is the failure this whole module exists to prevent:
    a gate that sees no evidence reports "missing", and the reader cannot tell a never
    gathered proof from a gathered-but-invalid one. The refused list is what lets the
    verifier say "gathered, but cannot be trusted" out loud.
    """
    admitted = Admitted()
    for criterion_id, records in bound.items():
        keep = []
        for record in records:
            verdict = assess(record, context)
            if verdict.admissible:
                keep.append(record)
            else:
                admitted.refused.append((criterion_id, record, verdict))
        admitted.admissible[criterion_id] = keep
    return admitted
