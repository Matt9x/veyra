"""The one semantic source for criterion-evidence locator resolution (R9 C2-R0).

**Why this module exists.** `AgentRunner._bind_evidence` was the only implementation of "a finish
claim names a locator; Core resolves that locator against the observations Core itself holds, and
mints the `EvidenceRecord` from what the observation says." Every other consumer that needs the same
answer had to either call a private runner method or re-implement the rule, and the first production
ZR-ABI peer did the latter: it derived criterion/evidence pairings by splitting a transport field on
`":"` (`zr_abi.py` at `173ae87`), which is a *string heuristic on an identifier*, not locator
resolution. Measured consequence: an id of the form `"file:app.py"` was read as "criterion `file`,
evidence `app.py`", and the peer then minted `EvidenceRecord`s with a literal
`env_fingerprint="zr-abi"` that Core's own ADR-0036 partition refuses. The heuristic produced
evidence that could never be admissible, while looking like evidence.

**The rule, unchanged.** Nothing here alters admissibility, verdicts, criteria, or the gate order.
This is a behaviour-preserving extraction of `runner.py:3917-4004`: the matching, the newest-first
ordering, the declared-method preference, and the fields the minted record takes from the
observation. Two consumers now read one source:

  * `veritas.runner.AgentRunner` (delegates; its own tests are the regression net), and
  * `veritas.zr_abi` (the framed-stdio peer), which resolves a Guest's *claim* exactly the way the
    runner resolves the actor's claim.

**Identifiers are opaque here.** No function in this module parses an identifier to decide what a
fact means. `locator_matches` compares a *claimed locator* against *locators Core recorded*, which
is a matching rule over locator grammar Core owns (`file:` / `patch:` / `invocation:`), not a
spelling test on an id. A field the transport carries for correlation is never consulted.

**R9 C2-R0, second pass: the field is gone, not just unread.** `ABI/0.3` removed the `record_event`
operation, and `core_event_id` was its payload field. `zr_abi` therefore reads no correlation
identifier at all now, which is why this module's docstring above is a *history* of the defect rather
than a description of live code: the input the heuristic consumed has left the protocol
(`docs/r9/R9-C2R0-ABI-0.2-RECORD-EVENT-AUTHORITY-FINDING.md`).
"""

from __future__ import annotations

from typing import Any, Iterable

from .contracts import EvidenceRecord, Observation, TaskSpec
from .evidence_validity import EvidenceContext
from .verifier import _declared_evidence_sources

__all__ = [
    "EvidenceResolution",
    "bind_evidence",
    "locator_matches",
    "observations_from",
    "resolve_claims",
    "split_known_refs",
]

#: A resolved claim: the reference the caller named, and the (observation, locator) pair Core
#: actually matched it to -- or `None` when nothing Core holds answers to it.
ResolvedClaim = tuple[str, tuple[Observation, str] | None]


class EvidenceResolution(dict):
    """`{criterion_id: [EvidenceRecord, ...]}`, with the unresolved claims kept beside it.

    Subclassing `dict` is what lets this be handed straight to `RuleVerifier.verify` (which consumes
    a mapping of criterion to records) while still carrying the per-claim answer the peer must report
    as a residual deficit. `unresolved` is a list of `(criterion_id, reference)` pairs in the order
    they were requested. It is *derived from matching*, never from parsing the reference.
    """

    def __init__(self, *args: Any, unresolved: list[tuple[str, str]] | None = None) -> None:
        super().__init__(*args)
        self.unresolved: list[tuple[str, str]] = list(unresolved or ())


def split_known_refs(
    spec: TaskSpec, requested: dict[str, list[str]]
) -> tuple[dict[str, list[str]], list[str]]:
    """Partition a finish proposal's evidence keys into named and phantom criteria.

    Moved verbatim from `runner.py:736-747` (ADR-0040 T8): the gates iterate the spec's own ids, so a
    key naming a criterion that was never written was neither checked nor refused -- it was just
    remembered as evidence for a name nobody supplied. Refusing it keeps "which name does this proof
    answer to" answerable after the fact, which is the whole question the gates ask.
    """
    known = {criterion.criterion_id for criterion in spec.success_conditions}
    phantoms = sorted(set(requested) - known)
    kept = {key: value for key, value in requested.items() if key in known}
    return kept, phantoms


def locator_matches(requested: str, actual: str, observation: Observation) -> bool:
    """Does the locator Core recorded for this observation answer to the locator being claimed?

    Moved verbatim from `runner.py:3987-4004`. The order of the clauses is the rule; it is not
    incidental and nothing here is a default branch.
    """
    if requested == observation.invocation_id:
        return True
    if requested == actual or actual.startswith(requested + "#"):
        return True
    if requested.startswith("file:") and actual.startswith("file:"):
        requested_path = requested[5:].split("#", 1)[0]
        actual_path = actual[5:].split("#", 1)[0]
        requested_path = requested_path.split(":", 1)[0]
        return requested_path == actual_path
    if actual.startswith("file:"):
        actual_path = actual[5:].split("#", 1)[0]
        return actual_path in requested or requested.endswith(actual_path)
    if actual.startswith("patch:"):
        actual_path = actual[6:].split("#", 1)[0]
        return actual_path in requested or requested.endswith(actual_path)
    return False


def _match_one(
    reference: str, declared: frozenset[str], chronological: list[Observation]
) -> tuple[Observation, str] | None:
    """The scan for one claimed reference: newest acceptable match, else newest fallback.

    Rules preserved from `runner.py:3944-3966`:
      * `chronological` is newest-first, so the first hit is the most recent;
      * a match whose observation's own tool is in the criterion's declared evidence sources
        *outranks* recency -- the scan stops at the first such match;
      * a match the declared method does not accept is kept only as a fallback, and only the newest
        such fallback is kept;
      * an empty declared set makes every match acceptable immediately.
    """
    accepted: tuple[Observation, str] | None = None
    fallback: tuple[Observation, str] | None = None
    for observation in chronological:
        locators = list(observation.evidence_refs)
        if reference == observation.invocation_id:
            locators.append(f"invocation:{observation.invocation_id}")
        hit = next(
            (locator for locator in locators if locator_matches(reference, locator, observation)),
            None,
        )
        if hit is None:
            continue
        if not declared or observation.tool in declared:
            accepted = (observation, hit)
            break
        if fallback is None:
            fallback = (observation, hit)
    return accepted or fallback


def resolve_claims(
    spec: TaskSpec, observations: Iterable[Observation], requested: dict[str, list[str]]
) -> dict[str, list[ResolvedClaim]]:
    """Resolve each claimed reference to the observation that answers it, or to `None`.

    This is the matcher that `bind_evidence` runs; it is public because a consumer that must report
    *which claims went unanswered* needs the per-claim answer, and re-deriving it somewhere else is
    how the colon-split heuristic was born.
    """
    chronological = list(reversed(list(observations)))
    method_by_criterion = {
        criterion.criterion_id: _declared_evidence_sources(criterion.evidence_method)
        for criterion in spec.success_conditions
    }
    resolved: dict[str, list[ResolvedClaim]] = {}
    for criterion_id, references in requested.items():
        declared = method_by_criterion.get(criterion_id) or frozenset()
        resolved[criterion_id] = [
            (reference, _match_one(reference, declared, chronological))
            for reference in references
        ]
    return resolved


def bind_evidence(
    spec: TaskSpec,
    state: Any,
    observations: Iterable[Observation],
    requested: dict[str, list[str]],
    artifact_ref: str,
) -> EvidenceResolution:
    """Bind a finish claim to the evidence Core holds. The canonical producer of `EvidenceRecord`.

    Behaviour-preserving with `AgentRunner._bind_evidence` (`runner.py:3917-3985`), including the
    per-criterion record index in `evidence_id`. Every minted field comes from the matched observation
    or from one judging context read once -- never from the request:

      * `source`          <- `observation.tool`           (what produced the observation)
      * `locator`         <- the matched locator Core recorded, not the claimed spelling
      * `content_hash`    <- `observation.data["content_hash"]`
      * `invocation_id`   <- `observation.invocation_id`
      * volatility / spec_version / env_fingerprint <- one `EvidenceContext` (ADR-0036)
    """
    observations = list(observations)
    # One context per bind (runner.py:3920-3923): records bound in the same pass must not disagree
    # about which machine they were observed on.
    context = EvidenceContext.current(spec.spec_version)
    resolved = resolve_claims(spec, observations, requested)
    bound = EvidenceResolution()
    unresolved: list[tuple[str, str]] = []
    for criterion_id, claims in resolved.items():
        records: list[EvidenceRecord] = []
        for reference, chosen in claims:
            if chosen is None:
                # runner.py:3967-3968: no match binds nothing. It is reported, never substituted.
                unresolved.append((criterion_id, reference))
                continue
            observation, locator = chosen
            content_hash = observation.data.get("content_hash")
            records.append(
                EvidenceRecord(
                    evidence_id=f"ev-{observation.invocation_id}-{len(records)}",
                    run_id=state.run_id,
                    source=observation.tool,
                    locator=locator,
                    artifact_ref=artifact_ref,
                    criterion_id=criterion_id,
                    invocation_id=observation.invocation_id,
                    content_hash=content_hash,
                    **context.bindings(locator, content_hash),
                )
            )
        bound[criterion_id] = records
    bound.unresolved = unresolved
    return bound


def observations_from(store: Any, run_id: str) -> list[Observation]:
    """Rebuild the observations Core durably holds for one run, oldest first.

    The reconstruction rule is Core's own and already existed in `dailydriver._load_observations`
    (`dailydriver.py:2137-2143`): an observation is durable as a store row of type `OBSERVATION`
    whose payload is an `Observation`. This is where it stops being a private helper of one product
    surface, because a boundary that resolves locators needs the same read. It is a *read*: it mints
    nothing and decides nothing.
    """
    return [
        Observation.model_validate(event["payload"])
        for event in store.events(run_id)
        if event["event_type"] == "OBSERVATION"
    ]
