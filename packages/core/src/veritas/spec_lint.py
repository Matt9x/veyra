"""G0 spec lint: close the false-DONE entry that R2-att3 exposed.

R2-att3 (real beta, 2026-09-11): the operator spec mapped ONE aggregated
run_tests check to ALL four success criteria. The agent implemented one of four
requirements, bound the single passing check's evidence to every criterion, and
the Verifier -- correctly by its own rules -- declared DONE over a 25%-complete
task. The lint here makes that spec shape UNEXPRESSIBLE before a run starts.

Mechanical rules only (no NLP judgment about what a test "really" covers):

    L1  every verification check must declare at least one criterion_id
    L2  every declared criterion_id must exist in success_conditions
    L3  no duplicate criterion_id inside one check
    L4  a check may NOT cover ALL criteria while more than one criterion exists
        (the ambiguous blanket mapping that produced the false DONE)
    L5  every success criterion must be covered by at least one check

`spec_lint` returns a list of human-readable errors; an empty list means the
spec may run. This is a PRODUCT-side gate in the daily driver: it refuses to
start a task whose completion semantics cannot be distinguished.
"""

from __future__ import annotations

from .contracts import TaskSpec


def spec_lint(spec: TaskSpec) -> list[str]:
    errors: list[str] = []
    criteria = list(spec.success_conditions)
    known_ids = {c.criterion_id for c in criteria}

    if criteria and not spec.verification_plan and len(criteria) > 1:
        errors.append(
            "L5: multiple success criteria are declared with an EMPTY verification plan; "
            "completion would rest entirely on the actor's evidence binding. Declare at "
            "least one check or use --spec-file."
        )

    covered: set[str] = set()
    for check in spec.verification_plan:
        label = f"verification check '{check.check_id}'"
        ids = list(check.criterion_ids)
        if not ids:
            errors.append(f"L1: {label} declares no criterion mapping")
            continue
        seen: set[str] = set()
        for criterion_id in ids:
            if criterion_id not in known_ids:
                errors.append(f"L2: {label} maps to unknown criterion '{criterion_id}' (declared: {sorted(known_ids)})")
            if criterion_id in seen:
                errors.append(f"L3: {label} maps criterion '{criterion_id}' more than once")
            seen.add(criterion_id)
        if len(criteria) > 1 and known_ids and set(ids) >= known_ids:
            errors.append(
                f"L4: {label} covers ALL criteria ({sorted(ids)}); with multiple criteria a blanket "
                "mapping cannot distinguish partial completion and is how the R2-att3 false DONE happened. "
                "Split the check or write per-criterion checks."
            )
        covered.update(seen & known_ids)

    # a non-empty plan must account for every criterion (the empty-plan case is
    # the V0.1 minimum semantics, gated by L5 above when multiple criteria exist)
    if spec.verification_plan:
        for criterion in criteria:
            if criterion.criterion_id not in covered:
                errors.append(f"L5: criterion '{criterion.criterion_id}' is not covered by any verification check")

    return errors
