"""S4 behavioral proofs: preconditions, conflicts/dominance, supersession, regression exclusion, determinism."""
from __future__ import annotations

import pytest

from conftest import CURATOR, PROPOSER_HUMAN, make_spec, promote_skill

from veritas_skillforge.contracts import (
    EnvFact,
    ScopeLevel,
    ScopeSpec,
    SkillForgeError,
    SkillRef,
    TaskDescriptor,
    TriggerSpec,
    ErrorPattern,
)
from veritas_skillforge.explain import ReasonCode as RC


def _descriptor(project_id="proj-alpha", pytest_major="7", task_kind="python-test-repair",
                failure_class="import", **facts):
    env = {
        "test_framework": "pytest",
        "pytest_config_present": "true",
        "python_version": "3.12",
        "pytest_major": pytest_major,
        "failure_class": failure_class,
        **facts,
    }
    return TaskDescriptor(
        task_kind=task_kind,
        language="python",
        framework="pytest",
        project_id=project_id,
        environment_facts=env,
        file_patterns=["pytest.ini", "tests/test_app.py"],
        error_patterns=["ModuleNotFoundError: No module named 'app.models'"],
        tool_availability=("read", "search", "edit-file", "run-tests"),
    )


def test_unmet_precondition_blocks_selection(forge):
    promote_skill(forge, make_spec())
    descriptor = _descriptor()
    descriptor = TaskDescriptor(
        task_kind=descriptor.task_kind, language=descriptor.language,
        framework=descriptor.framework, project_id=descriptor.project_id,
        environment_facts={**descriptor.environment_facts, "pytest_config_present": "false"},
        file_patterns=descriptor.file_patterns, error_patterns=descriptor.error_patterns,
        tool_availability=descriptor.tool_availability,
    )
    result = forge.select(descriptor)
    assert result.selected == ()
    assert result.rejected[0].reason_codes == ("PRECONDITION_UNMET",)
    assert result.unmet_preconditions
    assert result.unmet_preconditions[0].skill_id == "pytest-import-repair"
    assert result.unmet_preconditions[0].observed_state == "UNMET"


def test_scope_mismatch_blocks_selection(forge):
    promote_skill(forge, make_spec())
    result = forge.select(_descriptor(project_id="proj-other"))
    assert result.selected == ()
    assert result.rejected[0].reason_codes == ("SCOPE_MISMATCH",)


def test_selected_bundle_carries_tier_and_licensing_warning(forge):
    promote_skill(forge, make_spec())
    result = forge.select(_descriptor())
    assert len(result.selected) == 1
    bundle = result.selected[0]
    assert bundle.evidence_tier.value == "FIXTURE_ONLY"
    assert any("NOT licensed for production Veritas injection" in w for w in bundle.warnings)
    assert not hasattr(bundle, "permission") and not hasattr(bundle, "budget")


def test_ambiguity_surfaced_for_conflicting_equals(forge):
    """S06 mechanics: two promoted equals with declared conflict → AMBIGUOUS_SKILL_SET, none selected."""
    spec_a = make_spec(
        name="retry-once",
        scope=ScopeSpec(level=ScopeLevel.FRAMEWORK, qualifier="pytest"),
        conflicts_with=("inspect-config-first",),
    )
    spec_b = make_spec(
        name="inspect-config-first",
        scope=ScopeSpec(level=ScopeLevel.FRAMEWORK, qualifier="pytest"),
        conflicts_with=("retry-once",),
    )
    promote_skill(forge, spec_a)
    promote_skill(forge, spec_b)
    result = forge.select(_descriptor())
    assert result.selected == ()
    assert len(result.ambiguities) == 1
    assert result.ambiguities[0].reason_code == "AMBIGUOUS_SKILL_SET"
    assert set(result.ambiguities[0].skill_ids) == {"retry-once", "inspect-config-first"}
    assert all(r.reason_codes == ("AMBIGUOUS_SKILL_SET",) for r in result.rejected
               if r.skill_id in {"retry-once", "inspect-config-first"})


def test_specificity_dominance_selects_narrower_validated_skill(forge):
    """S12 mechanics: specific FRAMEWORK skill dominates generic LANGUAGE skill."""
    generic = make_spec(
        name="generic-retry",
        scope=ScopeSpec(level=ScopeLevel.LANGUAGE, qualifier="python"),
        trigger=TriggerSpec(
            task_kinds=("python-test-repair",),
            conditions=(EnvFact(key="test_framework", op="eq", value="pytest"),),
        ),
    )
    specific = make_spec(
        name="config-error-first",
        scope=ScopeSpec(level=ScopeLevel.FRAMEWORK, qualifier="pytest"),
        trigger=TriggerSpec(
            task_kinds=("python-test-repair",),
            conditions=(
                EnvFact(key="test_framework", op="eq", value="pytest"),
                EnvFact(key="failure_class", op="eq", value="import"),
            ),
        ),
    )
    promote_skill(forge, generic)
    promote_skill(forge, specific)
    result = forge.select(_descriptor(failure_class="import"))
    assert [b.skill_id for b in result.selected] == ["config-error-first"]
    rejected = {r.skill_id: r.reason_codes for r in result.rejected}
    assert rejected["generic-retry"] == ("MORE_SPECIFIC_SKILL_SELECTED",)


def test_valid_supersession_replaces_old_version(forge):
    v1_spec = make_spec(
        name="versioned-skill",
        trigger=TriggerSpec(
            task_kinds=("python-test-repair",),
            conditions=(
                EnvFact(key="test_framework", op="eq", value="pytest"),
                EnvFact(key="pytest_major", op="eq", value="6"),
            ),
        ),
    )
    v1, _ = promote_skill(forge, v1_spec)
    from conftest import make_spec as ms

    v2_outcome = forge.propose(
        make_spec(
            name="versioned-skill",  # same skill_id → version 2
            trigger=TriggerSpec(
                task_kinds=("python-test-repair",),
                conditions=(EnvFact(key="test_framework", op="eq", value="pytest"),),
            ),
            supersedes=SkillRef("versioned-skill", 1),
        ),
        PROPOSER_HUMAN,
    )
    v2 = v2_outcome.candidate.ref()
    assert v2.version == 2
    forge.run_validation(v2)
    decision = forge.evaluate_promotion(v2)
    assert decision.verdict.value == "PASS"  # R7 coverage holds
    forge.commit_promotion(decision, CURATOR)
    forge.supersede(v1, v2, CURATOR)
    assert forge.store.current_status(v1) == forge.store.current_status(SkillRef("versioned-skill", 1))
    assert forge.store.current_status(v1).value == "SUPERSEDED"
    result = forge.select(_descriptor(pytest_major="6"))
    assert [b.skill_id + f"@v{b.version}" for b in result.selected] == ["versioned-skill@v2"]


def test_non_covering_versions_coexist_supersession_illegal(forge):
    v1_spec = make_spec(
        name="pytest-version-split",
        trigger=TriggerSpec(
            task_kinds=("python-test-repair",),
            conditions=(
                EnvFact(key="test_framework", op="eq", value="pytest"),
                EnvFact(key="pytest_major", op="eq", value="6"),
            ),
        ),
    )
    promote_skill(forge, v1_spec)
    v2_outcome = forge.propose(
        make_spec(
            name="pytest-version-split",
            trigger=TriggerSpec(
                task_kinds=("python-test-repair",),
                conditions=(
                    EnvFact(key="test_framework", op="eq", value="pytest"),
                    EnvFact(key="pytest_major", op="eq", value="7"),
                ),
            ),
            derived_from=SkillRef("pytest-version-split", 1),
        ),
        PROPOSER_HUMAN,
    )
    v2 = v2_outcome.candidate.ref()
    forge.run_validation(v2)
    decision = forge.evaluate_promotion(v2)
    assert decision.verdict.value == "PASS"  # no supersedes declared → R7 trivially satisfied
    forge.commit_promotion(decision, CURATOR)
    with pytest.raises(SkillForgeError) as err:
        forge.supersede(SkillRef("pytest-version-split", 1), v2, CURATOR)
    assert err.value.code == RC.SUPERSESSION_ILLEGAL.value
    # both coexist; selection picks per environment fact
    on_v6 = forge.select(_descriptor(pytest_major="6"))
    on_v7 = forge.select(_descriptor(pytest_major="7"))
    assert [b.version for b in on_v6.selected] == [1]
    assert [b.version for b in on_v7.selected] == [2]


def test_regression_fail_removes_skill_from_selection_immediately(forge):
    ref, _ = promote_skill(forge, make_spec())
    assert len(forge.select(_descriptor()).selected) == 1
    record = forge.run_regression_check(ref, "REGRESSION-001")
    assert record.result.value == "FAIL" and record.failure_category.value == "PROCEDURE_WRONG"
    result = forge.select(_descriptor())
    assert result.selected == ()
    assert result.rejected[0].reason_codes == ("REGRESSION_DETECTED",)
    assert RC.REGRESSION_DETECTED.value in result.reason_codes
    # explicit disable still works and is a separate act
    forge.disable(ref, CURATOR)
    assert forge.store.current_status(ref) == forge.store.current_status(ref)
    assert forge.store.current_status(ref).value == "DISABLED"
    # historical payload untouched
    assert forge.store.load_spec(ref).name == "pytest-import-repair"


def test_selection_is_deterministic(forge):
    promote_skill(forge, make_spec())
    d = _descriptor()
    r1 = forge.select(d)
    r2 = forge.select(d)
    assert r1 == r2
