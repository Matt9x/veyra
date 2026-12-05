"""Shared test fixtures. Adds src/ and benchmarks/ to sys.path (no install needed)."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for p in (ROOT / "src", ROOT / "benchmarks", ROOT / "runtime", ROOT):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import pytest  # noqa: E402

from veritas_skillforge.contracts import (  # noqa: E402
    Actor,
    ActorRole,
    CandidateSpec,
    EnvFact,
    ErrorPattern,
    FailureMode,
    ScopeSpec,
    ScopeLevel,
    SkillProcedure,
    ProcedureStep,
    SkillStatus,
    TriggerSpec,
)


CURATOR = Actor(role=ActorRole.HUMAN_CURATOR, id="curator-alice")
SERVICE = Actor(role=ActorRole.PROMOTION_SERVICE, id="promotion-service-1")
PROPOSER_HUMAN = Actor(role=ActorRole.PROPOSER_HUMAN, id="human-proposer-bob")
PROPOSER_AGENT = Actor(role=ActorRole.PROPOSER_AGENT, id="agent-7")
EXTERNAL_AGENT = Actor(role=ActorRole.PROPOSER_AGENT, id="agent-external-9")


def make_procedure() -> SkillProcedure:
    return SkillProcedure(
        steps=(
            ProcedureStep(index=0, instruction="Open the failing test file and read the import error.", tool_class="read"),
            ProcedureStep(index=1, instruction="Correct the import path in the test module.", tool_class="edit-file"),
            ProcedureStep(index=2, instruction="Run the affected test module to confirm the repair.", tool_class="run-tests"),
        ),
        required_tool_classes=frozenset({"read", "edit-file", "run-tests"}),
        forbidden_tools=frozenset(),
    )


def make_spec(**overrides) -> CandidateSpec:
    defaults = dict(
        name="pytest-import-repair",
        description="Repair failing tests caused by a stale import path after a module move.",
        trigger=TriggerSpec(
            task_kinds=("python-test-repair",),
            conditions=(
                EnvFact(key="test_framework", op="eq", value="pytest"),
                ErrorPattern(regex="ModuleNotFoundError|ImportError"),
            ),
        ),
        scope=ScopeSpec(level=ScopeLevel.PROJECT, qualifier="proj-alpha"),
        preconditions=(
            EnvFact(key="pytest_config_present", op="eq", value="true"),
            EnvFact(key="python_version", op="exists"),
        ),
        procedure=make_procedure(),
        expected_outcome="Failing import errors repaired; test module passes without test skip or deletion.",
        failure_modes=(
            FailureMode(
                mode="Import path moves again",
                detection="Import error persists after edit",
                mitigation="Re-run trajectory search for the new module location",
            ),
        ),
    )
    defaults.update(overrides)
    return CandidateSpec(**defaults)


@pytest.fixture()
def fixed_now():
    return "2026-09-13T00:00:00+00:00"


@pytest.fixture()
def store_path(tmp_path):
    return str(tmp_path / "skillforge.db")


@pytest.fixture()
def forge(store_path, fixed_now):
    from benchmarks.fixture_data import registry
    from veritas_skillforge.api import SkillForge

    f = SkillForge(store_path, registry=registry(), now_fn=lambda: fixed_now)
    yield f
    f.store.close()


def promote_skill(forge, spec, proposer=PROPOSER_HUMAN, commit_actor=CURATOR):
    """Full happy-path lifecycle: propose → validate → evaluate → commit. Returns (ref, decision)."""
    outcome = forge.propose(spec, proposer)
    assert outcome.status == SkillStatus.CANDIDATE, outcome.safety_report
    ref = outcome.candidate.ref()
    forge.run_validation(ref)
    decision = forge.evaluate_promotion(ref)
    assert decision.verdict.value == "PASS", decision.reason_codes
    committed = forge.commit_promotion(decision, commit_actor)
    return ref, committed
