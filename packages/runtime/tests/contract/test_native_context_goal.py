"""The admitted goal and constraints survive every protected compiled frame."""
from types import SimpleNamespace

from zonghe_runtime.abi import CoreFactView
from zonghe_runtime.runtime.context import (ContextBudget, ContextEpoch, TaskAuthoritySnapshot,
    ZoneId, WorkingMaterial, compile_context, snapshot_from_core_projection)
from zonghe_runtime.runtime.frontier import derive_frontier
from zonghe_runtime.runtime.log import ExecutionLog
from zonghe_runtime.runtime.scheduler import StepKind


GOAL = "Inspect notes.txt and report its evidence pointer."
CONSTRAINT = "Keep the original goal and never change workspace files."


def frame(task, *, budget=7000, material=()):
    frontier = derive_frontier(log=ExecutionLog(run_id="goal", start_wall_time=0),
        core_view=CoreFactView(), authority=None, authoritative_epoch=1)
    return compile_context(task=task, frontier=frontier, scheduled_step=StepKind.EXECUTE,
        motivated_by=None, epoch=ContextEpoch(), budget=ContextBudget(chars=budget), material=material)


def test_canonical_request_copies_into_protected_z1_under_pressure():
    projection = SimpleNamespace(spec_ref="goal", spec_version=3, authority_revision="1",
        criteria=(), allowed_paths=("notes.txt",), must_not_modify=(), request=GOAL + "\n" + CONSTRAINT)
    task = snapshot_from_core_projection(projection)
    assert task.request == projection.request
    compiled = frame(task, material=(WorkingMaterial("verbose", "noise" * 20000),))
    assert GOAL in compiled.zone(ZoneId.Z1).text and CONSTRAINT in compiled.zone(ZoneId.Z1).text
    assert compiled.net_chars <= 7000 and not compiled.refused_zones


def test_oversized_protected_goal_refuses_instead_of_truncating():
    request = GOAL + "x" * 30000 + CONSTRAINT
    task = TaskAuthoritySnapshot(spec_ref="goal", spec_version=3, authority_revision="1", request=request)
    compiled = frame(task, budget=4000)
    assert compiled.refused_zones
    assert GOAL in compiled.zone(ZoneId.Z1).text and CONSTRAINT in compiled.zone(ZoneId.Z1).text


def test_legacy_snapshot_does_not_invent_a_request():
    projection = SimpleNamespace(spec_ref="legacy", spec_version=2, authority_revision="1",
        criteria=(), allowed_paths=(), must_not_modify=())
    assert snapshot_from_core_projection(projection).request == ""
