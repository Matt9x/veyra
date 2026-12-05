"""R21/W1 -- the six O1-decided operations reach the Desktop through the facade.

Owner ruling R21: the constraint-3 release is batched, W1 first. W1 adds only the facade
wiring for the operations O1 decided; W2 (widgets) and further criteria follow only after the
V1-V4/V6 gates pass.

What these criteria are for. The A/E split is the load-bearing property: an approval records
*authorization state* and a rollback produces an *effect*, and a facade that merged them would
reintroduce exactly the "authorization equals effect" defect ADR-0025/0058 exist to prevent.
The second is the query distinction: unavailable is not empty.
"""

from __future__ import annotations

import ast
import pathlib

import pytest

from zonghe_runtime.desktop.facade import (
    DiffEntryView,
    IntegratedDesktopFacade,
    PendingApprovalView,
    QuestionView,
    RollbackApplyResult,
    RollbackPlanView,
)
from zonghe_runtime.runtime.session import SessionRefused

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
FACADE = REPO_ROOT / "src" / "zonghe_runtime" / "desktop" / "facade.py"
CORE_ROOT = REPO_ROOT.parent / "core"

pytestmark = pytest.mark.skipif(
    not CORE_ROOT.is_dir(), reason="the sibling Core checkout is not present"
)


def _facade() -> IntegratedDesktopFacade:
    """A facade with no session -- the honest "nothing has started" composition."""
    return IntegratedDesktopFacade(core_root=CORE_ROOT)


def test_every_operation_o1_decided_is_reachable_on_the_facade() -> None:
    facade = _facade()
    for name in (
        "questions", "pending_approvals", "diff",
        "decide_approval", "rollback_plan", "rollback_apply",
    ):
        assert callable(getattr(facade, name, None)), name


def test_the_queries_need_no_arguments_and_return_tuples() -> None:
    facade = _facade()
    assert isinstance(facade.questions(), tuple)
    assert isinstance(facade.pending_approvals(), tuple)
    assert isinstance(facade.diff(), tuple)


# -- unavailable is not absent (O1) ----------------------------------------------------


def test_questions_says_unavailable_rather_than_returning_nothing() -> None:
    rows = _facade().questions()
    assert len(rows) == 1
    assert rows[0].available is False
    assert rows[0].unavailable_reason


def test_pending_approvals_says_unavailable_rather_than_returning_nothing() -> None:
    rows = _facade().pending_approvals()
    assert len(rows) == 1
    assert rows[0].available is False
    assert rows[0].unavailable_reason


def test_a_query_with_no_journal_reports_unavailable_not_an_empty_change_set() -> None:
    rows = _facade().diff()
    assert len(rows) == 1
    assert rows[0].available is False


def test_the_rollback_plan_says_unavailable_not_an_empty_plan() -> None:
    plan = _facade().rollback_plan()
    assert plan.available is False
    assert plan.unavailable_reason


# -- authorization and effect are separate (O1 hard ruling) -----------------------------


def test_recording_an_approval_without_a_session_is_refused_not_silently_ignored() -> None:
    with pytest.raises(SessionRefused):
        _facade().decide_approval(tool_id="apply_patch", action="a", decision="allow-once")


def test_the_plan_and_the_apply_are_two_distinct_methods() -> None:
    facade = _facade()
    assert callable(facade.rollback_plan)
    assert callable(facade.rollback_apply)
    assert facade.rollback_plan.__func__ is not facade.rollback_apply.__func__


def test_apply_without_a_journal_reports_unknown_never_a_clean_revert() -> None:
    result = _facade().rollback_apply()
    assert isinstance(result, RollbackApplyResult)
    assert result.outcome == "unknown"
    assert result.outcome != "reverted"


def test_deciding_an_approval_does_not_run_any_effect() -> None:
    """The method may only write the ledger; it may not call an effect path."""
    tree = ast.parse(FACADE.read_text(encoding="utf-8"))
    cls = next(n for n in ast.walk(tree)
               if isinstance(n, ast.ClassDef) and n.name == "IntegratedDesktopFacade")
    fn = next(m for m in cls.body
              if isinstance(m, ast.FunctionDef) and m.name == "decide_approval")
    called = {
        n.func.attr for n in ast.walk(fn)
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
    }
    for forbidden in ("rollback", "execute_loop", "run_hello_effect", "start"):
        assert forbidden not in called, f"decide_approval must not call {forbidden}"


# -- the facade still decides nothing (C5) ----------------------------------------------


def test_the_facade_imports_no_core_python_package() -> None:
    """DI-N2, re-checked here so a W1 regression is caught next to its cause."""
    offenders = []
    for line in FACADE.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        for root in ("veritas", "tests", "fakecore"):
            if stripped.startswith(f"import {root}") or stripped.startswith(f"from {root}"):
                offenders.append(stripped)
    assert not offenders, offenders


def test_the_legacy_core_desktop_name_does_not_appear() -> None:
    """DI-N10, re-checked here. Only real code lines count, never the docstring."""
    offenders = []
    for lineno, line in enumerate(FACADE.read_text(encoding="utf-8").splitlines(), 1):
        if line.strip().startswith("#"):
            continue
        for token in ("VeritasApp", "dailydriver", "veritas.desktop"):
            if token in line:
                offenders.append(f"{lineno}:{token}")
    assert not offenders, offenders


def test_no_new_authorization_decision_appears_in_w1() -> None:
    """C5: W1 wires reads and records; it must not grow an authorize() of its own."""
    source = FACADE.read_text(encoding="utf-8")
    for token in ("def authorize", "AuthorizationOutcome", "ALLOW =", "DENY ="):
        assert token not in source, f"the facade must not decide authorization ({token})"


# -- the review values are immutable ----------------------------------------------------


def test_the_query_views_are_frozen() -> None:
    for cls in (QuestionView, PendingApprovalView, DiffEntryView, RollbackPlanView):
        assert cls.__dataclass_params__.frozen, cls.__name__


def test_the_effect_result_is_frozen_and_defaults_to_unknown() -> None:
    assert RollbackApplyResult.__dataclass_params__.frozen
    assert RollbackApplyResult().outcome == "unknown"

