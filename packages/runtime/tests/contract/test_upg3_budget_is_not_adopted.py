"""UPG3 - the budget operations are a PROPOSAL, and that must stay falsifiable.

Wiring `job_start` into a budget would require a budget ABI operation, and Core's ABI has none:
`OPERATIONS` holds six entries and none of them is `reserve_budget`, `settle_usage` or
`allocate_child_budget`. Those four live in `ZR_ABI_0_5_PROPOSED_OPERATIONS` -- a proposal, not an
adopted surface.

`BudgetLedger` exists and is well tested, but a grep of Core production code finds it referenced
only at its own definition. So the budget contract is itself unwired, and a Runtime-side budget
would be a SECOND ledger -- exactly the "second authority" the plan forbids, since Core is the
only adjudicator.

This file exists so that when someone DOES add the budget operations, the control tells them what
else has to change, rather than letting the two sides drift silently apart.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

CORE = Path(__file__).resolve().parents[2].parent / "core"


def _read(relative: str) -> str:
    return (CORE / relative).read_text(encoding="utf-8")


class TestTheBudgetOperationsAreStillOnlyAProposal(unittest.TestCase):
    def test_the_proposed_ops_are_not_in_the_adopted_surface(self):
        """Adding a budget op to Core's ABI is an adjudication, and this names what it costs."""
        adopted = _read("src/veritas/zr_abi.py")
        proposed = _read("src/veritas/authority.py")

        # The adopted tuple is the one Core dispatches from; a proposal that leaks into it
        # silently would give the Runtime a budget path the peer cannot answer.
        adopted_block = adopted.split("OPERATIONS: tuple[str, ...] = (", 1)[1].split(")", 1)[0]
        for op in ("reserve_budget", "settle_usage", "allocate_child_budget",
                  "control_execution_owner"):
            with self.subTest(op=op):
                self.assertNotIn(
                    f'"{op}"',
                    adopted_block,
                    f"{op} is in the ADOPTED ABI surface; adopting it is an adjudication that must",
                )

    def test_the_proposed_set_is_declared_where_it_is(self):
        """The proposal must stay visible rather than disappearing into a comment."""
        authority = _read("src/veritas/authority.py")

        self.assertIn("ZR_ABI_0_5_PROPOSED_OPERATIONS", authority)

    def test_the_frozen_0_4_surface_still_has_six_operations(self):
        authority = _read("src/veritas/authority.py")
        block = authority.split("ZR_ABI_0_4_OPERATIONS: tuple[str, ...] = (", 1)[1].split(")", 1)[0]

        adopted = [l.strip().strip(",").strip('"') for l in block.splitlines() if l.strip()]
        self.assertEqual(
            sorted(adopted),
            sorted(["open_run", "view", "authorize_action", "settle_effect",
                    "propose_finish", "lease"]),
            "the frozen 0.4 surface changed; 0.4 is not to be mutated in place",
        )


class TestTheBudgetLedgerIsNotWiredIntoCoreProduction(unittest.TestCase):
    """The honest reading: the budget contract is not yet reachable from production either.

    This is a REGRESSION control with the polarity reversed. Today `BudgetLedger` is referenced
    only at its own definition, so wiring it into Core's runner is the missing step. If that step
    is ever taken, this test goes red and tells whoever took it to also extend the ABI -- because
    a ledger Core can call but no peer can reach is a second, unreachable authority.
    """

    def test_the_ledger_is_declared_but_not_yet_reachable_from_production(self):
        authority = _read("src/veritas/authority.py")
        self.assertIn("class BudgetLedger:", authority, "the budget contract disappeared")

        other_sources = [
            path
            for path in (CORE / "src" / "veritas").glob("*.py")
            if path.name != "authority.py"
        ]
        referencing = [
            path.name
            for path in other_sources
            if "BudgetLedger" in path.read_text(encoding="utf-8")
        ]
        self.assertEqual(
            referencing,
            [],
            f"BudgetLedger is now reachable from {referencing}; if Core can call it, the ABI must "
            "also expose reserve_budget/settle_usage, or the Runtime has no way to participate",
        )


if __name__ == "__main__":
    unittest.main()
