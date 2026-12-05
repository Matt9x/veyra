"""The Zonghe Native Runtime — production package.

R1 scope (`R1-IMPLEMENTATION-ROADMAP-DRAFT.md`): Runtime, Execution Log, derived Frontier, a
small Scheduler, one ModelAdapter, and the pinned ZR-ABI contract slice. Sequential only.

**Authority.** This package never produces a completion. `DONE` is set by Core's single
`state.finish()`; the Runtime proposes and Core decides. See `abi/authority.py` for how that is
enforced structurally rather than documented.
"""

__version__ = "0.0.1"
