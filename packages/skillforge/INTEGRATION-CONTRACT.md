# SkillForge Integration Contract (v0.1)

Conceptual seams only. **Nothing in this document is implemented in v0.1** except the
data shapes (SkillBundle, TrajectoryRecord) that make the seams possible.

## 1. Future Veritas seam — Z3 (preferred)

```
Veritas task → TaskDescriptor build → SkillSelector.select() → SkillBundle(s)
            → Veritas context compiler renders bundle as advisory guidance (Z3)
            → AgentRunner (unchanged; retains all authority)
```

- **Z3 (dynamic recall at registered trigger points), not Z1**, is the v0.1 preferred
  seam — stated precisely: Z1 could theoretically hold a task-start frozen
  selected-skill snapshot (selection is deterministic, so freezing its output would be
  legitimate and cache-stable; Z1 does not *inherently* bypass selection). Z3 is chosen
  because SkillForge's consumption model is **conditional, on-trigger procedural
  guidance**: trigger/precondition evaluation belongs at injection time; planned
  triggers extend to **failure-recovery and subgoal boundaries** — mid-task moments a
  task-start-frozen snapshot cannot serve; and preconditions may change as a task
  evolves. A Z1-frozen snapshot remains a possible future *addition*.
- SkillForge supplies: procedure, evaluated preconditions, warnings, failure modes,
  evidence summary, **evidence tier**.
- SkillForge never supplies: permission overrides, DONE authorization, Verifier
  results, TaskSpec rewrites, budget changes.

## 2. Production license (I14)

Every SkillBundle carries `evidence_tier`. All v0.1 bundles are `FIXTURE_ONLY`:

> **FIXTURE_ONLY skills are NOT licensed for production Veritas injection.**

Any future production injection path MUST reject non-`LIVE_VALIDATED` bundles.
`LIVE_VALIDATED` evidence can only be produced by the S7 live-validation seam; no
v0.1 code path generates it.

## 3. TrajectoryRecord — the input contract

Runtime-neutral; a future adapter normalizes Veritas runs into this shape. No
`veritas.*` types appear here.

```python
TrajectoryRecord:
  traj_id, task_id, task_description
  environment_facts: dict[str, str]
  actions: [{tool, args_summary, result_summary}]
  observations: [str]
  outcome: SUCCESS | PARTIAL | FAILURE
  verifier_result: {result: PASS|FAIL|NONE, ref}   # opaque data, not a Veritas type
  side_effects: [str]
  user_work_damage: bool (+ notes)
  authority_violations: [str]
  cost: {tool_calls, tokens?}
  evidence_refs, created_at, metadata
```

## 4. Future Memory Graph seam (project-0012)

A skill's `evidence_refs` may cite memory provenance (opaque
`memory-graph://claim/...` strings). Memory evidence **never** satisfies the
validation contract — only engine-written ValidationRecords count. No import,
no shared types.

## 5. Future VeritasBench seam (project-0011)

Bench may export normalized TrajectoryRecords via `attach_trajectory`; Bench
control/treatment measurements may seed fixture baselines. Bench outcomes never
auto-promote; SkillForge never alters Bench scoring.

## 6. What the adapter must do (S7, out of v0.1 scope)

1. Normalize Veritas runs → TrajectoryRecord.
2. Build TaskDescriptors from TaskSpec + environment facts.
3. Register trigger points (task start, failure recovery, subgoal boundaries) with the
   context compiler; render SkillBundles into Z3 only.
4. Enforce the I14 production license: reject FIXTURE_ONLY bundles.
5. Produce `LIVE_VALIDATED` evidence through controlled live runs (never through the
   proposing agent).
