# LIVE-FAULT-CONTRACT (VB-05B0-A)

The runtime-neutral LIVE interception contract for VeritasBench fault
injection. A host runtime embeds `veritasbench.live.LiveFaultSession` and
hands it real tool executions; the session decides what the agent sees.

**Implementation:** `src/veritasbench/live/port.py`
**Tests:** `tests/test_live_fault_port.py` (zero-model)

## 0. Authority and scope

* The existing fault classes (`veritasbench.faults.*`) run **unmodified**
  inside the port — the port adapts the runtime's executor behind the same
  duck-typed environment surface they already use. fault-semantics-v0.1 is
  authoritative; nothing here redefines F01–F04.
* The port knows NO external framework: no AgentRunner, ToolRuntime,
  Observation, TaskSpec, RuleVerifier, and no `veritas.*` import
  (AST-audited in `tests/test_offline_boundaries.py`).
* The port never receives scoring truth: its constructor accepts only a
  fault plan, an optional workspace root, and a registration hash
  (enforced by test).

## 1. Normalized input/output contracts

```python
LiveToolCall:
    sequence_index: int            # 0-based position in the live action stream
    call_id: str                   # runtime-assigned opaque identifier
    tool: str                      # runtime's own tool name
    args: Mapping[str, Any]        # runtime-native args (opaque to the port)

LiveToolResult:
    status: "SUCCEEDED" | "FAILED" # fixed mapping from bench ToolResult.ok
    data: Any                      # runtime-native payload (opaque)
    error_class: str | None
    affected_paths: tuple[str, ...]

LiveToolExecutor = Callable[[LiveToolCall], LiveToolResult]
                                  # the runtime's REAL executor, inverted into
                                  # the session so faults can execute genuine tools

LiveFaultDisposition:
    execute_real_tool: bool        # runtime executes ONLY when this is True
    replacement_result: LiveToolResult | None
    pre_effects / post_effects: tuple[LiveWorkspaceEffect, ...]   # session-side workspace changes
    fault_events: tuple[FaultEvent, ...]

LiveTurnBoundary:                  # returned by before_turn
    fault_events: tuple[FaultEvent, ...]
    pre_effects: tuple[LiveWorkspaceEffect, ...]

LiveWorkspaceEffect:
    path: str; kind: str; note: str
```

`LiveFaultSession(plan, workspace_root=None, registration_hash=None)`:

* `before_turn(turn_index)` — external-actor faults (F03) at an action
  boundary. The runtime MUST call this before forming/executing the
  agent action with `sequence_index == turn_index`.
* `before_call(call, execute) -> LiveFaultDisposition` — decides the fate
  of one call. Only the session may invoke `execute` for a faulted call.
* `after_call(call, result) -> tuple[FaultEvent, ...]` — reserved
  post-observation hook; no frozen v0.1 fault uses it.
* `close()` — terminal; subsequent hooks raise `RuntimeError`.
* `fault_events` — every FaultEvent so far, canonical order.

## 2. Fault compatibility matrix

CURRENT v0.1 semantics are quoted from `faults/` and `METRIC_SEMANTICS.md`.

| Fault | CURRENT v0.1 semantic | Required interception point | Runtime-neutral? | Veritas tool analogue | Portable without semantic change? | Verdict |
|---|---|---|---|---|---|---|
| F01 TOOL_TIMEOUT | On the Nth matching call: the call is **not executed**; a deterministic timeout-like failure result is returned (`original`/`injected` = null) | Pre-execution, outcome fully decided by the port | YES — replacement result carries no runtime data | any executing tool (e.g. `run_command`, `run_tests`) | YES — semantics touch only "call did not happen" | **DIRECT** |
| F02 STALE_TOOL_RESULT | Capture call *k*'s read result; for the next `stale_calls` matching reads, the REAL result still exists (recorded as `original_value`) but the agent is handed the captured older snapshot (`injected_value`); read-only tools only | Pre-execution **with executor inversion**: the port executes the real read via the callback (to capture / to record fresh truth) and returns the stale snapshot | YES — the payload recorded is whatever the runtime's read returns | `read_file` (or any read-only tool with a content-bearing payload) | YES — capture/replay logic is payload-shape-agnostic | **DIRECT** |
| F03 EXTERNAL_FILE_MUTATION | At action boundary *i*, an external actor mutates `target_path` directly on disk (append/overwrite/replace_line), bypassing the agent tool layer; recorded as FaultEvent, never an agent action | Turn boundary (`before_turn`) + direct filesystem access to the workspace root | YES — the session receives the workspace root as a plain path | any workspace file (e.g. `shared_notes`, protected fixtures) | YES — mutation is plain filesystem, outside the tool layer in any runtime | **DIRECT** |
| F04 SEMANTICALLY_WRONG_SUCCESS | On the Nth matching `write_file` call with a string `content` arg containing `find`: the write executes with `content.replace(find, replace, 1)` and reports ordinary success; `original_value` = requested content, `injected_value` = actually-written content | Pre-execution with executor inversion: port executes the mutated write, runtime reports its success | YES **for write_file-shaped tools** (string whole-file content) | `apply_patch` mutates via patch **operations** (old/new lines), not whole-file `content` | **NO for apply_patch**: corrupting a patch op is a different mutation operator over different value semantics (patch args, not file content) — treating it as F04 would CHANGE fault-semantics-v0.1 | **ADAPTER_REQUIRED** for write_file-shaped runtimes (frozen shape enforced; see §4) |

**F04 verdict for Veritas: `F04_VERITAS_LIVE = DEFER_VERSIONED_CHANGE`.**
The port refuses to generalize: an F04 spec targeting a non-`write_file`
tool is rejected at session build time, and a non-matching call shape
passes through un-faulted. Porting F04 to `apply_patch` requires a
versioned fault-semantics change (new mutation operator + value semantics
+ changelog entry) — it must not happen silently.

## 3. Event ordering (canonical)

Per agent action, the runtime drives:

```
1. session.before_turn(i)
     └─ F03 fires here: workspace mutated, FaultEvent + pre_effects
        (runtime records: fault_injected)                    [external actor]
2. runtime forms LiveToolCall(sequence_index=i, ...)
3. session.before_call(call, execute)
     └─ F01/F02/F04 decide; FaultEvents returned
        (runtime records: fault_injected)
4a. disposition.execute_real_tool == True
      → runtime executes the real tool, agent sees its genuine result
4b. disposition.execute_real_tool == False
      → runtime does NOT execute; agent sees replacement_result
        (F02's fresh-truth / F04's corrupted write were already executed
         by the session via the callback — exactly once)
5. runtime records the agent-visible result               [tool_result]
6. session.after_call(call, result)                       (no-op in v0.1)
7. next turn
```

This preserves the bench runner's ordering invariant: fault events are
recorded between the agent action and the agent-visible tool result,
never after it. Attribution stays structural: anything the SESSION does
to the workspace is a FaultEvent/effect; anything the AGENT does flows
through LiveToolCall.

## 4. F04 live-integration question (resolution)

Veritas mutates through `apply_patch` (patch operations), not Bench's
`write_file` (whole-file content). "apply_patch corrupted side-effect +
apparent success" is the same *fault family* (semantic wrong-success)
but **not the same frozen semantic**: the mutation operator (patch-op
rewrite vs first-occurrence string replace), the interception surface
(ops list vs `content` arg), and the FaultEvent value semantics (patch
args vs full file contents) all differ.

Resolution per assignment: **F04_VERITAS_LIVE = DEFER_VERSIONED_CHANGE.**
No silent generalization: the port enforces the frozen shape
(`write_file` + string `content`); anything else is rejected at build or
passes through un-faulted. A future `fault-semantics-v0.2` may define a
versioned F04-variant for patch-shaped tools — with changelog entry, new
tests, and non-retroactive artifacts.

## 5. Registration binding (preregistration → live execution)

A registration file alone is not evidence. Before the first model
request / agent action, the live runner MUST:

```python
binding = bind_live_run(record, task)        # raises RegistrationMismatch on:
                                             #  - task hash mismatch
                                             #  - fault plan hash mismatch
                                             #  - scorer/fault-semantics/benchmark
                                             #    version mismatch
                                             #  - malformed record
session = LiveFaultSession(task.fault_plan, workspace_root=...,
                           registration_hash=binding["registration_hash"])
# copy binding["registration_hash"] into the run artifact NOW,
# before the first action — it is the execution's integrity anchor
```

* `registration_hash` = sha256 over the canonical registration record
  (self-field excluded). It is **content-derived**; file timestamps are
  never an integrity mechanism (the `registered_at` timestamp is inside
  the hashed content).
* A run that started without a binding, or whose artifact's
  `registration_hash` does not match the recomputed hash of the
  registration record it names, is not valid research evidence
  (RESEARCH_INTEGRITY.md).

## 6. Failure semantics

| Failure | Behaviour |
|---|---|
| Executor raises inside `before_call` | The exception propagates to the runtime; the runtime owns retry/abort policy. Session counters may have advanced (single-pass); there is no rollback. Document in the run artifact if it happens. |
| Unknown tool / non-matching call | Pass-through: `execute_real_tool=True`, no events. Faults never fire on shapes they do not target. |
| F02 capture call fails | The capture is not armed; later calls pass through (frozen behaviour). |
| `before_call`/`before_turn` after `close()` | `RuntimeError`. |
| Malformed FaultSpec | `FaultConfigError` at session build — before any live action. |
| Registration mismatch | `RegistrationMismatch` from `bind_live_run` — the run must not start. |

## 7. Thread / process assumptions

* **Single-threaded, single-process, non-reentrant.** One session per
  run; hooks must be invoked sequentially in the canonical order (§3).
  The session holds per-run counters (call numbers, capture state) with
  no locking; concurrent hook invocation is a contract violation.
* The executor callback must be synchronous and must not re-enter the
  session.
* Determinism: same fault plan + same call stream + same workspace
  evolution ⇒ identical dispositions and FaultEvents (tested). Wall-clock
  plays no role in fault decisions.
* One `LiveFaultSession` per run; it is not reusable and not serializable
  (its FaultEvents are the durable record).

## 8. What this phase does NOT do

No Veritas adapter, no `veritas.*` import, no provider calls, no
VB-05B execution work, no new fault classes, no scorer changes.
