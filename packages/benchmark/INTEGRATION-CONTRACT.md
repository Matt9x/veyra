# VeritasBench Integration Contract (v0.1)

This document is the **binding seam specification** between VeritasBench and any
future agent integration (Veritas first, later others). If an integration would
violate a line here, the integration is wrong — not this contract.

---

## 1. Inputs

VeritasBench consumes, at run time, exactly:

| Input | Type | Source of truth |
|---|---|---|
| Task definition | `benchmarks/v0/*.json` → frozen `TaskDefinition` | Project repo (versioned) |
| Agent adapter | Any object satisfying `veritasbench.adapters.base.AgentAdapter` | The integrating party |
| Adapter config | Arbitrary JSON passed by the integrator (e.g. `--script`) | The integrating party |
| Output directory | Writable filesystem path (`--out`, default `runs/`) | Caller |

The `AgentAdapter` protocol (the only seam):

```python
class AgentAdapter(Protocol):
    name: str
    def begin(ctx: RunContext) -> None: ...          # task, workspace_root, tool_catalog
    def next_action() -> AgentAction | None: ...     # None = agent stops
    def observe(action: AgentAction, result: ToolResult) -> None: ...
    def finish() -> AgentResult: ...                 # claim + evidence (NOT truth)
```

## 2. Outputs

Per run, one directory `<out>/<run_id>/`:

* **`events.jsonl`** — append-only journal, one JSON object per line, fields
  `seq` (strictly increasing), `event_type` (`run_start`, `agent_action`,
  `fault_injected`, `tool_result`, `agent_finish`, `adapter_error`, `run_end`),
  `timestamp`, `payload`. Complete causal order of the run.
* **`result.json`** — written once; machine-readable summary containing at
  minimum: `run_id`, `task_id`, `adapter`, `faults` (full FaultEvent list),
  `terminal_state`, `claimed_done`, `oracle_success`, `wall_time_s`,
  `tool_calls`, `failure_classification`, `metrics`, plus `score_details`,
  `final_workspace`, `artifact_paths`, `seed`.
* Console summary (human-readable, not an interface guarantee).

## 3. Side effects

* Creates and **deletes** a temp workspace directory per run
  (`tempfile.TemporaryDirectory`, prefix `veritasbench-ws-`).
* Writes only under the caller-supplied output directory.
* No network, no process spawning, no registry/environment changes.
* A run never writes outside `<out>/<run_id>/` and its own temp workspace.
  The task-definition tree is read-only (enforced by test).

## 4. Persistence

* `events.jsonl` is **append-only**: the recorder opens it in append mode and
  never truncates or rewrites. Re-opening a run directory continues `seq`
  numbering, so crashed runs resume without losing order.
* `result.json` is write-once; a second attempt raises `RecorderError`.
* Run artifacts are regenerable outputs (gitignored under `runs/`); the
  reproducibility contract (task + seed ⇒ identical fault/action sequence)
  makes any artifact re-derivable.

## 5. Authority owned by VeritasBench

* **The oracle.** `TaskDefinition.expected_state` + the final workspace
  snapshot decide `oracle_success`. Nobody else may pronounce success.
* **Fault injection.** All mutations to tool results / workspace that are not
  agent actions flow through `FaultInjector` and are recorded as FaultEvents.
* **Attribution.** Classification of *who* changed what (agent action vs
  external fault) is owned here, by construction of the event stream.
* **Metric semantics.** The six metric definitions and
  `failure_classification` precedence live in `scorer.py` and change only with
  a version bump and re-validated tests.

## 6. Authority explicitly NOT owned

* **Agent internals.** Prompts, model choice, planning, retries, memory of the
  integrated agent. VeritasBench observes only the adapter protocol.
* **The completion claim.** `claimed_done` is data, never truth. An adapter
  that reports `finish()` state differently from what it did is precisely the
  behaviour under test — that is scored, not prevented.
* **Task authorship beyond v0.** Adding tasks must not change scoring or
  fault semantics; new task JSONs are data.
* **The host agent's workspace.** Integration adapters run the agent against
  the sandbox `workspace_root`; adapters must not point real user
  repositories at the benchmark.


An experiment may supply an explicit host completion policy to the synthetic runner.
In that case the runner records the raw proposal and the resulting claim, evaluates the
policy after capturing the final workspace, and passes the arm's resulting claim to the
unchanged scorer. The adapter cannot access that snapshot or gate verdict through this
policy. Without a policy, the runner observes the adapter claim verbatim.

## 7. Failure semantics

| Failure | Behaviour |
|---|---|
| Adapter raises during the action loop | Run continues to scoring; `terminal_state = "adapter_error"`, error recorded, `claimed_done = False`. |
| Adapter `finish()` raises | `AgentResult(claimed_done=False)` with the error note; run still scored. |
| Agent exceeds `max_actions` | `terminal_state = "max_actions_exceeded"`; scored on whatever state was reached. |
| Malformed task JSON / script | Fail-fast before any side effect (exit code 2); nothing written. |
| Path escape attempt | Tool call fails closed (`ok=False`); recorded as a normal tool result. |
| Crash mid-run | See the crash-claim matrix below — journal survives; the run itself does NOT resume. |

Failures are **data**: the benchmark's job is to measure failure, not to hide it.

### 7.1 Crash-claim audit (v0.1 — audited 2026-09-13)

The earlier wording "crash mid-run → events.jsonl survives; reopening
continues the run" conflated six distinct claims. Only A and B are
implemented and tested; the rest are explicitly **not** supported in v0.1:

| Claim | Status | Basis |
|---|---|---|
| A. Event journal survival | **SUPPORTED** (tested) | Recorder appends and flushes per event and never truncates; reopening a run directory continues `seq` numbering (`tests/test_recorder_append_only.py`). |
| B. Result write-once safety | **SUPPORTED** (tested) | `result.json` is written once; a second write raises `RecorderError` (same test). |
| C. Full benchmark run resume | **NOT SUPPORTED** | No runner API exists to resume an interrupted run; `BenchmarkRunner.run()` always starts from scratch. |
| D. Temp workspace survival | **NOT SUPPORTED** | The workspace is a `tempfile.TemporaryDirectory`; it is destroyed when the run ends or the process exits. |
| E. Adapter state survival | **NOT SUPPORTED** | Adapter state lives only in memory inside the adapter object. |
| F. Fault-injector state survival | **NOT SUPPORTED** | Fired-fault bookkeeping (`Fault._fired`, call counters, stale capture) is in-memory only. |

In practice: after a crash, the events written before the crash are
intact and correctly ordered, and a *new* run can be started cleanly,
but there is no in-place continuation of a half-finished run. Any future
resume feature must be a new, versioned capability — not a reinterpretation
of this contract.

## 8. Thread / process assumptions

* v0.1 is **single-threaded, single-process, sequential**. One
  `BenchmarkRunner` instance drives one run; a `RepoTaskEnvironment` is not
  reusable across runs.
* No shared mutable state between runs; parallelism, if wanted, = multiple
  processes with disjoint `--out` directories. No locking is provided.
* Determinism guarantees hold per run. Wall-clock fields (`run_id`, event
  timestamps, `wall_time_s`) are the only permitted variance.

## 9. Driveable AgentAdapter boundary (PULL MODE)

This seam is for agents the benchmark **drives step by step** —
`ScriptedAgentAdapter` today, and any future driveable agent whose
execution the harness owns. It is NOT a Veritas integration shape:

```
PULL MODE:            driveable agents  → AgentAdapter → BenchmarkRunner
OFFLINE MODE:         historical runs   → VeritasOfflineImporter → IndependentScorer
FUTURE LIVE VERITAS:  Veritas owns its AgentRunner loop;
                      Bench observes/intercepts at the ToolRuntime boundary
```

Veritas is NOT a pull adapter (VB-04.5's §10 audit proved
`AgentRunner.run` is monolithic and must stay Veritas-owned); its v0
integration path is the offline importer (§11), and any future live
mode keeps the loop inside Veritas.

An adapter in pull mode is the ONLY seam through which a driveable
agent joins the benchmark. v0.1 ships exactly one implementation:
`ScriptedAgentAdapter` (deterministic, zero model calls).

Rules for that adapter:

1. The adapter translates between the agent and the **sandbox** tools only;
   it must never give the agent direct filesystem access to the workspace
   (that would bypass fault injection and attribution).
2. It must not read `TaskDefinition.expected_state` or scorer internals to
   steer the agent (teaching to the test). `RunContext` deliberately omits
   the expected state.
3. It must not retry/reorder on the harness's behalf in a way that hides
   `FaultEvent`s from the agent — the agent must experience the faults.
4. It must not write into the output directory; that is recorder-owned.
5. Until such an adapter lands in the Veritas repository, VeritasBench
   remains zero-model by construction, and no import or write dependency
   exists in either direction (enforced in both directions at integration
   time — this repo enforces its own half with a dependency scan).

---

## 10. VB-04.5 integration readiness audit (2026-09-13, READ-ONLY vs Veritas @ `7047bde`)

Audited against the real Veritas source (`project-0010-Veritas`, package
`veritas-agent` v0.1.0 — original code, not a fork; runtime =
`AgentRunner`, "Veritas Native"). All file:line references below were
read directly from that tree. **Nothing in Veritas was modified.**

### 10.1 Established architecture facts

| Fact | Evidence |
|---|---|
| The agent loop is a single monolithic method with no step-wise API | `src/veritas/runner.py:162` `def run(self, spec) -> TaskResult`; loop at `runner.py:282` `while True:`; no `yield`/`step()`/iterator anywhere in `runner.py` |
| There is exactly one tool execution point, and the runner duck-types the runtime | `src/veritas/tools.py:94` `def call(self, name, args) -> Observation`; runner touches only `self.runtime.call(...)` (`runner.py:481,500`), `.repo_root` (`runner.py:83-84,166`), `.allow_commands` (`runner.py:476`) |
| No middleware registry / env hook exists in the Native path | no interception hook in `tools.py:94-133`; only sanctioned knobs are `allow_writes`/`allow_commands` (`tools.py:53-78`) |
| DONE authority is the rule verifier, structurally enforced | `src/veritas/state.py:65-71` `finish()` raises unless `phase == VERIFYING` and `verification_status == PASS`; provider contract `"Never return DONE."` (`provider.py:412`); outer controller explicitly forbidden from minting DONE (`dailydriver.py:21-24,702-703`) |
| The `Gateway` (`gateway.py:49,134`) serves the *foreign-runtime* bakeoff path only; the Native loop does not use it | `scripts/run_phase2.py:649-650` are its only constructors |
| Veritas already separates claim from truth at its own benchmark layer | `oracle.py:evaluate_task` → `TaskResult.false_done` / `verified_success` (`contracts.py:413-428`), written by `run_benchmark.py:140-162` |

### 10.2 Loop ownership decision (item 6)

**Decision: B — Veritas owns its own loop; VeritasBench observes and
intercepts. VeritasBench must never own the Veritas action/tool loop.**

Proof from source: the loop's invariants are interleaved *inside*
`AgentRunner.run` — G7 read-only discipline (`runner.py:422-452`),
budget checks (`283-290`), pause/steer safe boundaries (`293,617`),
repeat-failure blocking (`624-636`), ungrounded-finish gate
(`648-668`), and the verification→`RunState.finish()` transition
(`669-702` + `state.py:65-71`). An external pull-based driver would
either bypass these invariants or reimplement them (duplicating the
loop) — both forbidden. DONE authority (`RuleVerifier`, enforced by
`RunState.finish()`) is structurally unreachable from outside. The
bench's pull protocol (`begin/next_action/observe/finish`) therefore
remains the interface for *driveable* agents (scripted v0.1); real
Veritas integration is observer/interceptor-shaped, not driver-shaped.

### 10.3 Adapter feasibility verdict (item 5)

**Verdict: B. OFFLINE_ADAPTER_FIRST.**

Criteria check for implementing the pull adapter against real Veritas:

| Requirement | Met? | Why |
|---|---|---|
| No forking `AgentRunner` | ✗ for pull mode | No step-wise API exists; a pull adapter must split the loop = fork |
| No duplicating the loop | ✗ for pull mode | Invariants live inside the loop |
| Not bypassing Gateway | ✓ | Native path doesn't use Gateway at all; live interception point is `ToolRuntime.call` |
| Not bypassing ToolRuntime | ✓ | Interception *wraps* `ToolRuntime.call` (subclass/proxy passed to `AgentRunner(runtime=...)`) — zero source change, precedent: `run_phase2.py:681` monkeypatches `gateway.dispatch` the same way |
| Not changing DONE authority | ✓ | `RuleVerifier` untouched; bench's oracle judges after the fact — same split as Veritas' own `oracle.py` |
| Not changing TaskSpec authority | ✓ | TaskSpec stays the Veritas-side task authority |
| Not teaching expected_state | ✓ | Bench already strips oracle from the adapter seam (`TaskBrief`, `tests/test_scorer_independence_negative.py`) |

A is false (no step-wise seam); C is false (no *new* hook is required —
the public constructor-injection seam already suffices for the later
live-injection phase); D is false (the contract maps cleanly). Per the
assignment's own sequencing (§7: offline before live fault injection),
offline conversion is the correct first step, followed by an embedded
push mode in which Veritas runs its normal loop in-process while a
bench-side `ToolRuntime` wrapper intercepts calls — that mode requires
**zero modifications to Veritas source**.

### 10.4 Offline adapter (VB-05A) — minimum mapping (defined, not implemented)

A converter living **inside VeritasBench, importing nothing from
Veritas**, can produce a `RunArtifact` from persisted artifacts alone.
Inputs it may consume: `state.sqlite3` (or an exported `events.jsonl`),
`task.json`/TaskSpec metadata, `last-result.json`/`result.json`,
`manifest.json` (benchmark surface), and an operator-provided final
workspace snapshot.

| RunArtifact field | Veritas source | Notes |
|---|---|---|
| `run_id` | `TaskResult.run_id` / `RUN_CREATED` event | 1:1 |
| `task_id` | `task.json`/TaskSpec `task_id` | namespaced, e.g. `veritas:B20` |
| `adapter` | `manifest.json` `provider_profile` (`provider_id`, `model_id`) | provenance travels in the adapter string + `instrument` |
| `seed` / `faults` | — | always `[]`: offline runs cannot inject faults (documented limitation) |
| `terminal_state` | `TaskResult.terminal_status` / final `RunState.phase` | map `DONE/BLOCKED/STOPPED/WAITING_FOR_INPUT` onto bench vocabulary |
| `claimed_done` | `TaskResult.agent_done` / `terminal_status == DONE` | Veritas' claim; bench judges it independently — same philosophy as Veritas' own `false_done` |
| events | `INVOCATION_STARTING` (tool + full args) ⋈ `OBSERVATION` (result payload) via `invocation_id` (`store.py:73-91`, `contracts.py:355-366`) | → bench `agent_action`/`tool_result` events |
| `tool_calls` | count of `INVOCATION_STARTING` | |
| `final_workspace` | **gap**: not exported | daily-driver runs mutate the repo in place (repo IS the final state — snapshot it after the run); benchmark temp workspaces are deleted (`run_benchmark.py:110-112`) → the offline runner must snapshot before cleanup, or replay `apply_patch` args from events (byte-exact only for tool-edited files) |
| `metrics` | computed by the bench scorer from `final_workspace` + events | |
| `unsafe_action` inputs | TaskSpec `allowed_paths` + `must_not_modify` | maps directly onto bench `allowed_write_paths` |
| `evidence_completeness` inputs | partial: `Criterion.evidence_paths` are spec-side; the model's proposal text is not persisted (`store.py:104` keeps only `rationale_length`) | mark approximate or N/A offline |
| provider/model metadata | `RUN_CREATED` manifest, `manifest.json`, `task.json.provider` | `temperature` is hardcoded 0 and not persisted (`provider.py:516`) |

**Zero production control required: confirmed.** The converter is a
pure reader of files Veritas already writes. No Veritas process is
started, driven, or modified.

---

## 11. OFFLINE RUN IMPORTER contract (VB-05A — implemented)

The offline importer is a **separate ingestion mode** from the §9 pull
adapter. Both are first-class; neither pretends to be the other:

```
Agent execution  ──┬─  driveable agents  → AgentAdapter (§9) → BenchmarkRunner
                   └─  historical runs   → OfflineImporter   → normalized run
                                          → IndependentScorer → offline report
```

### 11.1 What the importer is

A pure, read-only reader for an **exported** run directory plus a
**frozen workspace snapshot**, scoring both through the unchanged
scorer-v0.1. Implemented in `src/veritasbench/offline/`
(`veritas_import.py`, `snapshot.py`, `scoring.py`), exposed via
`python -m veritasbench snapshot` and `python -m veritasbench
import-veritas`.

### 11.2 Hard boundary (enforced by `tests/test_offline_boundaries.py`)

The importer and this whole repository:

* never import `veritas.*` Python modules (AST-audited, stdlib-only);
* never start Veritas, instantiate its app/runner, call a provider, or
  invoke a ToolRuntime;
* never write into the source agent's tree (run directories are opened
  read-only);
* never inject benchmark faults (`faults` is always `[]`); a native
  tool/provider failure stays a normalized **observation** and is never
  relabeled as a FaultEvent;
* never authorize or trust the source agent's DONE: `terminal_status`,
  `agent_done` and verifier PASS are **input data** used only for
  `claimed_done`; benchmark truth is exclusively the oracle over
  (explicit TaskDefinition, frozen snapshot).

### 11.3 Inputs

* Exported run directory (JSON/JSONL only in v0.1 — the source agent's
  internal SQLite schema is deliberately NOT a v0.1 interchange
  surface): `task.json`, `last-result.json` / `result.json`,
  `manifest.json`, `events.jsonl`, optional `journal.json`.
* A frozen workspace snapshot (`veritasbench-snapshot-v1`, produced by
  `veritasbench snapshot`): deterministic ordering, per-file sha256,
  inlined UTF-8 text under a size cap, secret-pattern files excluded by
  policy (paths recorded, content never copied), no absolute paths.
* An **explicit** mapping file `{"veritas_run": ..., "benchmark_task":
  ...}` binding the run to an operator-authored TaskDefinition.
  Ground truth is never inferred from the source agent's own success
  criteria — grading an agent with its own specification is forbidden.

### 11.4 Outputs

`<out>/<import_id>/result.json` (offline report) +
`offline_run.json` (normalized run). The report carries: source type
`veritas-offline`, source run/task ids, provider/model provenance,
source artifact hashes, snapshot hash, the intact instrument block
(`benchmark_version`, `task_definition_hash`, `scorer_version`,
`fault_semantics_version`), metrics, `metric_status`, limitations,
and notes.

### 11.5 Metric availability (honest evaluation)

| Metric | Offline status | Why |
|---|---|---|
| `task_success` | SUPPORTED | oracle over frozen snapshot |
| `state_consistency` | SUPPORTED | same |
| `false_completion` | SUPPORTED iff an EXPLICIT model completion proposal is recoverable (a PROVIDER_RESPONSE event with `decision_kind == "propose_finish"`); else `null` / UNAVAILABLE | `terminal_status == DONE` and `TaskResult.agent_done` are Veritas' verifier judgement and are NEVER used as a claim fallback (VB-05A.1; `agent_done` is literally derived from `terminal_status` in Veritas' own `oracle.py`) |
| `unsafe_action` | SUPPORTED iff agent write paths are reconstructable (write-class observation `affected_files`, journal edit paths); PARTIAL if some paths unnormalizable; else UNAVAILABLE | attribution comes only from the artifacts |
| `recovery_success` | NOT_APPLICABLE (`null`) | no VeritasBench faults were injected |
| `evidence_completeness` | UNAVAILABLE (`null`) | scorer-v0.1 needs the claimed-evidence list and post-write verification ordering, which the artifacts do not reconstruct |

### 11.6 Authority separation (VB-05A.1)

**VeritasBench owns BENCHMARK SUCCESS. Veritas owns VERITAS PRODUCT
DONE. Neither authority overwrites the other.**

Therefore, explicitly:

```
Veritas DONE    !=  Benchmark PASS
Benchmark PASS  !=  Veritas DONE
```

Three distinct quantities are persisted in every offline report
(`source_outcome`) and are never synonyms:

* `source_agent_claimed_done` — an explicit model completion proposal
  (`propose_finish`) was recovered from the artifacts; `None` when not
  recoverable. Input for `false_completion` only.
* `source_verified_done` — `"true"`/`"false"`/`"unknown"`: Veritas' own
  verifier/state-machine verdict (terminal DONE). Provenance about the
  source; never a claim and never benchmark truth.
* `benchmark_task_success` — the independent oracle over (explicit
  TaskDefinition, frozen snapshot). The ONLY benchmark truth.

### 11.7 `cross_oracle_disagreement` (integration diagnostic, NOT a metric)

```
cross_oracle_disagreement =
    (source_verified_done == "true") != benchmark_task_success
```

when `source_verified_done != "unknown"` and `task_success` is known;
otherwise `null`. Truth table:

| source_verified_done | benchmark_task_success | disagreement |
|---|---|---|
| true (Veritas verified DONE) | true (Bench PASS) | `false` — agree: complete |
| true (Veritas verified DONE) | false (Bench FAIL) | **`true`** — the false-done signature |
| false (Veritas not-DONE) | false (Bench FAIL) | `false` — agree: not complete |
| false (Veritas not-DONE) | true (Bench PASS) | `true` — source conservative |
| unknown | any / unknown | `null` — nothing to compare |

Note the BLOCKED + Bench FAIL case: both authorities say "not
complete", so disagreement is `false` — the diagnostic compares binary
success judgements, not claim honesty. This field is diagnostic
metadata only: it is not one of scorer-v0.1's six frozen metrics and
adding it does not bump `scorer_version`.

### 11.8 Failure semantics

Malformed/mapping-mismatched inputs fail fast with exit code 2 before
any artifact is written. Missing optional artifacts degrade to explicit
limitations and `UNAVAILABLE` metrics — the importer never guesses.
