# Agent Harness Reliability Patterns and Anti-Patterns (`M01`–`M18`)

> Adapted from the Zonghe optimization technical reference analysis. All observations
> reflect static source inspections conducted at fixed snapshots; no claims here substitute
> for live end-to-end benchmarks.

## Architectural Patterns Worth Transferring

### `M01`: Truncated Model Responses Must Invalidate the Whole Tool Batch
Syntactically parseable JSON does not imply complete model intent: stopping with `length`
or `max_tokens` can clip trailing arguments or drop sibling calls in the same turn. A
reliable harness rejects the entire batch before executing any side effects, records usage
honestly, and leaves the task unfinished.

### `M02`: Separate Tool Output Consumers (`content` vs. UI vs. Structured)
UI summaries, truncated model previews, and programmatic receipts must remain distinct
projections over a single canonical tool output record. Truncating a preview for context
budget must never corrupt downstream hash or artifact checks.

### `M03`: Durably Enqueue Inputs Before Promoting Into Session History
User steering or follow-up messages submitted mid-run should persist into a transactional
inbox and promote serially at safe boundaries so crashes never silently drop or duplicate
operator directives.

### `M04`: Separate In-Turn `steer` From Post-Turn `followUp`
Modifying an active step ("change target parameter X") differs fundamentally from queueing
subsequent work ("after finishing, check Y"). Merging the two breaks in-flight approvals and
effect attribution.

### `M05`: Persist-Before-Effect Cannot Be Masked by UI Success
Side-effect intent must commit to durable storage *before* launching an external action; UI
projections cannot fabricate completion when intent logging or receipt persistence fails.
Veyra enforces explicit separation between `"never ran"`, `"ran and settled"`, and
`"OUTCOME_UNKNOWN"`.

### `M06`: Separate Salvaged Stream Text From Execution Qualification
Interrupted streams may be surfaced cleanly as `aborted` / `interrupted` diagnostic text
for operators, provided partial tool arguments or model claims inside incomplete turns never
authorize tool calls or task completion.

### `M07`: Treat Retries as Typed Error Taxonomy + Budget Accounting
Transport retries, `Retry-After` capping, and failover must distinguish "never sent",
"stream interrupted after partial output", and "side effect outcome unknown" — honoring
hard task/wall/token budgets and blocking automatic replay of unknown non-idempotent writes.

### `M08`: Honest Spill-to-Disk Recovery Metadata
Spill handlers must report byte/line counts and explicit artifact references *only* when the
artifact actually wrote cleanly and remains accessible under the caller's permissions;
otherwise fail openly rather than pointing to an unreadable path.

### `M09`: Price-Aware Multimodal Budgets With Visible Degradation
Media sizing should track active provider pricing rather than arbitrary fixed token heuristics
while preserving structured execution bounds.

### `M10`: Context Compaction Requires Explicit Verification & Rollback Safety
Summarization can itself fail or truncate. Context replacement must be transactional: verify
that summaries preserve active task constraints, approvals, and unresolved failures before
switching context views.

### `M11`: Single Consolidation Point for Prompt-Cache Markers
Cache breakpoints (`cache_control`) must be inserted at deterministic request-assembly
boundaries without mutating historical authority or tool schemas implicitly.

### `M12`: Capability-Gated `in-history` System Prompt Updates
Dynamic instructions belong in versioned, capability-checked update projections rather than
rewriting system prefixes silently, ensuring provider switching triggers clean re-baselining.

### `M13`: Filter Tool Search Candidates by Authorization *Before* Top-K Truncation
Deferred tool discovery must enforce capability and permission allowlists *before*
ranking and slicing top-k results so revoked or out-of-scope tools are never surfaced, and
surface hits still undergo full call-time authorization.

### `M14`: Pair Concurrency With Explicit Admission & Cancellation Settlement
Reader-writer locks over declared paths/scopes must integrate with reservation accounting
and cancellation settlement rather than naively wrapping calls in parallel async gathers.

### `M15`: Subagents Inherit Tightened Capability Snapshots & Causal Links
Delegated workers must inherit strict subsets of parent paths/capabilities/budgets and
halt cleanly when parent ownership revokes or completes — subagent text claims must never
self-certify parent completion.

### `M16`: Append Trees Enable Rewind Without Copying Old Permissions
Session forks can branch over immutable event trees without conflating message branches
with filesystem rollback or duplicating stale human approvals onto new mutations.

### `M17`: Disable Tools Explicitly on Final Budget Exhaustion Turns
Setting tool choice cleanly to `none` at hard step ceilings prevents wasted tool calls while
preserving final status transparency — without relaxing hard completion gates.

### `M18`: Evaluate Candidates With Preregistered Paired Trials
Hold task specs, seeds, environments, and budgets fixed across baseline vs. candidate
variants while auditing false completions and recovery separately from raw pass rates.

---

## Eight Anti-Patterns Veyra Avoids

1. **No Framework Rewrite Churn**: Do not rewrite working Veyra Core and Veyra Runtime state
   machines into external orchestration frameworks just to mimic JS/Rust ecosystems.
2. **No Blind Constant Copying**: Retry counts, timeouts, and compaction thresholds must
   derive from measured task constraints, not borrowed defaults.
3. **No Toy Security Equivalence**: Application-level allowlists are never equivalent to
   OS isolation primitives.
4. **No Dual Truth Stores**: UI, cache, memory graphs, and projections consume canonical
   authority records rather than maintaining competing sources of `DONE` or usage truth.
5. **No Unpinned Evidence Weighting**: Shared patterns across direct source forks represent
   common ancestry, not independent validation.
6. **No Public-Type Speculation**: Public `.d.ts` shapes prove interface contracts, not
   internal engine correctness.
7. **No Confusing Text Cancellation With World Rollback**: Aborting an LLM stream or
   forking conversation state does not undo already-executed workspace writes or child
   processes.
8. **No Overriding Unknown Side Effects as Success**: Unverified completion claims and
   ambiguous crash states must stay fail-closed (`OUTCOME_UNKNOWN` / `REPAIR_REQUIRED`).
