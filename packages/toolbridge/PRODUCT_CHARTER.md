# PRODUCT_CHARTER — Veritas ToolBridge v0.1

## One-liner

Veritas ToolBridge is a deterministic, provider-neutral, read-mostly capability discovery and
normalization layer that converts heterogeneous tool descriptions into provenance-preserving,
machine-readable ToolDescriptors and CapabilityRegistry snapshots.

## Primary user

The Veritas operator/developer who runs discovery on a machine (or an embedded host process)
and wants a trustworthy, reproducible inventory of the tools available in that environment.

## Primary consumer

- v0.1: the operator, plus any file reader — the snapshot is a standalone artifact.
- Future (X4, deferred): Veritas Core (0010) consumes the snapshot via an adapter to inform
  permission/execution decisions that ToolBridge itself never makes.

## Primary input

An operator-authored TOML configuration declaring sources (MCP servers, CLI tools, native
declarations, reserved provider section) and probe/privacy settings; plus whatever metadata
those sources report at scan time.

## Primary output

1. `RegistrySnapshot` — deterministic, canonical-JSON, `sha256:`-digested inventory of tools,
   capabilities, availability, and provenance. Time-free; replayable.
2. `RunReport` — local-only diagnostics: timings, `observed_at`, full paths, bounded
   secret-safe raw evidence, per-source/per-tool failure detail.

## Success criteria (v0.1, standalone)

1. Same recorded evidence state ⇒ byte-identical snapshot (I08), verified by replay harness.
2. `tool_id` is deterministic and restart-stable (I01); enumeration order never leaks (I02).
3. Malformed/unsupported schemas are never advertised as normalized (I03); lossy status is
   explicit with the raw preserved by digest.
4. An unavailable source or timed-out probe is never reported AVAILABLE (I04); probes are
   bounded and clean up their child processes (I05).
5. Secret values never appear in snapshot, RunReport, logs, or errors (I06).
6. Provenance survives normalization (I07); raw evidence is digest-recorded, never inlined
   into the snapshot (I08-raw).
7. The registry answers "which tools expose capability X" deterministically and never ranks
   or selects a "best" tool (I09).
8. The public API cannot execute a user task, return a permission decision, mutate task
   authority, or declare DONE (I10, structural test T5).
9. v0.1 succeeds with zero modification to, and zero imports from, projects 0010–0014.

## Non-goals (v0.1)

Tool execution; permission decisions; TaskSpec/budget mutation; task planning; agent
orchestration; truth judgement; DONE declaration; tool selection/ranking policy; capability
requirement resolution for skills (0013 concern); MCP invocation or task orchestration over
MCP; provider adapters; persistence/database; telemetry platform; auto-install/repair;
X4 integration; VeritasBench integration.

## Original intent

> "Independent Tool Capability Registry + MCP/Native Tool Schema Normalization +
> Compatibility Probe for future Veritas use, without becoming an execution/runtime/
> permission system."

Every milestone M0–M6 serves exactly this intent. Scope drift targets (planner, agent
runtime, MCP executor, permission engine, tool selection policy, environment manager,
installer, repair daemon) are explicitly rejected. ORIGINAL_INTENT_GATE: PASS.
