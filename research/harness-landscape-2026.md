# Agent Harness Architecture Landscape (Static Source Survey, 2026)

> Adapted from the internal Zonghe comparative harness survey (`research/harness/REPORT.md`).
> All observations below come from static inspection of upstream source trees (plus
> public TypeScript declarations and release changelogs for closed-source baselines).
> Nothing in this document claims live performance, latency, or benchmark scores for
> third-party harnesses.

## 1. Architectural Lineage

Across ten contemporary agent harnesses, implementations form an interconnected design
family rather than ten isolated architectures:

- **Minimal loop kernels (`pi`)**: A sub-3,000-line core demonstrates that the basic
  model-tool loop requires very little orchestration code. Variants and UI/AI layers
  derived from `pi` appear in downstream harnesses such as OpenClaw, Kimi Code, and
  DeepSeek Harness.
- **Event-sourced / Effect runtimes (`opencode`)**: Effect-based structured runners and
  SQLite-backed durable inboxes inspired downstream forks such as MiMo Code.
- **Convention convergence (`Claude Code`)**: `AGENTS.md` / `CLAUDE.md` discovery,
  `SKILL.md` progressive disclosure, `PreToolUse` / `PostToolUse` / `Stop` hook
  semantics, and Anthropic wire-protocol compatibility emerged as cross-ecosystem
  interoperability conventions.
- **Heavy OS isolation (`Codex CLI`)**: Multi-platform OS sandboxing (Seatbelt,
  Landlock + seccomp, Windows isolation primitives) paired with SQLite/rollout indexing
  and Rust execution concurrency controls.

## 2. Ten Harnesses at a Glance

| System | Language / Shape | Core Loop Shape | Session Persistence | Sandbox Approach |
|---|---|---|---|---|
| Codex CLI | Rust workspace | `run_turn` loop | JSONL rollout + SQLite index | OS-native per platform + network proxy |
| Claude Code | TypeScript / native binary (closed engine; public `.d.ts`) | Event-stream turn stepper | JSONL transcripts | Bubblewrap + network proxy (Linux/WSL) |
| DeepSeek Harness | TypeScript monorepo (Cordis plugins) | `kick()` / `turn()` loop | Versioned compressed JSONL | Read-only default + ACL/bwrap/Landlock |
| ZCode | TypeScript monorepo | `turn-loop` runtime | SQLite (`node:sqlite`) | Process job confinement for MCP children |
| `pi` | Minimal TypeScript | ~1k-line agent loop | Append-only JSONL tree | Delegated to containers / extensions |
| OpenClaw | Large TS platform + Rust crates | Adapted `pi` loop | JSONL + optional SQLite | Optional Docker/SSH execution targets |
| Hermes Agent | Python + desktop client | Phased turn loop | Single SQLite + FTS5 | Multiple remote/container backends |
| `opencode` | TypeScript (Effect v2) | Draining LLM runner | SQLite event sourcing + inbox | Permission rules + bash AST analysis |
| Kimi Code | TypeScript (XState) | Dual-state turn machine | Git-like branching JSONL + blobs | Explicit non-sandbox host model |
| MiMo Code | TypeScript (`opencode` fork) | Shared `opencode` turn skeleton | SQLite (Drizzle) | None built-in |

## 3. Ten Cross-Ecosystem Convergences

1. **Same Outer Loop**: Assemble request -> stream model chunks -> validate & execute
   tool calls -> append results -> terminate cleanly when no tool calls remain. Real
   differences concentrate in steering queues, stop-hook vetoes (with circuit breakers),
   and bounded final steps.
2. **Three-Channel Tool Results**: Separating *model-facing content*, *UI display
   metadata*, and *structured programmatic output* prevents UI formatting or preview
   truncation from corrupting machine consumers.
3. **Spill-to-Artifact Over Silent Truncation**: Bounded head+tail previews paired with
   disk artifacts and offset-based re-read instructions (`Use offset=N to continue`) avoid
   silent data loss without blowing context budgets.
4. **Standardized Context Injection (`AGENTS.md`)**: Recursive upward repository
   discovery paired with home-directory user instructions became universal.
5. **Cache-Aware Context Compaction**: Compaction preserves stable prefix layers, keeps
   prompt-cache checkpoints on immutable boundaries, and avoids rewriting system headers
   mid-conversation (e.g., `in-history` updates).
6. **Replayable Event Streams**: Append-only JSONL trees or SQLite transactional logs
   underpin deterministic crash recovery, fork/rewind views, and the invariant that
   everything visible to the model is logged.
7. **Tiered Permissions + Hooks**: Shared `default` / `plan` / `bypass` modes paired with
   `allow` / `ask` / `deny` wildcards, spanning zero-builtin-policy extremes (`pi`) to
   OS-level sandboxes (`Codex`) or external classifier gating.
8. **Subagents Reuse the Same Loop**: Child sessions restrict tools, carry capability
   snapshots cleanly, usually disallow recursive grand-children, and emit structured
   completion summaries.
9. **Four-Piece Extension Stack**: MCP (often with deferred tool search), `SKILL.md`
   progressive disclosure, standardized lifecycle hooks, and multi-format plugin
   manifests.
10. **Reliability Dominates Code Complexity**: Backoff + `Retry-After` handling, partial
    stream salvage, failover, **persist-before-effect** invariants, and startup cleanup of
    stale in-flight tool state dominate real maintenance effort.

## 4. Five Genuine Architectural Divergences

1. **Direct Tool Calls vs. Code Mode**: Executing short sandboxed scripts (`run_code` /
   `execute_code`) cuts multi-turn schema overhead when tool catalogs grow large.
2. **JSONL vs. SQLite Storage**: Plain files simplify portability and diffs; SQLite buys
   transactional outboxes/inboxes and atomic durability.
3. **Summary Compaction vs. Checkpoint Rebuild**: Summary replacement competes with
   structured `MEMORY.md` / checkpoint injection and explicit context resets.
4. **Minimal Core vs. Built-In Sandbox**: Extension-delegated security contrasts with
   bundled multi-OS sandboxing.
5. **CLI Turn Runner vs. Persistent Multi-Channel Daemon**: Heartbeat polling, cron
   sessions, and external messaging gateways turn the harness into a long-lived host.

## 5. Implications for Veyra

Commodity turn loops can be written in a few hundred lines; real reliability differentiation
sits in **authority separation**, **durable persistence prior to side effects**,
**fail-closed verification before `DONE`**, and **cache/context invariants**. Veyra exists
to isolate and measure those exact verification and reliability mechanisms independently of
any single commercial CLI product.
