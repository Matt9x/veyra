# Adapted Harness Research Notes

> **Scope & Epistemic Boundary**: The documents in this directory are curated,
> sanitized research notes adapted from static source inspections conducted in
> October 2026 during the Veritas / Zonghe engineering optimization effort.
> They reflect **static code reading** at those snapshots and are **not** live
> runtime benchmarks of third-party coding agents. Local machine paths, internal
> ledger references, and non-public audit metadata have been stripped.

## Documents

- [harness-landscape-2026.md](harness-landscape-2026.md) — Comparative lineage, execution loops, storage engines, sandboxing, context compaction, and extension patterns observed across ten agent harnesses (`pi`, `opencode`, `Codex CLI`, `Claude Code`, `DeepSeek Harness`, `ZCode`, `OpenClaw`, `Hermes Agent`, `Kimi Code`, `MiMo Code`).
- [harness-patterns-and-antipatterns.md](harness-patterns-and-antipatterns.md) — Eighteen concrete architectural patterns (`M01`–`M18`) with verification criteria and eight anti-patterns explaining what Veyra deliberately chooses **not** to copy blindly.
- [ecosystem-mechanisms.md](ecosystem-mechanisms.md) — Focused architectural study of repository maps (`aider`), event projections vs. authoritative logs (`software-agent-sdk`), checkpoint durability (`langgraph`), and strict component isolation boundaries.
