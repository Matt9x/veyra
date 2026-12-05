# Veritas ToolBridge — project-0015

Status: **v0.1 PLAN FROZEN**. The current repository contains descriptor,
normalization, registry, probe and snapshot implementations; the implementation
ledger records M1–M6 completion and closure. Those recorded results are historical
evidence, not a new test run. X4 and the Provider adapter remain unimplemented.

Veritas ToolBridge is a deterministic, provider-neutral, read-mostly capability discovery and
normalization layer that converts heterogeneous tool descriptions into provenance-preserving,
machine-readable **ToolDescriptors** and **CapabilityRegistry snapshots**.

It answers: what tools exist, where they come from, what their schemas are, what capabilities
they expose, whether they are currently available, and at what version — as evidence.

It never answers: whether a tool may run, whether a task is done, or what is true.
Those authorities stay with Veritas Core / 0010 (permission + execution) and the Verifier (DONE).

## Position in the Veritas family

```
Environment ─→ ToolBridge (0015, evidence only) ─→ Veritas Core (0010) ─→ Verifier ─→ VeritasBench (0011)
```

X4 (ToolBridge → Veritas Core adapter) is **designed as a seam, not implemented**.
Projects 0010–0014 require zero modification. ToolBridge imports none of them.

## Document map

| Document | Purpose |
|---|---|
| [AGENTS.md](AGENTS.md) | Working rules; frozen semantic authority; red lines |
| [PRODUCT_CHARTER.md](PRODUCT_CHARTER.md) | One-liner, user/consumer, success criteria, non-goals |
| [AUTHORITY_BOUNDARIES.md](AUTHORITY_BOUNDARIES.md) | MAY / MUST-NOT constitution, fail-open/closed matrix |
| [ARCHITECTURE.md](ARCHITECTURE.md) | Modules, dependency direction, source taxonomy, bounds |
| [DOMAIN_MODEL.md](DOMAIN_MODEL.md) | All contract types: fields, invariants, identity, equality |
| [API_SPEC.md](API_SPEC.md) | Public API, error model, TOML config schema |
| [SNAPSHOT_SPEC.md](SNAPSHOT_SPEC.md) | Canonical JSON, non-self-referential digest, raw-evidence split |
| [SECURITY.md](SECURITY.md) | Secrets, paths, probe safety, untrusted metadata |
| [TEST_PLAN.md](TEST_PLAN.md) | Invariants I01–I12, adversarial matrix A1–A15, M0 suite |
| [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md) | M0–M6 milestones, 26 tasks with IDs |
| [DECISIONS.md](DECISIONS.md) | D01–D20 decision register + P0.1 closures |

## Quick facts

- Language/runtime: Python >=3.12, src layout `src/toolbridge/`.
- Runtime dependency: `pydantic>=2,<3` only. Dev: `pytest`. No database, no network, no LLM SDK.
- Primary v0.1 output: deterministic `RegistrySnapshot` (canonical JSON, `sha256:`-digested) + local `RunReport`.
- Source taxonomy v0.1: `MCP` (stdio discovery only), `CLI` (declarative + allowlisted probes),
  `NATIVE` (in-process declarations), `PROVIDER` (interface reserved, adapter NOT_IMPLEMENTED).

## Verification

```bash
python -m pytest -q          # from the project root
```

Git is initialized on flat `main`. Git writes still require explicit operator
confirmation; no slash-namespaced refs.
