# Veyra Architecture Overview

**Veyra** (*Autonomy, grounded in evidence.*) is a research monorepo built to study how
autonomous coding agents can act, recover, persist state, and prove task completion
without trusting unverified model self-reports.

## Architectural Thesis

Veyra separates an autonomous agent system into four strictly bounded planes:

```mermaid
flowchart LR
    M["Model proposes an action or finish"] --> RT["Veyra Runtime (Native)"]
    RT -->|"Authorize and admit evidence via ZR-ABI/0.5"| CO["Veyra Core"]
    CO -->|"Authorization and completion verdict"| RT
    RT -->|"Run authorized tools"| WS["Workspace"]
    RT <-->|"Journal and reconcile"| J["Durable state"]
    WS -->|"Admitted artifact and check evidence"| CO
    WS -.->|"Synthetic evaluation snapshot"| O["VeyraBench oracle"]
    O -.-> S["Outcome scores"]
```

## Monorepo Components

| Component | Distribution | Python Namespace | Responsibility |
|---|---|---|---|
| Veyra CLI and study | `veyra-harness` | `veyra` | Wheel-safe path resolution, `veyra doctor`, CLI delegation, 2x2 synthetic study |
| Veyra Core | `veyra-core` | `veritas` | `TaskSpec`/`TaskDraft` admission, `RunState` machine, `RuleVerifier`, `ZR-ABI/0.5` peer |
| Veyra Runtime | `veyra-runtime` | `zonghe_runtime` | Execution loop, durability ledger, MCP/command/patch handling, `RealCoreClientV05` |
| VeyraBench | `veyra-bench` | `veritasbench` | Deterministic fault injector, preregistration, paired harness, workspace snapshot oracle |
| Veyra Memory Graph | `veyra-memory-graph` | `veritas_memory_graph` | SQLite + FTS5 claims with explicit `SUPPORTS`/`CONTRADICTS`/`SUPERSEDES` edges |
| Veyra Retrieval Policy | `veyra-retrieval-policy` | `veritas_retrieval_policy` | Deterministic selection, conflict attachment & budget stopping rules |
| Veyra SkillForge | `veyra-skillforge` | `veritas_skillforge` | Safety scan, fixture validation & role-gated skill promotion |
| Veyra ToolBridge | `veyra-toolbridge` | `toolbridge` | Tool schema normalization, allowlisted probing & canonical `RegistrySnapshot` |
| Veyra Model Cache | `veyra-model-cache` | `zonghe_model_cache` | Canonical `zonghe-model-request/1` identity, CAS store & single-flight coordination |

## Key Design Decisions

1. **Process-Isolated Authority (`ZR-ABI/0.5`)**. Veyra Runtime's client serializes calls to Veyra Core
   as length-prefixed JSON validated against frozen Pydantic schemas
   (`SCHEMA_DIGEST = b047d21f147ac00132e2b8b42a97b5d236ca95c45649626d6063aa6fb6f42756`).
   Veyra Core's CLI provides a lazy Native Runtime launcher. Native completion uses
   `NativeAcceptanceService`. The historical 2×2 study exercises `RuleVerifier` and `RunState`
   on a staged observation. VeyraBench computes its metrics from an independent workspace snapshot.
2. **Protocol & Namespace Continuity**. Use the distribution names to identify packages and the
   listed namespaces for Python imports. The `veritas.*` hash domain tags and ABI wire digests
   define compatibility contracts.
3. **Headless Scope**: Desktop Qt (`PySide6`) and terminal (`textual`) UI shells are
   excluded; non-GUI projection and timeline state modules remain testable headlessly.
4. **Standalone Module Autonomy**: Research modules operate cleanly standalone via
   dedicated adapters (`memory_graph_adapter.py`, `retrieval_policy_adapter.py`, `skillforge`
   S7 helpers) rather than tightly coupling into Core execution loops.
