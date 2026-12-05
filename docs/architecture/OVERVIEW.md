# Veyra Architecture Overview

**Veyra** (*Autonomy, grounded in evidence.*) is a research monorepo built to study how
autonomous coding agents can act, recover, persist state, and prove task completion
without trusting unverified model self-reports.

## Architectural Thesis

Veyra separates an autonomous agent system into four strictly bounded planes:

```mermaid
flowchart LR
    M["Model / Agent Adapter (Proposes Actions)"] -->|ActorDecision| RT["Veyra Runtime (zonghe_runtime)"]
    RT -->|"ZR-ABI/0.5 Framed RPC"| CO["Veyra Core (veritas Kernel)"]
    CO -->|"Reservation + Authorization Receipt"| RT
    RT -->|"Tool Execution & Durable Journal"| WS["Target Workspace"]
    CO -->|"EvidenceGate / IntentGate / RuleVerifier"| DONE["Sole Finisher (RunState.finish -> DONE)"]
    VB["VeritasBench (veritasbench)"] -->|"TaskBrief Only (No Oracle Leak)"| M
    VB -->|"Fault Injection (4 Classes)"| WS
    VB -->|"Independent Snapshot Oracle"| SCORE["Metrics & Classification"]
    MOD["Research Modules (MemoryGraph, RetrievalPolicy, SkillForge, ToolBridge, ModelCache)"] -.->|"Advisory / Evidence Only (No Authority)"| CO
    MOD -.->|"Advisory / Identity Only"| RT
```

## Monorepo Components

| Layer | Distribution | Python Namespace | Responsibility |
|---|---|---|---|
| Facade & Study CLI | `veyra-harness` | `veyra` | Wheel-safe path resolution, `veyra doctor`, CLI delegation, 2x2 synthetic study |
| Authority Kernel | `veyra-core` | `veritas` | `TaskSpec`/`TaskDraft` admission, `RunState` machine, `RuleVerifier`, `ZR-ABI/0.5` peer |
| Headless Runtime | `veyra-runtime` | `zonghe_runtime` | Execution loop, durability ledger, MCP/command/patch handling, `RealCoreClientV05` |
| Fault Evaluation | `veritasbench` | `veritasbench` | Deterministic fault injector, preregistration, paired harness, workspace snapshot oracle |
| Temporal Memory | `veritas-memory-graph` | `veritas_memory_graph` | SQLite + FTS5 claims with explicit `SUPPORTS`/`CONTRADICTS`/`SUPERSEDES` edges |
| Retrieval Policy | `veritas-retrieval-policy` | `veritas_retrieval_policy` | Deterministic selection, conflict attachment & budget stopping rules |
| Skill Governance | `veritas-skillforge` | `veritas_skillforge` | Safety scan, fixture validation & role-gated skill promotion |
| Tool Discovery | `veritas-toolbridge` | `toolbridge` | Tool schema normalization, allowlisted probing & canonical `RegistrySnapshot` |
| Exact Model Cache | `zonghe-model-cache` | `zonghe_model_cache` | Canonical `zonghe-model-request/1` identity, CAS store & single-flight coordination |

## Key Design Decisions

1. **Process-Isolated Authority (`ZR-ABI/0.5`)**: Runtime never imports `veritas`; Core
   never imports `zonghe_runtime`. Cross-boundary calls serialize over length-prefixed JSON
   validated against frozen Pydantic schemas (`SCHEMA_DIGEST = b047d21f147ac00132e2b8b42a97b5d236ca95c45649626d6063aa6fb6f42756`).
2. **Protocol & Namespace Continuity**: Public branding is **Veyra**, while existing Python
   namespaces (`veritas`, `zonghe_runtime`, etc.), `veritas.*` hash domain tags, and ABI
   wire digests remain intact to avoid invalidating verified invariants and regression controls.
3. **Headless Scope**: Desktop Qt (`PySide6`) and terminal (`textual`) UI shells are
   excluded; non-GUI projection and timeline state modules remain testable headlessly.
4. **Standalone Module Autonomy**: Research modules operate cleanly standalone via
   dedicated adapters (`memory_graph_adapter.py`, `retrieval_policy_adapter.py`, `skillforge`
   S7 helpers) rather than tightly coupling into Core execution loops.
