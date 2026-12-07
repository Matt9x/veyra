# Package & Research Maturity Matrix

Every package in the Veyra monorepo carries explicit scope, verification commands, and
honesty labels so users know which components are integrated kernels vs. frozen standalone
research mechanisms.

## Package Inventory

| Component | Distribution | Import Namespace | Version | Role | Maturity Tier | Primary Verification Command |
|---|---|---|---|---|---|---|
| Veyra CLI and study | `veyra-harness` | `veyra` | `0.1.0rc2` | Root CLI, wheel path resolver, `doctor`, 2x2 study | Research Preview (`0.1.0rc2`) | `python scripts/test_all.py --only integration:pytest` |
| Veyra Core | `veyra-core` | `veritas` | `0.1.0rc2` | Headless authority kernel, `RunState`, `RuleVerifier`, `ZR-ABI/0.5` peer | Integrated Headless Kernel | `python scripts/test_all.py --only core:pytest` |
| Veyra Runtime | `veyra-runtime` | `zonghe_runtime` | `0.1.0rc2` | Headless execution loop, durability journal, scheduling, host client | Integrated Headless Runtime | `python scripts/test_all.py --only runtime` |
| VeyraBench | `veyra-bench` | `veritasbench` | `0.1.0` | Fault injection, preregistration, paired harness, workspace oracle | Evaluation Harness (`v0.1`) | `python scripts/test_all.py --only benchmark:pytest` |
| Veyra Memory Graph | `veyra-memory-graph` | `veritas_memory_graph` | `0.1.0` | Temporal claim lineage, explicit conflicts, SQLite + FTS5 | Standalone Mechanism (Frozen `v0.1`) | `python scripts/test_all.py --only memory-graph` |
| Veyra Retrieval Policy | `veyra-retrieval-policy` | `veritas_retrieval_policy` | `0.1.0` | Evidence selection, conflict preservation, stopping policy | Standalone Mechanism (Frozen `v0.1`) | `python scripts/test_all.py --only retrieval-policy:pytest` |
| Veyra SkillForge | `veyra-skillforge` | `veritas_skillforge` | `0.1.0` | Skill proposal, independent validation, gated promotion | Standalone Mechanism (Frozen `v0.1`) | `python scripts/test_all.py --only skillforge:pytest` |
| Veyra ToolBridge | `veyra-toolbridge` | `toolbridge` | `0.1.0` | Tool discovery, schema normalization, probes, canonical snapshot | Standalone Mechanism (Frozen `v0.1`) | `python scripts/test_all.py --only toolbridge:pytest` |
| Veyra Model Cache | `veyra-model-cache` | `zonghe_model_cache` | `0.1.0` | Exact request identity, CAS storage, single-flight coordination | Standalone Mechanism (Frozen `v0.1`) | `python scripts/test_all.py --only model-cache:pytest` |

Verification commands identify the intended test entry points. The
[RC2 qualification record](../reproducibility/TEST-QUALIFICATION.md#rc2-research-preview-status)
describes the evidence available for the fixed commit.

Distribution names use the Veyra brand. Python imports and machine-facing identifiers
preserve compatibility with callers and persisted records. [Naming audit](../provenance/NAMING-AUDIT.md)

## Headless boundaries

| Area | Responsibilities retained in the Research Preview |
|---|---|
| Core `veritas.desktop` | `timeline.py` and `projections_v2.py` fold and project task or event state for the Core CLI and diagnostics. [Core README](../../packages/core/README.md) |
| Runtime `zonghe_runtime.desktop` | Status and activity projections, the local command service and authenticated IPC, host settings and provider profiles, and composition of Runtime sessions with a separate Core process. [Runtime README](../../packages/runtime/README.md) |
| GUI presentation | PySide6 and Electron GUI surfaces are outside the public research scope. |

## Cross-Package Integration Seams

| Seam | Mechanism | Default State | Verification Proof |
|---|---|---|---|
| Veyra Runtime → Veyra Core | Subprocess framed RPC (`ZR-ABI/0.5`) | Selected by Native Runtime composition | `runtime:core-abi` + `tests/integration/test_core_runtime_abi_v05.py` |
| Native Runtime completion | Real edit, protected verification demand and Native acceptance receipt | Explicit offline disposable composition | `python -m veyra.native_demo` · [case boundaries](../NATIVE_RUNTIME_DEMO.md) |
| Veyra Core → Veyra Memory Graph | Lazy read-only recall (`VERITAS_MEMORY_GRAPH`) | **OFF** | `tests/integration/test_core_memory_retrieval_adapters.py` |
| Veyra Core → Veyra Retrieval Policy | Lazy X1 router (`VERITAS_RETRIEVAL_POLICY_X1`) | **OFF** | `tests/integration/test_core_memory_retrieval_adapters.py` |
| Veyra Model Cache → Veyra Runtime | Read-only request body compatibility guard | Verification-only | `packages/model-cache/tests/test_runtime_compatibility.py` |
| Veyra SkillForge → trajectory logs | Offline candidate extractor (`S7`) | Manual CLI/API | `packages/skillforge/tests/test_evidence_summary_live.py` |
| Veyra ToolBridge → Veyra Core (`X4`) | Designed seam contract | Not wired live | `packages/toolbridge/docs/x4/X4_INTEGRATION_CONTRACT.md` |

The frozen Veyra Model Cache workspace namespace normalizes backslashes as path separators.
On POSIX, its qualified workspace path names use forward slashes for hierarchy and exclude
literal backslash characters in path components.

## Explicit Non-Goals in `0.1.0rc2`

- PySide6 and Electron GUI surfaces and Textual TUI shells are excluded (`DESKTOP_SURFACE_EXCLUDED`).
- VeyraBench ships scripted harnesses and internal study adapters.
- The 20-run flagship study and the 40-run preregistered ablation use deterministic adapters
  with zero LLM calls. Real-model task performance is unmeasured.
