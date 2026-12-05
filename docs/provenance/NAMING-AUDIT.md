# Naming & Compatibility Audit

## 1. Brand Selection & Registry Conflict Check

| Surface | Selected Identifier | Conflict Check Result | Notes |
|---|---|---|---|
| Public Project & Repository | **Veyra** / `Matt9x/veyra` | Clear on owner account (`Matt9x`) | *"Autonomy, grounded in evidence."* |
| Root PyPI Distribution | `veyra-harness` | PyPI package name `veyra` already occupied (`nishal21/veyra`); avoided collision | Avoids shadowing or trademark confusion |
| Unified CLI Command | `veyra` (`veyra.cli:main`) | Clear inside workspace/virtualenv | Entrypoint for `info`, `doctor`, `demo`, `bench`, `core` |
| Kernel Distribution | `veyra-core` | Clear | Packages headless `veritas` namespace |
| Runtime Distribution | `veyra-runtime` | Clear | Packages headless `zonghe_runtime` namespace |
| Evaluation & Modules | `veritasbench`, `veritas-memory-graph`, `veritas-retrieval-policy`, `veritas-skillforge`, `veritas-toolbridge`, `zonghe-model-cache` | Preserved upstream package metadata | Avoids breaking existing imports & metadata guards |

## 2. Preserved Wire & Cryptographic Identities

Brand migration intentionally stops at public packaging and documentation boundaries:

- **Wire Protocol**: `ZR-ABI/0.5`, frozen `SCHEMA_DIGEST = b047d21f147ac00132e2b8b42a97b5d236ca95c45649626d6063aa6fb6f42756`.
- **Core Hash Domains**: All 17 `veritas.*` domain-separation strings preserved verbatim.
- **Model Cache Request Schema**: `zonghe-model-request/1`, `zonghe-canonical-json/1`, `zonghe.model-request/v1`.
- **Internal Module Namespaces**: `veritas`, `zonghe_runtime`, `veritasbench`, `veritas_memory_graph`, `veritas_retrieval_policy`, `veritas_skillforge`, `toolbridge`, `zonghe_model_cache`.
