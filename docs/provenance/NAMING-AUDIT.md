# Naming and Compatibility Audit

## Distribution names and Python imports

Veyra is the public project name. Install the distributions below from this repository
using the [Quick Start](../../README.md#quick-start). The Research Preview is distributed
through GitHub. The `veyra` command and Python import belong to `veyra-harness`.

| Component | Distribution name | Python import |
|---|---|---|
| Veyra | `veyra-harness` | `veyra` |
| Veyra Core | `veyra-core` | `veritas` |
| Veyra Runtime | `veyra-runtime` | `zonghe_runtime` |
| VeyraBench | `veyra-bench` | `veritasbench` |
| Veyra Memory Graph | `veyra-memory-graph` | `veritas_memory_graph` |
| Veyra Retrieval Policy | `veyra-retrieval-policy` | `veritas_retrieval_policy` |
| Veyra SkillForge | `veyra-skillforge` | `veritas_skillforge` |
| Veyra ToolBridge | `veyra-toolbridge` | `toolbridge` |
| Veyra Model Cache | `veyra-model-cache` | `zonghe_model_cache` |

The main CLI command is `veyra`. VeyraBench and Veyra SkillForge provide `veyra-bench` and `veyra-skillforge` alongside the compatible `veritasbench` and `skillforge` commands. The [asset migration record](ASSET-MIGRATION-RECORD.md) records the original project names and revisions. The [license review](LICENSE-REVIEW.md) records the applicable terms.

## Preserved protocol and identity strings

The distributions retain the Python namespaces used by existing callers and process
entry points, including `veritas.zr_abi_v05`. Wire and persistence identities are
separate compatibility contracts. Both ends of the Core–Runtime connection must agree
on the protocol and schema digest. The hash domains and cache identifiers preserve
persistent identity across packaging and branding changes.

- **Wire Protocol**: `ZR-ABI/0.5`, frozen `SCHEMA_DIGEST = b047d21f147ac00132e2b8b42a97b5d236ca95c45649626d6063aa6fb6f42756`.
- **Core Hash Domains**: All 17 `veritas.*` domain-separation strings preserved verbatim.
- **Model Cache Request Schema**: `zonghe-model-request/1`, `zonghe-canonical-json/1`, `zonghe.model-request/v1`.
- **Model Cache Epoch and Key**: `zonghe-model-cache/epoch-1`, `zonghe-model-cache-key/1`.
- **ToolBridge MCP Client**: `veritas-toolbridge`.

The `desktop` namespace retained in Core and Runtime contains headless code.
See [headless boundaries](../architecture/MATURITY-MATRIX.md#headless-boundaries).
