# Naming and Compatibility Audit

## Distribution names and Python imports

The [Veyra repository](https://github.com/Matt9x/veyra) defines these distributions for installation from source. No public PyPI releases are listed under the nine distribution names below. The [PyPI project called `veyra`](https://pypi.org/project/veyra/) belongs to another project.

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

The renamed distributions retain the Python import names above and the identities used by protocols, schemas and persisted records.

- **Wire Protocol**: `ZR-ABI/0.5`, frozen `SCHEMA_DIGEST = b047d21f147ac00132e2b8b42a97b5d236ca95c45649626d6063aa6fb6f42756`.
- **Core Hash Domains**: All 17 `veritas.*` domain-separation strings preserved verbatim.
- **Model Cache Request Schema**: `zonghe-model-request/1`, `zonghe-canonical-json/1`, `zonghe.model-request/v1`.
- **Model Cache Epoch and Key**: `zonghe-model-cache/epoch-1`, `zonghe-model-cache-key/1`.
- **ToolBridge MCP Client**: `veritas-toolbridge`.
