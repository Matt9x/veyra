# License & Copyright Review

## 1. Current Repository State (License Hold Active)

Per owner governance carried over from `project-0035-zonghe-release`:

- **No root `LICENSE` file** is present in the `0.1.0rc1` release candidate.
- **Root `pyproject.toml` omits a `license` field** so no package wheel asserts an unratified root license claim.
- `scripts/audit_oss_hygiene.py` actively checks that neither a root `LICENSE*` file nor a root `pyproject.toml` `license` field is added prematurely before explicit owner ratification.

## 2. Per-Package Audited Declarations

Inspected directly across all nine `pyproject.toml` manifests:

| Package Directory | Distribution | Declared `license` Metadata | Physical `LICENSE` File in Package |
|---|---|---|---|
| `.` | `veyra-harness` | None (held pending review) | None |
| `packages/core` | `veyra-core` | None | None |
| `packages/runtime` | `veyra-runtime` | None | None |
| `packages/benchmark` | `veritasbench` | None | None |
| `packages/memory-graph` | `veritas-memory-graph` | `MIT` (`license = {text = "MIT"}`) | None |
| `packages/retrieval-policy` | `veritas-retrieval-policy` | None | None |
| `packages/skillforge` | `veritas-skillforge` | None | None |
| `packages/toolbridge` | `veritas-toolbridge` | None | None |
| `packages/model-cache` | `zonghe-model-cache` | None | None |

## 3. Proposed Open-Source Licensing ([LICENSE-PROPOSAL.md](../../LICENSE-PROPOSAL.md))

1. **Primary Repository License (Proposed)**: **Apache License 2.0 (`Apache-2.0`)** — provides explicit patent grants alongside clean permissive reuse for benchmark harnesses and enterprise researchers.
2. **Subpackage Attribution Preservation**: Retain `packages/memory-graph` under its declared **MIT** license (`MIT` metadata in `packages/memory-graph/pyproject.toml`), documented in [THIRD-PARTY-NOTICES.md](../../THIRD-PARTY-NOTICES.md).
3. **Runtime Dependency Posture**: Veyra core runtime dependencies across the entire monorepo are Python stdlib plus `pydantic` (MIT) and `jsonschema` (MIT), with `pytest` (MIT) and `ruff` (MIT) for development. No copyleft runtime dependencies exist.
