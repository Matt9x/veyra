# ADR-0001: Research Monorepo and Protocol / Namespace Preservation

- **Status**: Accepted
- **Date**: 2026-12-05

## Context

Veyra consolidates nine previously separate repositories and research packages derived from
Veritas and Zonghe into a unified open-source research workspace. A naive full-tree string
rename (`veritas` -> `veyra`, `zonghe_runtime` -> `veyra_runtime`) would silently alter
frozen cryptographic hash domains, break wire-protocol digests (`ZR-ABI/0.5`), and invalidate
structural boundary checks across subsystems.

## Decision

1. Organize the open-source repository as a **single Python Research Monorepo** under
   `packages/` plus the top-level `veyra-harness` distribution (`src/veyra/`).
2. **Separate Brand Migration from Protocol Migration**:
   - Public brand, repository (`veyra`), root distribution (`veyra-harness`), CLI (`veyra`),
     and facade docs use **Veyra**.
   - Existing internal Python package namespaces (`veritas`, `zonghe_runtime`, `veritasbench`,
     `veritas_memory_graph`, `veritas_retrieval_policy`, `veritas_skillforge`, `toolbridge`,
     `zonghe_model_cache`), the 17 domain-separated `veritas.*` hash tags, and the pinned
     `ZR-ABI/0.5` contract (`SCHEMA_DIGEST = b047d21f147ac00132e2b8b42a97b5d236ca95c45649626d6063aa6fb6f42756`)
     remain verbatim.
3. Keep `veritas` and `zonghe_runtime` process-isolated rather than collapsing them into one
   Python package so ABI boundary guarantees stay continuously testable.

## Consequences

- Cross-package installation stays atomic (`scripts/install_all.py`) without multi-repo
  commit SHA pinning races.
- All historical invariant suites and cryptographic identity guarantees remain intact without
  re-keying epochs.
