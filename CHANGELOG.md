# Changelog

All notable changes to Veyra will be documented in this file.

## 0.1.0rc2 (First Research Preview)

- Restore Python 3.12 and 3.13 import compatibility for the isolated-check host model.
- Verify the unchanged ZR-ABI/0.5 wire schema and strict validation.
- Verify editable installations on Ubuntu and Windows and wheel installations on Ubuntu
  at the fixed RC2 commit. Windows wheel checks at this commit were cancelled.
- Qualify test partitions and restore current Native and synthetic-fixture controls.
- Add the preregistered verification and recovery ablation and four-case Native Runtime example.
- Let cooperative MCP servers close their stdio sessions before forced teardown.
- Record the [RC2 qualification scope and Windows stability issue](docs/reproducibility/TEST-QUALIFICATION.md#rc2-research-preview-status).

## `0.1.0rc1` — 2026-12-05 (Private Release Candidate)

### Added
- **Monorepo Layout & Facade (`veyra-harness`)**: Unified `veyra` CLI (`info`, `doctor`,
  `demo`, `bench`, `core`), wheel-safe path resolver (`veyra.paths`), and installation/test
  orchestration (`scripts/install_all.py`, `scripts/test_all.py`, `scripts/run_runtime_tests.py`).
- **Flagship 2x2 Mechanism Validation Study (`experiments/reliability_study/`)**: Deterministic
  zero-LLM benchmark comparing `unverified_claim` vs. `evidence_grounded` (Core
  `RuleVerifier` + `RunState.finish()`) across `clean` and `fault_injected` conditions
  (`TOOL_TIMEOUT`, `STALE_TOOL_RESULT`, `EXTERNAL_FILE_MUTATION`, `SEMANTICALLY_WRONG_SUCCESS`).
- **Examples & Cross-Package Integration Tests**: Runnable scripts in `examples/` and live
  cross-package verification under `tests/integration/`.
- **Architecture, Mechanisms, ADRs, Provenance & Hygiene CI**: Full documentation under
  `docs/`, adapted 2026 harness notes under `research/`, `scripts/audit_oss_hygiene.py`,
  and `.github/workflows/ci.yml`.

### Migrated & Adapted from `Matt9x/zonghe-veritas-archive` (`2026-12-02`)
- **Headless Core (`packages/core`, `veyra-core`)**: 122 headless Core `.py` modules plus
  resources, excluding PySide6 Desktop & Textual TUI shells, preserving `ZR-ABI/0.5` schema
  digest and 17 `veritas.*` cryptographic hash domains.
- **Headless Runtime (`packages/runtime`, `veyra-runtime`)**: 125 headless Runtime `.py`
  modules, Qt-free facade/projection modules, wheel/portability updates, excluding GUI and
  withheld `runtime-phase2a` payloads.
- **Evaluation Harness (`packages/benchmark`, `veritasbench`)**: Fault-injection runner,
  preregistration, paired comparisons, and independent snapshot oracle.
- **Standalone Research Modules**: `veritas-memory-graph`, `veritas-retrieval-policy`,
  `veritas-skillforge` (with synthetic S7 fixtures), `veritas-toolbridge`, and
  `zonghe-model-cache` (updated compatibility suite with synthetic `ProviderSpec` fixtures).
