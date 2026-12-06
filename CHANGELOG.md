# Changelog

All notable changes to Veyra will be documented in this file.

## Naming update on `main`

- Use Veyra throughout the public component names, documentation and command help.
- Publish local distribution metadata for `veyra-bench`, `veyra-memory-graph`,
  `veyra-retrieval-policy`, `veyra-skillforge`, `veyra-toolbridge` and `veyra-model-cache`.
  The existing Python imports and the `veritasbench` and `skillforge` commands remain available.
- Retain `v0.1.0-rc2` as the original public snapshot and
  `f850a2340e258750f8a561f7b44b43f75703f992` as the RC2 technical qualification baseline.
  This update changes presentation and packaging names. Protocol and cache identities,
  license terms and frozen experiment artifacts are preserved.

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

### Research components and source provenance

The [asset migration record](docs/provenance/ASSET-MIGRATION-RECORD.md) records the source snapshot.
- **Veyra Core (`packages/core`, `veyra-core`)**: 122 headless Core `.py` modules plus
  resources, excluding PySide6 Desktop & Textual TUI shells, preserving `ZR-ABI/0.5` schema
  digest and 17 `veritas.*` cryptographic hash domains.
- **Veyra Runtime (`packages/runtime`, `veyra-runtime`)**: 125 headless Runtime `.py`
  modules, Qt-free facade/projection modules, wheel/portability updates, excluding GUI and
  withheld `runtime-phase2a` payloads.
- **VeyraBench (`packages/benchmark`)**: Fault-injection runner,
  preregistration, paired comparisons, and independent snapshot oracle.
- **Standalone Research Modules**: Veyra Memory Graph, Veyra Retrieval Policy,
  Veyra SkillForge (with synthetic S7 fixtures), Veyra ToolBridge, and Veyra Model Cache
  (updated compatibility suite with synthetic `ProviderSpec` fixtures).
