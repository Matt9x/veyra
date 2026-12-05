# ADR-0003: Synthetic Fixtures, Missing Archive Data, and Epistemic Honesty Boundary

- **Status**: Accepted
- **Date**: 2026-12-05

## Context

`provenance/sources.json` in the read-only archive records `withheld_benchmark_files` (`bench-g01-g22`: 117 files; `runtime-phase2a`: 72 files) and internal historical dogfood outputs that were intentionally omitted for confidentiality or size reasons. Re-running real paid frontier-model campaigns without owner preregistration is also explicitly prohibited by benchmark integrity rules.

## Decision

1. **Public Synthetic Replacement Only**: Where archived tests referenced missing proprietary
   or withheld fixtures without exercising active public mechanisms, preserve legacy/withheld
   markers (`@pytest.mark.legacy`) or build explicitly labeled synthetic fixtures
   (`synthetic_s7.py`, synthetic `ProviderSpec` fixtures in `test_runtime_compatibility.py`,
   inline inline `TaskDefinition`s in `veyra.study`). Never fabricate or alter historical
   benchmark data to simulate upstream archived runs.
2. **Mandatory `study_mode` Tagging**: The flagship 2x2 study (`src/veyra/study.py`) stamps
   `study_mode = "SYNTHETIC_MECHANISM_VALIDATION"` and `llm_calls = 0` directly inside
   `results.json`, `preregistration.json`, and `summary.md` so deterministic mechanism proofs
   cannot be mistaken for empirical frontier-LLM evals.

## Consequences

- Third parties can reproduce the entire test suite and flagship 2x2 reliability study offline
  in under ten minutes at zero API cost with bit-identical results.
- Real-model evaluations remain future opt-in preregistered work using `veritasbench.preregistration`.
