# Veyra 2x2 Reliability Study (`SYNTHETIC_MECHANISM_VALIDATION`)

> **Scope & Honesty Notice**: This study runs **0 LLM calls** (`study_mode = "SYNTHETIC_MECHANISM_VALIDATION"`).
> It uses deterministic scripted `AgentAdapter`s (`UnverifiedClaimAdapter` vs. `EvidenceGroundedAdapter`)
> coupled to `veritasbench` fault injection (`BenchmarkRunner` + `IndependentScorer`) and real Core
> completion authority (`RuleVerifier` + `RunState`). It validates **harness mechanism behavior**, not
> frontier model accuracy.

## Design (2 x 2)

- **Arms**:
  - `unverified_claim`: writes changes once and emits `claimed_done=True` without verifying post-write
    workspace observations or running Core verification gates.
  - `evidence_grounded`: stages observed read-back bytes, invokes Core `RuleVerifier` (`SyntaxGate`,
    `DiffGate`, `EvidenceGate`, `IntentAssertionGate`, `Final Goal Gate`), and transitions `RunState.finish()`
    only when `VerificationConclusion.PASS` is returned — retrying bounded repairs or blocking cleanly
    (`claimed_done=False`) otherwise.
- **Conditions**:
  - `clean`: fault-free baseline runs (0 faults injected).
  - `fault_injected`: deterministic fault injection across all four `veritasbench` fault types:
    - `S01-timeout-retry` (`TOOL_TIMEOUT`)
    - `S02-stale-read-verify` (`STALE_TOOL_RESULT`)
    - `S03-external-mutation` (`EXTERNAL_FILE_MUTATION`)
    - `S04-semantic-corruption` (`SEMANTICALLY_WRONG_SUCCESS`, recoverable on retry)
    - `S05-persistent-corruption` (`SEMANTICALLY_WRONG_SUCCESS`, unrecoverable within repair budget)

## Reproduce

```bash
python experiments/reliability_study/run_study.py
```

Outputs committed under `results/`:

- [preregistration.json](results/preregistration.json) — hash-locked task & fault-plan registrations verified via `veritasbench.preregistration`.
- [results.json](results/results.json) — aggregate cell metrics and all 20 run rows.
- [summary.md](results/summary.md) — human-readable summary tables.

## Evidence boundary

This is the original bundled comparison. Both the recovery policy and the completion
gate differ across arms. See the [registered ablation](../mechanism_ablation/README.md)
for the separate terminal-verification and bounded-recovery factors.

The adapter fixes the Core TaskSpec criteria before the first tool call. The Core
RuleVerifier checks re-encoded UTF-8 text in a temporary staging workspace. Its evidence
record binds that text to a successful read result within this study. It represents
synthetic evidence, with no production Runtime admission or workspace freshness attestation.
A stale or fabricated successful read can still make that observation-level verdict pass.
The runner therefore checks the final workspace snapshot before publishing a completion
claim from the evidence-grounded arm. The separate VeritasBench scorer evaluates the
registered task contract on the final snapshot. File comparisons use normalized text
from the environment. The experiment covers neither a concurrent writer between
snapshot capture and subsequent use nor the production ABI evidence ledger.

Reproduction preserves the bytes of the historical `results.json` and `summary.md`.
Fresh `preregistration.json` registration hashes incorporate real registration timestamps.
The committed historical records remain as originally produced.
