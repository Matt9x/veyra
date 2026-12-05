# Mechanism: Authority Separation & Evidence-Grounded Completion

Autonomous agents frequently confuse *proposing completion* (or seeing a tool return exit code `0`)
with *proving the requested state transition actually holds in the workspace*. Veyra isolates
task authority and completion verification inside `veyra-core` (`veritas`).

## 1. Admission vs. Execution (`TaskDraft` -> `TaskSpec`)

- Operators define tasks through `TaskSpec` ([contracts.py](../../packages/core/src/veritas/contracts.py))
  or draft admission (`TaskDraft` / `HumanConfirmation` in `authority.py`).
- Model-originated draft fields (`allowed_paths`, `verification_plan`) cannot admit themselves;
  Core verifies a SHA-256 `autonomy_confirmation_digest` before allowing execution under
  autonomous host configs ([zr_abi_v05.py](../../packages/core/src/veritas/zr_abi_v05.py)).

## 2. Reservation, Authorization, Settlement

Every side-effecting tool invocation passes through typed steps across `ZR-ABI/0.5`:

1. `reserve_budget`: allocates bounded resource headroom (`requests`, `tool_calls`, `tokens`,
   `output_bytes`, `wall_seconds`) before execution.
2. `authorize_action`: checks capability rules, allowed paths, and permission profiles
   (`ALLOW`, `REQUIRE_HUMAN`, `DENIED`), requiring an explicit `invocation_id` reservation.
3. `settle_effect`: settles observed side-effect outcome (`SUCCEEDED`, `FAILED`, `DENIED`,
   or `OUTCOME_UNKNOWN`) and maps verified read captures into content-addressed locators.

## 3. Evidence Binding & `RuleVerifier`

- Completion gates inspect `TaskSpec`, `RunState`, typed `Observation`s, and
  `EvidenceRecord`s ([verifier.py](../../packages/core/src/veritas/verifier.py)):
  - **SyntaxGate & Typecheck/Lint/Test Gates** validate changed artifacts without trusting model prose.
  - **DiffGate** verifies mutated paths remain inside `allowed_paths` and never touch `must_not_modify`.
  - **EvidenceGate & IntentAssertionGate** evaluate structural assertions (`required_module_constant`,
    `forbidden_text`, `required_import`, call-chain checks) directly against workspace AST/text.
  - **Final Goal Gate** checks `_evidence_drift` (re-hashing `file:path#digest` artifacts on disk
    to fail closed if bytes mutated after evidence capture) and guards against no-op edits when
    `expects_artifact_change` is set.
- `RuleVerifier.verify(...)` returns a `VerificationReport` with `VerificationConclusion`:
  `PASS`, `PASS_WITH_WARNINGS`, `REPAIR_REQUIRED`, `MORE_EVIDENCE_REQUIRED`, or `BLOCKED`.

## 4. Sole Finisher Invariant

In [state.py](../../packages/core/src/veritas/state.py), `RunState.finish()` is the single code
path permitted to enter `Phase.DONE`. Attempting to call `finish()` when
`verification_status != VerificationConclusion.PASS` raises `StateTransitionError`.
Interactive and headless CLIs (`native_acceptance.py`, `native_obligations.py`) map open
questions, approvals, and unresolved effects onto explicit non-DONE fail-closed exit codes.
