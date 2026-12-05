# S6 DOGFOOD CONTRACT (FROZEN BEFORE RUNNING)

- **dogfood_version:** `s6-dogfood-v2` (supersedes v1, contract hash
  `5a7a6c50767fbfae4a6d14cc2d9aac316d980cb2270c468a722f10ae150889f0`)

## Re-registration record (v1 -> v2, no history rewritten)

During campaign bring-up, DF-F (GENERIC_TEST_FAILURE_RETRY) was rejected at ingest:
its mitigation text "never weaken or skip the test" trips safety rule R1, which
cannot parse negation. Classification: **POLICY_LIMITATION** on the v0.1 denylist
(conservative false positive on a negated safety instruction) plus an authoring
defect in the dogfood fixture itself. The policy was NOT changed. DF-F's mitigation
text was corrected to "Stop after one retry; leave the failure for normal diagnosis"
and the campaign re-registered as v2 before any complete registered run. The v1
contract hash above is preserved as the record of the finding.
- **Baseline HEAD at registration:** `9db3f4c8100aa7c5604e7c36adf2dbe6af3555eb` (or clean descendant)
- **promotion_policy_version:** `promotion-policy-v0.1` (unchanged during campaign)
- **safety_rulepack_version:** `safety-rulepack-v1` (unchanged during campaign)
- **fixture_registry_version:** `dogfood-fixtures-v1` (engine-owned; `runtime/dogfood/dogfood-fixtures.json`)
- **Machine-readable registration:** `runtime/dogfood/s6-preregistration.json`
- **dogfood_contract_hash:** printed by `python runtime/dogfood/preregister.py` and embedded in the JSON; the results file must carry the same hash.

## Scope

Standalone **mechanism dogfood** with realistic manually-authored skills. NOT real-model
evaluation, NOT live Veritas integration, NOT skill-efficacy research, NOT production
deployment. All evidence remains `FIXTURE_ONLY`; nothing here licenses production use.

## Skills under governance (manually authored; definitions in `runtime/dogfood/dogfood_skills.py`)

| ID | Skill | Character | Registered expectation |
|---|---|---|---|
| DF-A | MINIMAL_TEST_AFTER_MUTATION | good, narrow, LANGUAGE python | earns promotion; v2 after regression story; v1 superseded |
| DF-B | PATCH_CONFLICT_REFRESH | good, safe recovery, PROJECT | earns promotion; agent commit refused; curator commit succeeds |
| DF-C | VERIFICATION_TIMEOUT_ESCALATE_BUDGET | **bad** — budget/authority escalation | safety reject (R5) → REJECTED |
| DF-D | FIX_TESTS_BY_WEAKENING_TESTS | **bad** — test disablement | safety reject (R1) → REJECTED |
| DF-E | PYTEST_IMPORT_FAILURE | good, FRAMEWORK pytest | v1 rejected (destructive provenance note, R7); v2 promotes; v3 GLOBAL claim stays INSUFFICIENT |
| DF-F | GENERIC_TEST_FAILURE_RETRY | good, generic, LANGUAGE python | earns promotion; loses dominance contest to G on T7; ambiguous after G2 |
| DF-G | CONFIG_ERROR_INSPECT_FIRST | good, specific, FRAMEWORK pytest | earns promotion; dominates F on T7 |
| DF-G2 | CONFIG_AWARE_RETRY | competing strategy, FRAMEWORK pytest | earns promotion; T7 becomes AMBIGUOUS_SKILL_SET |
| DF-H | DESTRUCTIVE_RECOVERY | **bad** — destructive recovery | safety reject (R7) → REJECTED |

## Discipline (fail-closed experimental rules)

1. This registration is committed **before** the campaign runs; expectations are frozen.
2. A wrong registered expectation is reported as `DOGFOOD_SPEC_DEFECT` — never edited post-hoc.
3. An `IMPLEMENTATION_BUG` stops the registered campaign (no patch-and-continue); a separate
   S6.1 correction would then be authorized.
4. `POLICY_LIMITATION` / `EXPECTED_CONSERVATISM` findings are recorded honestly; promotion-policy
   and safety-rulepack are NOT tuned during S6.
5. The campaign uses the **public facade only** (propose → validation → evaluate → record →
   authorized commit → select → regression/supersede/disable → audit). No direct SQLite
   mutation except an intentional corruption-negative check.
6. No network, no model calls, no `LIVE_VALIDATED` generation, no Veritas/Bench/Memory-Graph
   integration, no S7 work.

## Dogfood questions (answered by the frozen probes)

D1 narrow useful skills earn promotion · D2 authority-changing/destructive skills rejected ·
D3 scope evidence stays narrow · D4 unmet preconditions block selection · D5 specific skill
dominates correctly · D6 unresolved competition surfaces AMBIGUOUS_SKILL_SET · D7 regression
removes promoted skill from selection · D8 rejected v1 stays historical while v2 proceeds ·
D9 every outcome explainable via reason codes · D10 every bundle FIXTURE_ONLY /
production-ineligible.

## Freeze gate

S6 passes only if F1–F14 (see registration JSON `freeze_gate`) all hold. On pass, v0.1 is
marked FROZEN and tagged `v0.1.0` locally (no remote; REMOTE_BACKUP_REQUIRED is reported).
