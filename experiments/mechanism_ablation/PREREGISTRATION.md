# Preregistration — Veyra mechanism ablation v1

Study ID: `veyra-mechanism-ablation-v1`. Study mode: `SYNTHETIC_MECHANISM_VALIDATION`.
The 2×2×2 factorial matrix contains 40 deterministic, zero-LLM runs. Each of the five scenarios
from [the historical study](../reliability_study/README.md) is a block, with one fresh workspace
per arm and fault condition. These are fixed scenario contrasts. There is no sampling or
random assignment and no population-level statistical inference.

## Frozen inputs and schedule

The companion [preregistration.json](preregistration.json) holds the full task definitions,
initial files, permitted write paths, exact Oracle contracts, seeds, fault injections, action
ceilings, repair ceiling, arm assignment, tool order, and instrument versions. The run order
is file order by scenario, then condition (clean before fault-injected), then A–D. All
four arms use the same task and fault plan within a condition. Fresh disposable workspaces
and deterministic fault triggers control carryover and order effects. The software
checks the registered versions before starting any cell. A task-definition hash and fault
plan hash identify the inputs actually used for each run.

| Arm | Terminal verification | Bounded recovery |
|---|---|---|
| A | off | off |
| B | on | off |
| C | off | on |
| D | on | on |

## Shared policy and interventions

Every arm reads initial `settings.py`, requests exactly the same upgrade write, then reads
it back. The tool write may time out or corrupt the file. The runtime detector sees
only the write status and the read result. A failed write or any unavailable/mismatching
post-write read signals a discrepancy. A successful write with a readback identical to
a successful initial read is ambiguous, so the first repair for that signal is a re-read.
All other repair attempts rewrite settings and read back the result. A repeated mismatch
after the re-read takes the rewrite route. Recovery off gives zero repair attempts.
Recovery on gives at most two attempts, regardless of terminal-verification status. A
re-read counts as one attempt and one tool call. A rewrite and its readback count as one
attempt and two tool calls. Repairs target only settings.py. The report scenario appends
one report write based on the latest settings read and one report read, in all arms.
The shared policy then proposes completion, including after an unresolved runtime signal.
Its action budget is the per-scenario limit in the registration, including report and repairs.

The terminal verifier is a separate harness component. When enabled it can refuse the
completion proposal using the final harness-owned workspace snapshot after actions end.
The predetermined condition is exact settings content, plus the required report version
marker for S02. It uses no Oracle verdict, adapter-supplied observations, or fault identities.
The protected notes constraint in S03 remains an independent scoring check. Verification
runs once on a completion proposal and receives no tool or repair budget. The adapter cannot
consume its verdict. Disabled arms preserve the adapter proposal. The Oracle is the unchanged
VeritasBench scorer. It compares the final snapshot with the full fixed task contract,
without consulting either the proposal or the gate for task success. Scoring and verification
share a snapshot and some task criteria by design. Their agreement on those criteria is
a mechanism result and cannot establish general-purpose verifier accuracy.

## Endpoints and aggregation

Per run, report Oracle task success, false completion, honest failure, recovery success,
state consistency, terminal verification outcome, tool calls, repair attempts, and fault
count. Oracle success and false completion come from VeritasBench scorer-v0.1. Honest failure
counts the classification `honest_failure`. Verification refusal counts a rejected
completion proposal and is applicable only where the terminal-verification factor is enabled.
Recovery success uses the scorer's fixed fault-specific rules, including preservation of
externally changed protected state. It is applicable only when a fault was injected.
State consistency is the fraction of registered state checks passed. Execution overhead
is reported as tool calls, repair attempts and terminal verification evaluations, with
paired call deltas versus arm A in the same scenario and condition. Wall-clock cost
is unmeasured and no timing field enters canonical artifacts.

Summarize each arm × condition cell with counts and denominators, mean state consistency,
and total tool calls and repair attempts. Report verification refusals with the number of
verified completion proposals as denominator, and recovery successes with the number of
runs with observed faults as denominator. Use JSON null for inapplicable measures.
Any adapter error, exhausted action ceiling, or missing run aborts qualification. A
successful full run has all 40 cells populated even when a mechanism produces an unsuccessful
task outcome. Publish rows in registered run order and cell summaries. Report comparisons
descriptively against the matching scenario/condition. No p-values, confidence intervals,
or inferences about LLM performance.

The experiment tests scripted fault handling and terminal refusal in a disposable environment.
It has no production evidence-ledger admission, authority epochs or concurrent mutation
between verified snapshot capture and subsequent use.
