# Veyra mechanism ablation

This 2×2×2 study varies terminal verification, bounded recovery and deterministic fault
injection while holding the base policy and readbacks fixed. Five registered scenarios give
40 runs with zero model calls. The [preregistration](PREREGISTRATION.md) defines the action
order, recovery rules and analysis. Its [JSON fixtures](preregistration.json) freeze the
tasks, fault plans and arm assignments. The registration first appears in commit
`3a109e1564f452c2c4af707ba59732957e4994e2`, before the first ablation execution.

## Reproduce

Run this command from the repository checkout with Veyra's research packages installed.

```text
python experiments/mechanism_ablation/run_study.py --out outputs/mechanism-ablation
```

Compare the output to [results.json](results/results.json). The SHA-256 of the canonical
result file is `af1d7ec9a54a5a9fc116c52d4dab3f13745fc261643945eb2f8f979f9c331fcb`.
The results include per-run task and fault-plan hashes and the canonical registration hash.
Tool overhead is measured in calls and verifier evaluations. Wall-clock cost is unmeasured.

## Results

Every clean arm had 5/5 successful runs by the Oracle and reported 0/5 false completions,
with 17 tool calls and zero repairs per arm. The five verified proposals in each of B and D
all passed. Recovery success applies only to runs with an observed fault.

| Fault-injected arm | Oracle success | False completion | Honest failures | Recovery success | Mean state consistency | Verification refusals | Tool calls | Repair attempts |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| A · neither | 1/5 | 4/5 | 0 | 1/5 | 0.30 | N/A | 17 | 0 |
| B · verification | 1/5 | 0/5 | 4 | 1/5 | 0.30 | 4/5 | 17 | 0 |
| C · recovery | 4/5 | 1/5 | 0 | 4/5 | 0.80 | N/A | 26 | 5 |
| D · both | 4/5 | 0/5 | 1 | 4/5 | 0.80 | 1/5 | 26 | 5 |

Verification held back four false proposals when recovery was off and one when recovery
was on. It evaluated each proposal once and did not add any tool calls. Recovery resolved
the transient timeout, stale read and one-shot corruption at a cost of nine additional
tool calls across the five fault-injected runs. The external notes mutation was preserved
in all arms and counts as recovery under the scorer's protected-surface rule, even with
zero repair attempts. Persistent corruption exhausted the two-attempt budget and left a
false completion in C. D surfaced the remaining failure by refusing that proposal.

The gate and the scorer share a final workspace snapshot and some acceptance criteria.
The full independent Oracle additionally checks protected notes in the external-mutation
scenario. The comparison isolates terminal gating of claims and bounded repair of state
under this fault instrument. The sample comprises five scripted scenarios, with no
basis for estimates of real-model performance or cross-workspace verification accuracy.
The separate Native Runtime qualification covers the production authority and evidence path.
