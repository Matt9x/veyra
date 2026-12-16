# Veyra

**Autonomy, grounded in evidence.**

Veyra is an open-source research harness for studying what makes an autonomous
agent's actions, recovery, and completion claims verifiable. It separates the model's
proposals from execution, authorization, and evaluation.

[Research Preview](https://github.com/Matt9x/veyra/releases/tag/v0.1.0-rc2) · [简体中文](README_CN.md)

[![Core CI](https://github.com/Matt9x/veyra/actions/workflows/core-ci.yml/badge.svg?branch=main&event=push)](https://github.com/Matt9x/veyra/actions/workflows/core-ci.yml)

## Architecture

```mermaid
flowchart LR
    Model["Model proposes actions"] --> Runtime["Veyra Runtime"]
    Runtime <-->|"Authorization and evidence"| Core["Veyra Core"]
    Runtime -->|"Authorized actions"| Workspace["Workspace"]
    Runtime <--> Journal["Durable journal"]
    Workspace -.->|"Final snapshot"| Bench["VeyraBench"]
```

- **Authority Separation.** The model proposes actions. Veyra Core decides which
  actions are permitted, and Veyra Runtime carries them out.
- **Evidence-Grounded Completion.** Veyra Core uses accepted checks and current
  workspace evidence to decide whether a task is complete.
- **Durable Execution.** Veyra Runtime journals execution state so it can reconcile
  and recover interrupted work.
- **Independent Evaluation.** VeyraBench injects reproducible faults and scores final
  workspaces against predefined task criteria.

[Architecture overview](docs/architecture/OVERVIEW.md) · [System invariants](docs/architecture/INVARIANTS.md)

## Research evidence

### Deterministic Mechanism Validation

Deterministic adapters make zero LLM calls. They let researchers inject controlled
faults, score the workspace independently, reproduce mechanism behavior, and test
causal effects of verification and recovery within the five fixed synthetic scenarios.

#### Mechanism study · 20 runs

Five synthetic scenarios compare unverified claims with a policy that combines readback,
terminal verification, and bounded recovery. An independent scorer measures workspace
success separately from the agent's completion claim.

| Condition | Policy | Independent success | False completion |
| --- | --- | ---: | ---: |
| Clean | Unverified claims | 5/5 | 0/5 |
| Clean | Verification and recovery | 5/5 | 0/5 |
| Injected faults | Unverified claims | 1/5 | 4/5 |
| Injected faults | Verification and recovery | 4/5 | 0/5 |

The remaining fault-injected run with verification and recovery ended in an explicit
failure. [Methods and results](experiments/reliability_study/README.md)

#### Preregistered ablation · 40 runs

The 2×2×2 study varies terminal verification, bounded recovery, and fault injection
across five fixed scenarios. Under faults, bounded recovery increased independently
scored success from 1/5 to 4/5. Terminal verification reduced false completion from
4/5 to 0/5 without recovery and from 1/5 to 0/5 with recovery.
[Preregistration, results, and reproduction](experiments/mechanism_ablation/README.md)

### Native Runtime Qualification

The four-case offline demo exercises Veyra Runtime with a scripted model, an independent
Core process, zero LLM calls, and an independent byte-level
workspace check. Veyra Core accepts a clean edit and a single successful repair,
requests more evidence for a false completion proposal, and rejects completion after
an external edit invalidates passing evidence. [Demo and case details](docs/NATIVE_RUNTIME_DEMO.md)

### Coding Agent Alpha

The first runnable coding-agent slice fixes one pinned historical `shortuuid` bug
(`BSD-3-Clause`, pre-fix commit `d937de83`) in a disposable workspace. It runs the real
Runtime → Core → checker → completion path for three paths: a correct fix accepted by
Core and the independent scorer, a false completion claim refused for missing evidence,
and a passing check invalidated by a post-check fixture mutation. Default offline runs are
scripted and network-free; the optional live entry stays unmeasured
(`LIVE_PROVIDER_NOT_MEASURED`). [Task, commands, and boundaries](docs/CODING_AGENT_ALPHA.md)

### Live LLM Evaluation

`LIVE_PROVIDER_NOT_MEASURED`. The live-model example provides an opt-in connection to an
OpenAI Chat Completions endpoint for one fixed file task with an independent workspace
oracle. Its default mock verifies the local protocol and adjudication path. Empirical
provider performance remains unmeasured. [Example source](examples/04_live_model.py) · [Setup](examples/LIVE_MODEL.md)

## Quick Start

Use Python 3.12 or newer. From the repository root, create and activate a fresh
virtual environment using the commands for your shell. If `.venv` already exists,
use a different directory in both commands.

**PowerShell**

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

**POSIX shells**

```sh
python3 -m venv .venv
. .venv/bin/activate
```

On Debian or Ubuntu, if `ensurepip` is unavailable, install the `venv` package
for your Python version. For the default system Python, use `python3-venv`.

In the same shell, bootstrap the editable install and run the offline smoke checks.

```sh
python scripts/install_all.py --bootstrap --smoke
```

Add `--wheel` to install local wheels. Smoke covers dependency consistency, the
installed CLI, Core–Runtime ABI compatibility, and the deterministic study demo.

Run the examples from the repository root.

```sh
python examples/01_authority_separation.py
python examples/02_fault_injection_bench.py
python examples/03_research_modules.py
python examples/04_live_model.py
python -m veyra.coding_alpha --case all
```

Run `python -m veyra.coding_alpha --case all` (or `python -m veyra coding-alpha --case all`)
to reproduce the offline Coding Agent Alpha acceptance paths.

## Research Preview scope

Core CI reports daily Ubuntu checks for Python 3.12 and 3.14. Cross-platform and
Windows isolation qualification are run separately. [Workflow scope](docs/reproducibility/TEST-QUALIFICATION.md#maintenance-workflows)

The fixed RC2 qualification recorded three passing CI jobs and eight cancellations.
The full cross-platform matrix and Windows wheel checks at that commit remain
incomplete. The [qualification report](docs/reproducibility/TEST-QUALIFICATION.md#rc2-research-preview-status)
describes the hosted Windows handshake timeouts, the local Python exit failure, and
the AppContainer checks.

## Project resources

- [Package and import names](docs/architecture/MATURITY-MATRIX.md#package-inventory) · [Protocol and compatibility identifiers](docs/provenance/NAMING-AUDIT.md) · [Research modules](docs/mechanisms/research-modules.md)
- [Comparative research](research/README.md) · [Contributing and test commands](CONTRIBUTING.md) · [Security](SECURITY.md) · [Citation](CITATION.cff)

## License

Veyra's own code, documentation, original synthetic fixtures, and included synthetic results
are available under [Apache-2.0](LICENSE). Veyra Memory Graph uses [MIT](packages/memory-graph/LICENSE).
Identified portions of Veyra Core retain their original MIT terms and copyright.
[Third-party and historical notices](THIRD-PARTY-NOTICES.md) · [Source provenance](docs/provenance/ASSET-MIGRATION-RECORD.md)
