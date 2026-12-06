# Veyra

**Autonomy, grounded in evidence.**

Veyra is an open-source research harness for studying what makes an autonomous
agent's actions, recovery, and completion claims verifiable. It separates the model's
proposals from execution, authorization, and evaluation.

[Research Preview](https://github.com/Matt9x/veyra/releases/tag/v0.1.0-rc2) · [简体中文](README_CN.md)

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

The studies and demo use deterministic model adapters and make zero LLM calls.
The results describe behavior in the selected scenarios. Real-model task performance
remains unmeasured.

### Mechanism study · 20 runs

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

### Preregistered ablation · 40 runs

The 2×2×2 study varies terminal verification, bounded recovery, and fault injection
across five fixed scenarios. Under faults, bounded recovery increased independently
scored success from 1/5 to 4/5. Terminal verification reduced false completion from
4/5 to 0/5 without recovery and from 1/5 to 0/5 with recovery.
[Preregistration, results, and reproduction](experiments/mechanism_ablation/README.md)

### Native Runtime demo · four cases

The demo exercises Veyra Runtime with a scripted model and an independent byte-level
workspace check. Veyra Core accepts a clean edit and a single successful repair,
requests more evidence for a false completion proposal, and rejects completion after
an external edit invalidates passing evidence. [Demo and case details](docs/NATIVE_RUNTIME_DEMO.md)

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

In the same shell, install the packages and run the demos.

```sh
python -m pip install "pydantic>=2.0,<3.0" "jsonschema>=4.20" "pytest>=8.0" "setuptools>=77" wheel
python scripts/install_all.py

veyra info
veyra doctor
veyra demo
python -m veyra.native_demo
```

Run the examples from the repository root.

```sh
python examples/01_authority_separation.py
python examples/02_fault_injection_bench.py
python examples/03_research_modules.py
```

## Research Preview scope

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
