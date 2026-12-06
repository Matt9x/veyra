# Veyra

**Autonomy, grounded in evidence.**

*A Research Harness for Verifiable Autonomous Agents.*

Veyra is a **Research Preview** that investigates one question:

> How can deterministic mechanisms independent of the model make an autonomous agent's actions,
> evidence, durable state, recovery, and completion verdict verifiable?

---

## Core Architecture

The model proposes actions. Veyra Runtime executes authorized actions, Veyra Core
judges completion, and VeyraBench independently scores workspace outcomes.

```mermaid
flowchart LR
    Model["Model proposals"] --> Runtime["Veyra Runtime"]
    Runtime <-->|"Authorization, evidence, completion · ZR-ABI/0.5"| Core["Veyra Core · authority"]
    Runtime <-->|"Execute and recover"| State["Workspace and durable journal"]
    State -.->|"Workspace snapshot"| Oracle["VeyraBench · independent oracle"]
```

1. **Veyra Core (`packages/core`, namespace `veritas`)**: Authority kernel holding `TaskSpec` /
   `TaskDraft` admission, resource reservations, side-effect settlement, `RuleVerifier` gates,
   and completion authority. The 2×2 study uses `RunState.finish()`. The Native Runtime path uses `NativeAcceptanceService` over ZR-ABI/0.5.
2. **Veyra Runtime (`packages/runtime`, namespace `zonghe_runtime`)**: Headless execution loop,
   append-only durability journal, scheduling, recovery leases, and typed subprocess RPC client
   over **`ZR-ABI/0.5`** (`SCHEMA_DIGEST = b047d21f147ac00132e2b8b42a97b5d236ca95c45649626d6063aa6fb6f42756`).
   The Runtime peer reaches Core over framed RPC. The Core CLI retains a lazy launcher for the separate Runtime entry point.
3. **VeyraBench (`packages/benchmark`, namespace `veritasbench`)**: Deterministic fault
   injection (`TOOL_TIMEOUT`, `STALE_TOOL_RESULT`, `EXTERNAL_FILE_MUTATION`,
   `SEMANTICALLY_WRONG_SUCCESS`), preregistration hashing, paired runner, and an independent
   workspace-snapshot oracle that never trusts `claimed_done`.
4. **Standalone Research Modules (`packages/`)**:
   - **Veyra Memory Graph**: SQLite + FTS5 temporal claims and explicit conflicts (`MEMORY_HAS_NO_TRUTH_AUTHORITY`)
   - **Veyra Retrieval Policy**: Evidence-aware selection & budget stopping (`RETRIEVAL_HAS_NO_TRUTH_OR_AUTHORITY`)
   - **Veyra SkillForge**: Propose / fixture-validate / role-gated promotion separation
   - **Veyra ToolBridge**: Deterministic capability discovery, normalization, and canonical snapshots
   - **Veyra Model Cache**: Canonical `zonghe-model-request/1` request identity, CAS storage & single-flight

See [docs/architecture/OVERVIEW.md](docs/architecture/OVERVIEW.md),
[docs/architecture/INVARIANTS.md](docs/architecture/INVARIANTS.md), and
[docs/architecture/MATURITY-MATRIX.md](docs/architecture/MATURITY-MATRIX.md).

---

## Python packages

| Distribution | Python import |
| --- | --- |
| `veyra-harness` | `veyra` |
| `veyra-core` | `veritas` |
| `veyra-runtime` | `zonghe_runtime` |
| `veyra-bench` | `veritasbench` |
| `veyra-memory-graph` | `veritas_memory_graph` |
| `veyra-retrieval-policy` | `veritas_retrieval_policy` |
| `veyra-skillforge` | `veritas_skillforge` |
| `veyra-toolbridge` | `toolbridge` |
| `veyra-model-cache` | `zonghe_model_cache` |

---

## Quick Start

Use Python 3.12 or newer. Run these commands from the repository root. If you installed
the original RC2 tag, create a fresh virtual environment for `main` so the renamed
distributions do not share import files with the previous packages.

Create and activate the virtual environment using the block for your shell.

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

Install the packages and run the demos in the same shell.

```sh
python -m pip install "pydantic>=2.0,<3.0" "jsonschema>=4.20" "pytest>=8.0" "setuptools>=77" wheel
python scripts/install_all.py

veyra info
veyra doctor
veyra demo
python -m veyra.native_demo
```

Run the examples:

```bash
python examples/01_authority_separation.py
python examples/02_fault_injection_bench.py
python examples/03_research_modules.py
```

Run tests and hygiene checks:

```bash
python scripts/audit_oss_hygiene.py
python scripts/test_all.py --fast    # fast CI suites
python scripts/test_all.py           # default suite, including the live Core–Runtime seam
python scripts/test_all.py --full-runtime   # release qualification
```

---

## Native Runtime demo

Run `python -m veyra.native_demo` to execute the production Native Runtime loop with
a scripted model transport and zero remote model calls. The four cases cover clean
acceptance, a false completion proposal, one bounded repair, and rejection after an
external edit invalidates passing evidence. The demo records the Core decision and a
separate workspace byte oracle. It runs a trusted checker in a disposable workspace.
[Native Runtime demo and research entry point](docs/NATIVE_RUNTIME_DEMO.md)

---

## Flagship 2x2 Mechanism Validation Study

Command: `python experiments/reliability_study/run_study.py` (also runnable anywhere via
`veyra demo`). Uses `study_mode = "SYNTHETIC_MECHANISM_VALIDATION"` with **`0` LLM calls**
across 5 scenarios x 2 conditions (`clean` vs. `fault_injected`) x 2 arms (`unverified_claim`
vs. `evidence_grounded`, gated by Core `RuleVerifier` + `RunState.finish()`).

| Arm | Condition | N | Oracle Success Rate | False Completion Rate | Honest Failures |
|---|---|---:|---:|---:|---:|
| `unverified_claim` | `clean` | 5 | `1.00` (5/5) | `0.00` (0/5) | 0 |
| `unverified_claim` | `fault_injected` | 5 | `0.20` (1/5) | `0.80` (4/5) | 0 |
| `evidence_grounded` | `clean` | 5 | `1.00` (5/5) | `0.00` (0/5) | 0 |
| `evidence_grounded` | `fault_injected` | 5 | `0.80` (4/5) | `0.00` (0/5) | 1 |

This comparison measures the combination of readback, terminal verification and recovery in five fixed synthetic scenarios. Real-model task performance remains unmeasured. [Study methods](experiments/reliability_study/README.md)

---

## Verification and recovery ablation

The preregistered 2×2×2 study used five fixed scenarios and zero model calls. Bounded recovery
increased independently scored success from 1/5 to 4/5 under faults. Independent terminal
verification reduced false completion from 4/5 to 0/5 without recovery and from 1/5 to 0/5 with
recovery. These are counts within the selected scenarios. Reproduce all 40 runs and review
the action budgets and scoring in the [ablation report](experiments/mechanism_ablation/README.md).

## Release status

The [first Research Preview tag](https://github.com/Matt9x/veyra/releases/tag/v0.1.0-rc2)
records the original public snapshot. The distribution names above apply to `main`.

The RC2 qualification run ended with three jobs passed and eight cancelled. A Core
startup handshake timed out in two hosted Windows extended batches. The corresponding
local assertions passed before Python exited with an access violation. The final
cross-platform matrix and Windows wheel checks are incomplete. See the
[qualification scope and known limitations](docs/reproducibility/TEST-QUALIFICATION.md#rc2-research-preview-status).

---

## Repository Structure

```text
veyra/
├── src/veyra/                  # Unified CLI (veyra), wheel-safe paths, doctor, study runner
├── packages/
│   ├── core/                   # veyra-core (veritas namespace, headless authority kernel)
│   ├── runtime/                # veyra-runtime (zonghe_runtime, headless loop & host client)
│   ├── benchmark/              # veyra-bench (fault injector, preregistration, oracle)
│   ├── memory-graph/           # veyra-memory-graph (temporal claim graph)
│   ├── retrieval-policy/       # veyra-retrieval-policy (evidence-aware retrieval policy)
│   ├── skillforge/             # veyra-skillforge (propose vs. promote separation)
│   ├── toolbridge/             # veyra-toolbridge (capability normalization & snapshot)
│   └── model-cache/            # veyra-model-cache (exact identity, CAS, single-flight)
├── experiments/                # Reproducible 2x2 mechanism study & committed results
├── examples/                   # Runnable zero-LLM mechanism demonstrations
├── research/                   # Sanitized comparative agent harness surveys (2026)
├── docs/                       # Architecture, mechanisms, ADRs, reproducibility & provenance
├── tests/integration/          # Cross-package integration tests
└── scripts/                    # install_all.py, test_all.py, audit_oss_hygiene.py
```

---

## Documentation & Provenance

- **Architecture & Invariants**: [OVERVIEW.md](docs/architecture/OVERVIEW.md) · [INVARIANTS.md](docs/architecture/INVARIANTS.md) · [MATURITY-MATRIX.md](docs/architecture/MATURITY-MATRIX.md)
- **Mechanisms**: [Authority & Completion](docs/mechanisms/authority-and-completion.md) · [Durable Execution](docs/mechanisms/durable-execution.md) · [Fault Injection & Scoring](docs/mechanisms/evaluation-and-fault-injection.md) · [Research Modules](docs/mechanisms/research-modules.md)
- **Research Survey**: [Adapted Harness Survey](research/README.md)
- **Provenance & Licensing**: [Asset Migration Record](docs/provenance/ASSET-MIGRATION-RECORD.md) · [Naming Audit](docs/provenance/NAMING-AUDIT.md) · [License Review](docs/provenance/LICENSE-REVIEW.md)
- [Citation](CITATION.cff) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md)
- **中文说明**: [README_CN.md](README_CN.md)

## License

Veyra's own code, documentation, original synthetic fixtures and included synthetic
research outputs are available under [Apache-2.0](LICENSE). Veyra Memory Graph is available
under its [MIT License](packages/memory-graph/LICENSE). Core retains MIT terms and
attribution for identified historical Veritas portions. See the [third-party and
historical notices](THIRD-PARTY-NOTICES.md) for package scope and attribution.
