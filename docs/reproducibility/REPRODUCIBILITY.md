# Reproducibility Guide

The included synthetic studies and the Native Runtime example use deterministic adapters and
zero model-service calls. Package installation requires the listed Python dependencies. Start
from a clean checkout and record its commit, platform and installed versions.

## Editable installation

From the checkout on Python 3.12, 3.13 or 3.14:

```sh
python -m venv .venv
# POSIX: . .venv/bin/activate
# PowerShell: .\.venv\Scripts\Activate.ps1
python -m pip install "pydantic>=2.0,<3.0" "jsonschema>=4.20" "pytest>=8.0" "setuptools>=77" wheel
python scripts/install_all.py
python scripts/verify_install.py editable
```

## Non-editable wheel qualification

Open a new shell from the checkout and create a separate environment so it starts without
editable installs. The verification script invokes the installed CLI and the three examples
from a temporary directory outside the checkout. It checks the packaged ABI schema, prompts,
fixtures and cache contracts against the checkout and runs the flagship study twice. It also executes the Native Runtime example from the installed package.

```sh
python -m venv .wheel-venv
# POSIX: . .wheel-venv/bin/activate
# PowerShell: .\.wheel-venv\Scripts\Activate.ps1
python -m pip install "pydantic>=2.0,<3.0" "jsonschema>=4.20" "setuptools>=77" wheel
python scripts/install_all.py --wheel
python -m pip check
python scripts/verify_install.py wheel
```

Release qualification runs the default suite and all extended Runtime tests on Ubuntu/Python
3.12 and Windows/Python 3.14. Three independent extended jobs per platform use the
runner's `--runtime-shard` option. Together they cover every extended batch exactly once. The other
operating-system and Python pairs exercise installation, examples, the fast suites and live
integration. Python 3.13 focuses on installation and cross-package integration.

Extended batches have a 420-second deadline. The standalone Windows model-recovery file has
a 660-second deadline after a hosted run completed 27 of 31 cases within 420 seconds. The
remaining cases keep their original assertions, and all other Runtime batch limits remain unchanged.

The private release qualification workflow records Python and dependency versions for each
environment. To capture a comparable local record, run `git rev-parse HEAD`,
`python --version` and `python -m pip list --format=freeze`.

The Linux release test job creates its editable environment with `python -m venv --copies`.
This supplies a regular executable file for the contracts that explicitly register a trusted
interpreter. The wheel check still uses the platform's standard venv behavior. User-facing
Native examples resolve the interpreter selected for their declared trusted checker.

## Offline tests and studies

```sh
python scripts/test_all.py --fast
python scripts/test_all.py
python scripts/test_all.py --full-runtime
python scripts/audit_oss_hygiene.py
python -m veyra.native_demo
python experiments/reliability_study/run_study.py --out outputs/flagship
python experiments/mechanism_ablation/run_study.py --out outputs/ablation
```

In the flagship experiment, the creation timestamp is incorporated into fresh registration
hashes. The archived registration is preserved. `results.json` and `summary.md` reproduce
byte-for-byte. The ablation uses a separately frozen preregistration and stable JSON results.
See the [flagship study](../../experiments/reliability_study/README.md) and
[ablation](../../experiments/mechanism_ablation/README.md).

## Platform scope

The Core wire contract, headless Python mechanisms, SQLite-backed state and synthetic studies
target both Linux and Windows. File operations use the host filesystem, so path semantics,
permissions and timestamp behavior remain platform-dependent. The AppContainer process
isolation implementation and Windows Credential Manager require Windows and the corresponding
host capability. Linux qualification uses the explicit offline disposable setup for its trusted
synthetic files. The Windows isolation implementation fails closed when the capability is absent.

The G19 AppContainer checks exercise two Windows outcomes. When the isolated interpreter
starts quietly, the Hook returns its reviewed advice and the MCP case completes the approved
catalogue exchange with Core evidence. Those positive paths ran on a physical Windows host
with full CPython 3.14.10. On the hosted Windows image that emits the exact CPython warning
for its staged executable, the checks require the Hook output refusal and the MCP
secret-boundary refusal after one consumed startup approval. The latter must retain the
initialize reply, leave the protocol unready, dispatch no model or catalogue tool, and verify
cleanup of the owned process tree. Both outcomes use the same AppContainer and production guards.

`.gitattributes` enforces LF for reproducibility across Windows and Linux. The suite runner
sets `PYTHONUTF8=1` and disables unrelated automatic pytest plugins.
