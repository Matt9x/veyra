# Contributing to Veyra

Thank you for your interest in Veyra! Contributions that strengthen deterministic
verification, fault-injection coverage, durability, and research reproducibility are welcome.

## Development Workflow

1. Follow the [Quick Start](README.md#quick-start) to create a Python 3.12+ environment
   and bootstrap the editable install.
2. Keep architecture invariants intact:
   - Never import `veritas` inside `packages/runtime/src/zonghe_runtime` or vice versa.
   - Never bypass `RunState.finish()` or alter frozen `veritas.*` hash domains / `ZR-ABI/0.5`
     schemas silently without bumping explicit protocol versions.
   - Keep `PySide6` / GUI dependencies excluded from `src/` packages.
   - Label any synthetic fixtures explicitly and never mix synthetic checks with empirical
     real-model benchmarks.
3. Run the daily Core CI checks before opening a pull request.
   ```bash
   python scripts/install_all.py --bootstrap --smoke
   python -m pip install "pytest>=8.0" "ruff>=0.6"
   python scripts/test_all.py --core-ci
   python scripts/audit_oss_hygiene.py
   ```
   Run `ruff check` on added or changed Python code and keep historical lint findings out
   of unrelated changes.
4. Never commit personal paths, API tokens, `.env` files, scratch `runs/`, `outputs/`, or
   SQLite state artifacts. See the [qualification scope](docs/reproducibility/TEST-QUALIFICATION.md)
   for release checks and the known Windows limitation.
