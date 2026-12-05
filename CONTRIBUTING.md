# Contributing to Veyra

Thank you for your interest in Veyra! Contributions that strengthen deterministic
verification, fault-injection coverage, durability, and research reproducibility are welcome.

## Development Workflow

1. Create a Python 3.12+ virtual environment and install all packages in editable mode:
   ```bash
   python scripts/install_all.py
   ```
2. Keep architecture invariants intact:
   - Never import `veritas` inside `packages/runtime/src/zonghe_runtime` or vice versa.
   - Never bypass `RunState.finish()` or alter frozen `veritas.*` hash domains / `ZR-ABI/0.5`
     schemas silently without bumping explicit protocol versions.
   - Keep `PySide6` / GUI dependencies excluded from `src/` packages.
   - Label any synthetic fixtures explicitly and never mix synthetic checks with empirical
     real-model benchmarks.
3. Run checks before opening a pull request:
   ```bash
   veyra doctor
   python scripts/audit_oss_hygiene.py
   python scripts/test_all.py --fast
   python scripts/test_all.py --only integration:pytest
   ```
4. Never commit personal paths, API tokens, `.env` files, scratch `runs/`, `outputs/`, or
   SQLite state artifacts.
