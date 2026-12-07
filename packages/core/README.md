# Veyra Core

Veyra Core provides deterministic authority, verification and durable execution state.

- Install `veyra-core` and import `veritas`. The import namespace preserves existing
  Python callers and the `veritas.zr_abi_v05` subprocess entry point.
- Core provides headless authority separation, typed action proposals, rule verification,
  durable SQLite and event state, and the ZR-ABI/0.5 subprocess peer. The wire schema
  digest and `veritas.*` hash domains are fixed compatibility identifiers.

## Headless state projections

`src/veritas/desktop/` keeps the historical namespace for the timeline folding and task
projection helpers used by Core CLI and diagnostics. PySide6 and Electron GUI surfaces
and the historical Textual TUI are outside the research scope.

## Quick Verification

```bash
python -B -m veritas.zr_abi_v05 --export-schema
python -m pytest -q
```
