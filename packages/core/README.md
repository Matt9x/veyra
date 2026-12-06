# Veyra Core

Veyra Core provides deterministic authority, verification and durable execution state.

- **Distribution**: `veyra-core`
- **Python namespace**: `veritas` (preserved for ZR-ABI/0.5 wire compatibility and ADR-0041 hash-domain stability)
- **Scope in Veyra**: Headless authority separation, typed action proposals, rule verification gates, durable SQLite/event state stores, and ZR-ABI/0.5 subprocess peer (`veritas.zr_abi_v05`). Desktop PySide6 widgets and legacy Textual TUI surfaces are intentionally excluded.

## Quick Verification

```bash
python -B -m veritas.zr_abi_v05 --export-schema
python -m pytest -q
```
