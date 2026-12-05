# Veyra Runtime (`zonghe_runtime`)

Veyra Runtime provides the headless agent execution loop, scheduler, broker, durable edit journal, context compiler, and ZR-ABI/0.5 host client preserved from the Zonghe Runtime lineage.

- **Distribution**: `veyra-runtime`
- **Python namespace**: `zonghe_runtime` (preserved for ZR-ABI/0.5 wire compatibility and Core boundary separation)
- **Boundary invariant (`DI-N2`)**: Runtime production modules never import `veritas` directly; Core is reached exclusively via the subprocess ZR-ABI protocol (`RealCoreClientV05` / `RealCoreClient`).
- **Scope in Veyra**: Headless kernel (`runtime/`), ZR-ABI client (`abi/`), and Qt-free host service (`desktop/{service,backend,facade,status,...}`). PySide6 GUI widgets and Electron bridge servers are excluded.

## Verification

```bash
python -m pytest -q
```
