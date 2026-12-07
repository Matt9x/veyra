# Veyra Runtime

Veyra Runtime provides the headless agent execution loop, scheduler, broker, durable edit journal, context compiler, and ZR-ABI/0.5 host client.

- Install `veyra-runtime` and import `zonghe_runtime`. The import namespace preserves
  existing Python callers. The host client and Core communicate using the frozen
  ZR-ABI/0.5 wire contract over subprocess RPC (`DI-N2`).
- `runtime/` owns the execution kernel, while `abi/` contains protocol support.

## Headless host service

`src/zonghe_runtime/desktop/` retains the historical namespace for code used by the
headless Runtime CLI and local host.

- `status.py`, `activity.py` and `contracts.py` project status and activity for callers.
- `service.py`, `api.py` and `local_channel.py` handle local commands and IPC.
- `native_config.py`, `native_settings.py` and the provider-profile and credential stores
  handle host configuration.
- `backend.py` and `facade.py` compose Runtime sessions and their Core connection.

PySide6 and Electron GUI surfaces are outside the research scope.

## Verification

```bash
python -m pytest -q
```
