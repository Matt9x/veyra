# ADR-0002: Headless Research Scope (Excluding Desktop Qt and Terminal UI Shells)

- **Status**: Accepted
- **Date**: 2026-12-05

## Context

The upstream archive included commercial-product UI shells: a Terminal UI (`veritas.tui`,
`textual`) and Qt Desktop frontend (`PySide6`) plus commercial release packaging tools
(`project-0035-zonghe-release`). However, Veyra targets verifiable autonomous agent
mechanisms (`Core + Headless Runtime + VeritasBench + Research Modules`), whereas Core
and Runtime desktop *state projection* modules (`desktop/facade.py`, `desktop/backend.py`,
`desktop/projections_v2.py`, `desktop/timeline.py`) still carry headless composition logic.

## Decision

1. **Exclude GUI/TUI Shells**: Omit all `PySide6` and `textual` modules, Electron wrappers,
   and `project-0035-zonghe-release` scripts from Veyra. Enforce zero `PySide6`/`textual`
   imports across every `src/` tree via `scripts/audit_oss_hygiene.py`.
2. **Retain Headless Facade & Projections**: Migrate Qt-free `desktop/facade.py`,
   `desktop/backend.py`, `desktop/projections_v2.py`, and `desktop/timeline.py`, updating
   Core `qualification_sources.py` (`CORE_REQUIRED_SOURCES` / `RUNTIME_REQUIRED_SOURCES`)
   to reflect the audited headless closure (`122` Core `.py` modules, `125` Runtime `.py` modules)
   and returning `DESKTOP_SURFACE_EXCLUDED` on `veritas.native_entrypoints` desktop dispatch.

## Consequences

- Veyra installs cleanly on headless Linux/macOS/Windows CI runners with only Python >=3.12,
  `pydantic>=2,<3`, and `jsonschema>=4.20` (no Qt native binary dependencies).
- Non-UI facade invariants (`DI0` backend scenarios) stay 100% tested headlessly.
