# AGENTS.md — `veritas-toolbridge` (`packages/toolbridge`)

Package-level contract boundary for ToolBridge inside the Veyra research monorepo.

## Authoritative Invariant

- `TOOLBRIDGE_HAS_NO_EXECUTION_OR_PERMISSION_AUTHORITY`

ToolBridge is a deterministic capability evidence plane: it discovers tools, normalizes
schemas, maintains a capability registry, runs bounded allowlisted availability probes,
and exports canonical `RegistrySnapshot` artifacts (`BINARY / OVERSIZED` secret-guard
vocabulary). It never authorizes actions, executes user tasks, or decides completion.

## Structural & Determinism Rules

- Python `>=3.12`; runtime dependency: `pydantic>=2,<3` + stdlib only.
- Canonical JSON everywhere; no wall-clock fields or full local paths inside
  `RegistrySnapshot`.
- `src/toolbridge/__init__.py` exports only the frozen version constants.
- Never import `veritas.*` or sibling packages into `src/toolbridge/`.
- Do not add skip markers (`@pytest.mark.skip`, `skipif`, `xfail`) to `tests/`.
