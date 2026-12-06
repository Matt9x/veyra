# Security Policy

## Scope & Threat Model

Veyra is a Research Preview for local, offline research. Its controls have been
exercised in selected environments. See the [RC2 qualification scope and known
limitations](docs/reproducibility/TEST-QUALIFICATION.md#rc2-research-preview-status).

The research harness uses the following trust boundaries:

- Core enforces path confinement (`allowed_paths`, `must_not_modify`), process scope guards,
  approval bindings, and credential environment scrubbing across subprocess boundaries
  (`RealCoreClientV05`).
- ToolBridge scrubs allowlisted environment variable *values* before writing descriptors,
  `RegistrySnapshot`, or `RunReport`.
- ModelCache omits credentials, proxy details, headers, and secrets from canonical request
  identities.
- Treated inputs (model completions, memory claims, skill candidates, tool metadata) are
  strictly untrusted data, never executable instructions or completion proofs.

## Reporting a Vulnerability

Do **not** open public GitHub issues for suspected security defects in path confinement,
subprocess environment scrubbing, secret redaction, or approval-binding enforcement.
Use GitHub's [private reporting form](https://github.com/Matt9x/veyra/security/advisories/new).
Include the affected version, platform, and a minimal reproduction with sensitive
details removed.
