# Security Policy

## Scope & Threat Model

Veyra studies autonomous coding agent reliability offline and locally:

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
Report issues privately through GitHub Security Advisories on `Matt9x/veyra` or contact the
repository maintainer directly with reproduction steps.
