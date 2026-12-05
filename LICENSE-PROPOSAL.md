# License Proposal (Release Candidate Notice)

**Current Status**: **LICENSE HOLD ACTIVE (`0.1.0rc1`)**

Consistent with the upstream release governance hold, this release candidate does **not**
yet include a binding root `LICENSE` file or a `license` metadata key in the root
`pyproject.toml`. Do not treat the absence of a root `LICENSE` file as public-domain
dedication; final public open-source licensing requires explicit maintainer ratification.

## Proposed License Configuration

When approved by the repository owner to transition from private Release Candidate to
Public open source:

1. **Primary Root License**: Adopt **Apache License, Version 2.0 (`Apache-2.0`)** at the
   repository root and set `license = "Apache-2.0"` in `pyproject.toml` (and matching package
   manifests).
2. **Rationale**:
   - Explicitly covers patent grants alongside source redistribution, fitting harness engines,
     protocol specs (`ZR-ABI/0.5`), and reproducible evaluation tools.
   - Fully compatible with existing MIT-licensed dependencies (`pydantic`, `jsonschema`) and
     `packages/memory-graph`'s declared `MIT` metadata.
3. **Subpackage Preservation**: Retain `packages/memory-graph`'s `MIT` license declaration
   explicitly and document all attributions in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).

See [docs/provenance/LICENSE-REVIEW.md](docs/provenance/LICENSE-REVIEW.md) for the full
per-package inventory audited on `2026-12-05`.
