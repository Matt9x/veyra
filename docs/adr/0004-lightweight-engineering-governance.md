# ADR-0004: Lightweight Automated Governance and Unresolved License Hold

- **Status**: Accepted
- **Date**: 2026-12-05

The release hold was closed for the first Research Preview on 2026-12-06.
[Final license and copyright review](../provenance/LICENSE-REVIEW.md)

## Context

During earlier development, multi-repository integrity relied on manual release ledgers,
cross-repo Git SHA pinning checks, and ceremonial gate documents. Meanwhile, `project-0035`
owner holds prohibited adding a root `LICENSE` file or pushing public remotes without explicit
maintainer sign-off.

## Decision

1. **Automated Governance Inside Monorepo**: Replace manual multi-repo audit ledgers with
   automated, executable verification:
   - Partitioned monorepo runner (`scripts/test_all.py` + `scripts/run_runtime_tests.py`)
   - Cross-package live smoke & ABI pin verifier (`veyra doctor`)
   - Executable OSS hygiene scanner (`scripts/audit_oss_hygiene.py`)
   - GitHub Actions workflow (`.github/workflows/ci.yml`) including non-editable wheel checks
2. **Preserve Root License Hold**: Omit a root `LICENSE` file and `pyproject.toml` `license`
   field in `0.1.0rc1`, document Apache-2.0 in the proposal now archived as the
   [historical license decision](../provenance/HISTORICAL-LICENSE-DECISION.md), and retain `veritas-memory-graph`'s declared MIT
   metadata in `THIRD-PARTY-NOTICES.md`.
3. **Private Release Candidate First**: Publish initial commits only to a private GitHub
   repository (`Matt9x/veyra`) pending final owner sign-off on licensing and visibility.
