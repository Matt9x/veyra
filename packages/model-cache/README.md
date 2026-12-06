# Veyra Model Cache

Veyra Model Cache is a standalone Python library for exact request identity, durable
response storage, in-process single-flight coalescing, and telemetry. The model cache
is a workspace-scoped optimization and has no authority over task or completion decisions.

The Python distribution is `veyra-model-cache` (Python 3.11+, `jsonschema>=4.20`).
Existing code can continue importing `zonghe_model_cache`.

The standalone mechanism has a request conversion seam for Veyra Runtime. The
[MC4 evidence](docs/MC4-TELEMETRY-ACCOUNTING.md) covers its telemetry and does not
establish a live Runtime or provider integration. See the
[cache contract](docs/MC0-MODEL-CACHE-CONTRACT.md) and
[source provenance](docs/MC0-PROVENANCE.md).

Run the package tests with `python -m pytest -q` or use the monorepo test entry point.
