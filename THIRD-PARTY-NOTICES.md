# Third-Party Notices and Historical Attribution

## Historical Provenance

**Veyra** (`0.1.0rc1`) derives from the internal **Veritas** and **Zonghe** research
architecture (`Matt9x/zonghe-veritas-archive`, archive snapshot `2026-12-02`). Internal package
namespaces (`veritas`, `zonghe_runtime`, `veritasbench`, `veritas_memory_graph`,
`veritas_retrieval_policy`, `veritas_skillforge`, `toolbridge`, `zonghe_model_cache`) and
authoritative protocol contracts (`ZR-ABI/0.5`, canonical `zonghe-model-request/1`) are
preserved deliberately for deterministic compatibility.

## Subpackage Licensing Declarations

- `packages/memory-graph` (`veritas-memory-graph`): Declares **`MIT`** license metadata in
  `packages/memory-graph/pyproject.toml`.
- All other migrated packages and the root `veyra-harness` distribution are released under
  this candidate's root license hold pending final owner license ratification (proposed:
  `Apache-2.0`; see [LICENSE-PROPOSAL.md](LICENSE-PROPOSAL.md)).

## Runtime and Development Dependencies

Veyra bundles **zero third-party runtime source files**. External Python packages declared
as package dependencies are:

- `pydantic` (>=2.0,<3.0) — MIT License
- `jsonschema` (>=4.20) — MIT License
- `pytest` (>=8.0, development/test only) — MIT License
- `ruff` (>=0.6, lint/style only) — MIT License
- `Pillow` (>=10.0, optional vision extra in `veyra-runtime`) — HPND License
- Python Standard Library (PSF License Agreement)

## Comparative Research Citations

Documents under `research/` cite public architectural concepts and commit-pinned static code
observations from open-source agent harnesses (`pi`, `opencode`, `Codex CLI`, `DeepSeek Harness`,
`ZCode`, `OpenClaw`, `Hermes Agent`, `Kimi Code`, `MiMo Code`, `aider`, `software-agent-sdk`,
`langgraph`) and public TypeScript declarations for `Claude Code`. No upstream third-party
application source trees are redistributed inside Veyra.
