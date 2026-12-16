# Third-Party Notices and Historical Attribution

Veyra derives from Veritas and Zonghe research archived on 2026-12-02. The package-by-package
source revisions and the intentionally withheld data are recorded in the
[asset migration record](docs/provenance/ASSET-MIGRATION-RECORD.md). Existing compatibility
namespaces and wire protocol identities are preserved.

## Included material and dependency scope

Veyra's own research and engineering material is released under [Apache-2.0](LICENSE).
Memory Graph is released under the [MIT License](packages/memory-graph/LICENSE),
with copyright (c) 2026 Matt9x. Core retains the [original MIT text and copyright](packages/core/LICENSE.veritas-mit)
for identified portions of the historical Veritas snapshot, copyright (c) 2026 Veritas
contributors. The [Core notice](packages/core/NOTICE) lists the corresponding source
and test paths. [License and copyright review](docs/provenance/LICENSE-REVIEW.md)

The reviewed Python distribution manifests install Pydantic and jsonschema with their
transitive dependencies. Pillow is an optional Runtime extra. Pytest and Ruff support
development. These Python distributions are resolved externally by the installer.
Their license files and metadata are maintained in their own distributions.
[Pydantic](https://github.com/pydantic/pydantic) · [jsonschema](https://github.com/python-jsonschema/jsonschema) · [Pillow](https://github.com/python-pillow/Pillow) · [pytest](https://github.com/pytest-dev/pytest) · [Ruff](https://github.com/astral-sh/ruff)

The following terms were inspected in the Windows qualification environments. These
packages retain their own notice files, including the license alternatives in Packaging's
distribution. The candidate installs them as external dependencies.

| Scope | Installed distribution terms |
|---|---|
| Direct runtime dependencies | Pydantic 2.14.4 and jsonschema 4.26.0, MIT |
| Runtime transitive dependencies | annotated-types, attrs, jsonschema-specifications, pydantic-core, referencing, rpds-py and typing-inspection, MIT. typing-extensions, PSF-2.0. |
| Optional vision | Pillow 13.0.0, MIT-CMU |
| Development | pytest, Ruff, iniconfig and pluggy, MIT. Pygments, BSD-2-Clause. Packaging, Apache-2.0 OR BSD-2-Clause. Colorama on Windows, BSD-3-Clause. |

The build tools have separate terms and may include their own vendored files. The table
records installed package terms and the checked scope of this candidate.

## Coding Agent Alpha fixture

`src/veyra/fixtures/coding_alpha/shortuuid_encoded_length/` vendors the pre-fix
`shortuuid` package files used by the offline coding-agent task, pinned at commit
`d937de837e79dbb4d154e7bdc5cb496cc0160bbb` of
[skorokithakis/shortuuid](https://github.com/skorokithakis/shortuuid), under
`BSD-3-Clause`. The upstream license text is retained in the fixture's
`UPSTREAM_LICENSE` file; the fix provenance is recorded in the fixture's `metadata.json`
and [Coding Agent Alpha documentation](docs/CODING_AGENT_ALPHA.md).

## Comparative research references

The historical comparison notes under `research/` summarize third-party design choices.
The adapted reports contain no fenced upstream code blocks. Their precise historical
upstream revisions are unavailable. The following commit-pinned files were sampled in a
later provenance spot check. The check found no verbatim overlap at the sampled source
locations. This sampling scope is separate from the owner rights confirmation for migrated
Veyra code. [Aider repo map](https://github.com/Aider-AI/aider/blob/5dc9490bb35f9729ef2c95d00a19ccd30c26339c/aider/repomap.py) · [OpenHands event store](https://github.com/OpenHands/software-agent-sdk/blob/1532bf1ec19b85c368b13560b9fe15ec8dbf4a08/openhands-sdk/openhands/sdk/conversation/event_store.py) · [LangGraph checkpoint](https://github.com/langchain-ai/langgraph/blob/1947e3b58703d9a1f62db6a29af3376c44ad0c25/libs/checkpoint/langgraph/checkpoint/base/__init__.py)
