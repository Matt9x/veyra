# Third-Party Notices and Historical Attribution

Veyra derives from Veritas and Zonghe research archived on 2026-12-02. The package-by-package
source revisions and the intentionally withheld data are recorded in the
[asset migration record](docs/provenance/ASSET-MIGRATION-RECORD.md). Existing compatibility
namespaces and wire protocol identities are preserved.

## Included material and dependency scope

Memory Graph carries inherited MIT metadata and the migration notice. The historical
public `Matt9x/veritas-agent` release carries an MIT license. The proposed Apache-2.0
scope and remaining rights-holder confirmations are documented in the
[license and copyright review](docs/provenance/LICENSE-REVIEW.md).

The reviewed Python distribution manifests install Pydantic and jsonschema with their
transitive dependencies. Pillow is an optional Runtime extra. Pytest and Ruff support
development. These Python distributions are resolved externally by the installer.
Their license files and metadata are maintained in their own distributions.
[Pydantic](https://github.com/pydantic/pydantic) · [jsonschema](https://github.com/python-jsonschema/jsonschema) · [Pillow](https://github.com/python-pillow/Pillow) · [pytest](https://github.com/pytest-dev/pytest) · [Ruff](https://github.com/astral-sh/ruff)

## Comparative research references

The historical comparison notes under `research/` summarize third-party design choices.
The adapted reports contain no fenced upstream code blocks. Their precise historical
upstream revisions are unavailable. The following commit-pinned files were sampled in a
later provenance spot check. The check found no verbatim overlap at the sampled source
locations. This sampling scope is separate from the owner rights confirmation for migrated
Veyra code. [Aider repo map](https://github.com/Aider-AI/aider/blob/5dc9490bb35f9729ef2c95d00a19ccd30c26339c/aider/repomap.py) · [OpenHands event store](https://github.com/OpenHands/software-agent-sdk/blob/1532bf1ec19b85c368b13560b9fe15ec8dbf4a08/openhands-sdk/openhands/sdk/conversation/event_store.py) · [LangGraph checkpoint](https://github.com/langchain-ai/langgraph/blob/1947e3b58703d9a1f62db6a29af3376c44ad0c25/libs/checkpoint/langgraph/checkpoint/base/__init__.py)
