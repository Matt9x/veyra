"""Layer 9 -- Runtime compatibility tests against the pinned HEAD.

The Runtime is used **only as a measured producer**. Nothing here edits the Runtime, installs a
hook, monkey-patches production files, or imports cache code into the Runtime. The adapter is
imported from its own checkout, asked to build a request body, and that body is translated by the
bridge as plain data.

If the Runtime checkout is absent, every test in this module skips with an explicit reason rather
than passing silently -- a compatibility guard that quietly stops running is worse than none.
"""

from __future__ import annotations

import hashlib
import os
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from zonghe_model_cache import (
    InvalidWorkspaceNamespaceInput,
    RuntimeContractDrift,
    assert_runtime_body_compatible,
    build_key_material,
    canonical_request_from_runtime_body,
    derive_identity,
    runtime_body_field_report,
    workspace_namespace,
)

#: The Runtime package under test. Defaults to the sibling monorepo package.
RUNTIME_ROOT = Path(os.environ.get("VEYRA_RUNTIME_ROOT") or (REPO_ROOT.parent / "runtime"))
PINNED_HEAD = os.environ.get("VEYRA_PINNED_RUNTIME_HEAD") or ""


def _runtime_available() -> bool:
    return (RUNTIME_ROOT / "src" / "zonghe_runtime" / "runtime" / "openai_compatible.py").is_file()


pytestmark = pytest.mark.skipif(
    not _runtime_available(),
    reason=f"Runtime package not present at {RUNTIME_ROOT}; compatibility unmeasured",
)


def _tree_snapshot(root: Path) -> dict[str, str]:
    src = root / "src"
    return {
        p.relative_to(src).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(src.rglob("*.py"))
    }


def _fixture_catalogue(runtime: dict) -> tuple[object, ...]:
    """Synthetic ProviderSpec fixtures (Runtime removed built-in vendor defaults)."""
    ProviderSpec = runtime["providers"].ProviderSpec
    RateLimitProfile = runtime["providers"].RateLimitProfile
    return (
        ProviderSpec(
            provider_id="synthetic-alpha",
            model="synthetic-model-a",
            base_url="https://example.invalid/v1",
            api_key_env="SYNTHETIC_ALPHA_API_KEY",
            rate_limit=RateLimitProfile(min_interval_s=1.0, max_retries=2),
        ),
        ProviderSpec(
            provider_id="synthetic-beta",
            model="synthetic-model-b",
            base_url="https://example.invalid/v1",
            api_key_env="SYNTHETIC_BETA_API_KEY",
        ),
    )


@pytest.fixture(scope="module")
def runtime() -> dict:
    """Import the pinned Runtime adapter and expose what the tests need."""
    before = _tree_snapshot(RUNTIME_ROOT)
    src = str(RUNTIME_ROOT / "src")
    if src not in sys.path:
        sys.path.insert(0, src)
    from zonghe_runtime.runtime import openai_compatible, providers  # noqa: PLC0415

    return {"oci": openai_compatible, "providers": providers, "_before_snapshot": before}


@pytest.fixture(scope="module")
def runtime_head() -> str:
    """The measured Runtime HEAD, or empty string if unborn/absent."""
    completed = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        cwd=str(RUNTIME_ROOT),
        check=False,
    )
    if completed.returncode != 0:
        return ""
    return completed.stdout.strip()


class _Ctx:
    text = "USER FRAME BYTES"


class _Turn:
    run_id = "synthetic-run"
    turn = 1
    context = _Ctx()

    @property
    def text(self) -> str:
        return self.context.text


def _build_body(runtime: dict, spec: object, *, native: bool, streamed: bool = False) -> dict:
    adapter = runtime["oci"].OpenAICompatibleAdapter(
        spec, credential_resolver=lambda _spec: "synthetic-not-a-secret", native_tools=native
    )
    return adapter._request_body(_Turn(), streamed=streamed)


def test_runtime_head_matches_the_pin(runtime_head: str) -> None:
    """When VEYRA_PINNED_RUNTIME_HEAD is set, confirm the checked-out commit matches."""
    if not runtime_head:
        pytest.skip("unborn or absent git HEAD in pre-commit monorepo")
    assert runtime_head
    if PINNED_HEAD:
        assert runtime_head == PINNED_HEAD, (
            f"Runtime HEAD is {runtime_head}, not the pinned {PINNED_HEAD}; "
            "re-run the compatibility guard and classify under CACHE_EPOCH_BUMP_REQUIRED rules"
        )


def test_runtime_declares_exactly_the_five_model_visible_fields(runtime: dict) -> None:
    """The Runtime own closed set must equal the frozen MC0 vocabulary."""
    allowed = set(runtime["oci"].ALLOWED_REQUEST_FIELDS)
    assert allowed == {"model", "messages", "tools", "tool_choice", "stream"}


@pytest.mark.parametrize("native", [False, True], ids=["structured", "native-tools"])
def test_real_request_body_is_compatible(runtime: dict, native: bool) -> None:
    """Every provider catalogue entry must produce a body the guard accepts."""
    for spec in _fixture_catalogue(runtime):
        body = _build_body(runtime, spec, native=native)
        report = assert_runtime_body_compatible(body)
        assert report["unexpected_fields"] == []


@pytest.mark.parametrize("native", [False, True], ids=["structured", "native-tools"])
def test_real_request_body_translates_to_a_valid_identity(runtime: dict, native: bool) -> None:
    """End to end: a real Runtime body becomes a real identity and key."""
    namespace = workspace_namespace(str(REPO_ROOT))
    for spec in _fixture_catalogue(runtime):
        body = _build_body(runtime, spec, native=native)
        request = canonical_request_from_runtime_body(
            body, workspace_namespace=namespace, provider_id=spec.provider_id
        )
        identity = derive_identity(request)
        key = build_key_material(identity)
        assert identity.request_digest and len(identity.request_digest) == 64
        assert key.provider_id == spec.provider_id
        assert key.model_id == body["model"]
        assert key.cache_contract_epoch == 1


def test_structured_body_has_three_fields_and_no_tools(runtime: dict) -> None:
    """The shipped capability matrix is UNMEASURED, so tools are dormant in production."""
    spec = _fixture_catalogue(runtime)[0]
    body = _build_body(runtime, spec, native=False)
    assert set(body) == {"model", "messages", "stream"}


def test_native_body_carries_tools_and_tool_choice_together(runtime: dict) -> None:
    spec = _fixture_catalogue(runtime)[0]
    body = _build_body(runtime, spec, native=True)
    assert "tools" in body and "tool_choice" in body
    assert body["tool_choice"] == "auto"


def test_runtime_message_shape_is_exactly_system_then_user(runtime: dict) -> None:
    for spec in _fixture_catalogue(runtime):
        body = _build_body(runtime, spec, native=False)
        assert [m["role"] for m in body["messages"]] == ["system", "user"]
        assert len(body["messages"]) == 2


def test_runtime_tool_schemas_are_inside_the_v1_numeric_domain(runtime: dict) -> None:
    """R1-G: the measured declarations contain no numeric values at all.

    If this ever changes, the frozen V1 tool value domain would need an epoch decision rather
    than a silent widening.
    """

    def walk(value: object) -> list[float]:
        found: list[float] = []
        if isinstance(value, float):
            found.append(value)
        elif isinstance(value, dict):
            for item in value.values():
                found.extend(walk(item))
        elif isinstance(value, (list, tuple)):
            for item in value:
                found.extend(walk(item))
        return found

    for tool in runtime["oci"].TOOL_SCHEMAS:
        assert walk(tool) == [], f"float found in a Runtime tool declaration: {tool!r}"
        # And every such declaration must already be a valid part of a canonical request.
        body = {
            "model": "m",
            "messages": [
                {"role": "system", "content": "s"},
                {"role": "user", "content": "u"},
            ],
            "stream": False,
            "tools": [tool],
            "tool_choice": "auto",
        }
        namespace = workspace_namespace(str(REPO_ROOT))
        request = canonical_request_from_runtime_body(
            body, workspace_namespace=namespace, provider_id="sensenova"
        )
        assert derive_identity(request).request_digest


def test_runtime_emits_no_sampling_or_attachment_field(runtime: dict) -> None:
    """The contract ABSENT list must genuinely be absent from a real Runtime body."""
    forbidden = {
        "temperature",
        "top_p",
        "seed",
        "stop",
        "max_tokens",
        "response_format",
        "reasoning_effort",
        "parallel_tool_calls",
        "attachments",
        "stream_options",
    }
    for native in (False, True):
        for spec in _fixture_catalogue(runtime):
            body = _build_body(runtime, spec, native=native)
            assert not (forbidden & set(body))


# -- synthetic drift controls (MC1-N24 and friends) ------------------------------------


def test_red_temperature_appearing_in_a_body(runtime: dict) -> None:
    """MC1-N24: a new model-visible field turns the guard RED, with the review banner."""
    spec = _fixture_catalogue(runtime)[0]
    body = dict(_build_body(runtime, spec, native=False))
    body["temperature"] = 0.7
    with pytest.raises(RuntimeContractDrift) as excinfo:
        assert_runtime_body_compatible(body)
    assert "CACHE_EPOCH_REVIEW_REQUIRED" in excinfo.value.message
    assert excinfo.value.field_path == "/temperature"


@pytest.mark.parametrize(
    "field,value",
    [
        ("top_p", 0.9),
        ("seed", 7),
        ("max_tokens", 256),
        ("response_format", {"type": "json_object"}),
        ("reasoning_effort", "high"),
        ("parallel_tool_calls", False),
        ("attachments", []),
        ("stream_options", {"include_usage": True}),
        ("metadata", {"k": "v"}),
    ],
)
def test_red_various_new_model_visible_fields(runtime: dict, field: str, value: object) -> None:
    spec = _fixture_catalogue(runtime)[0]
    body = dict(_build_body(runtime, spec, native=False))
    body[field] = value
    with pytest.raises(RuntimeContractDrift):
        assert_runtime_body_compatible(body)


def test_red_third_message_in_a_body(runtime: dict) -> None:
    spec = _fixture_catalogue(runtime)[0]
    body = dict(_build_body(runtime, spec, native=False))
    body["messages"] = list(body["messages"]) + [{"role": "user", "content": "more"}]
    with pytest.raises(RuntimeContractDrift):
        assert_runtime_body_compatible(body)


def test_red_assistant_history_in_a_body(runtime: dict) -> None:
    spec = _fixture_catalogue(runtime)[0]
    body = dict(_build_body(runtime, spec, native=False))
    body["messages"] = [
        body["messages"][0],
        {"role": "assistant", "content": "history"},
    ]
    with pytest.raises(RuntimeContractDrift):
        assert_runtime_body_compatible(body)


def test_red_missing_stream_in_a_body(runtime: dict) -> None:
    spec = _fixture_catalogue(runtime)[0]
    body = dict(_build_body(runtime, spec, native=False))
    del body["stream"]
    with pytest.raises(RuntimeContractDrift):
        assert_runtime_body_compatible(body)


def test_red_tools_without_tool_choice_in_a_body(runtime: dict) -> None:
    spec = _fixture_catalogue(runtime)[0]
    body = dict(_build_body(runtime, spec, native=True))
    del body["tool_choice"]
    with pytest.raises(RuntimeContractDrift):
        assert_runtime_body_compatible(body)


def test_red_new_tool_related_field(runtime: dict) -> None:
    spec = _fixture_catalogue(runtime)[0]
    body = dict(_build_body(runtime, spec, native=True))
    body["tool_choice_object"] = {"type": "function"}
    with pytest.raises(RuntimeContractDrift):
        assert_runtime_body_compatible(body)


def test_red_bad_namespace_input(runtime: dict) -> None:
    spec = _fixture_catalogue(runtime)[0]
    body = _build_body(runtime, spec, native=False)
    with pytest.raises(RuntimeContractDrift):
        canonical_request_from_runtime_body(
            body, workspace_namespace="C:/raw/path", provider_id="synthetic-alpha"
        )


def test_red_empty_provider_id(runtime: dict) -> None:
    spec = _fixture_catalogue(runtime)[0]
    body = _build_body(runtime, spec, native=False)
    with pytest.raises(RuntimeContractDrift):
        canonical_request_from_runtime_body(
            body, workspace_namespace=workspace_namespace(str(REPO_ROOT)), provider_id=""
        )


def test_field_report_is_descriptive_and_content_free(runtime: dict) -> None:
    spec = _fixture_catalogue(runtime)[0]
    body = _build_body(runtime, spec, native=False)
    report = runtime_body_field_report(body)
    assert report["compatible"] is True
    assert report["message_count"] == 2
    assert report["message_roles"] == ["system", "user"]
    # The report must not carry message content: it is publishable evidence.
    assert "USER FRAME BYTES" not in str(report)


def test_guard_control_is_discriminating(runtime: dict) -> None:
    """Prove the guard can go RED on a clean body plus exactly one planted field.

    Known-good -> plant one change -> observe RED -> restore -> GREEN.
    """
    spec = _fixture_catalogue(runtime)[0]
    clean = _build_body(runtime, spec, native=False)
    assert assert_runtime_body_compatible(clean)["compatible"] is True

    planted = dict(clean)
    planted["temperature"] = 0.0
    with pytest.raises(RuntimeContractDrift):
        assert_runtime_body_compatible(planted)

    # Restore: the original body object was never mutated, so it is still GREEN.
    assert assert_runtime_body_compatible(clean)["compatible"] is True
    assert "temperature" not in clean


def test_runtime_head_is_not_part_of_identity(runtime: dict, runtime_head: str) -> None:
    """The commit SHA must not appear in canonical bytes or the key, even for a real body."""
    if not runtime_head:
        pytest.skip("unborn or absent git HEAD in pre-commit monorepo")
    spec = _fixture_catalogue(runtime)[0]
    body = _build_body(runtime, spec, native=False)
    request = canonical_request_from_runtime_body(
        body, workspace_namespace=workspace_namespace(str(REPO_ROOT)), provider_id=spec.provider_id
    )
    identity = derive_identity(request)
    key = build_key_material(identity)
    assert runtime_head not in identity.canonical_text
    assert runtime_head not in str(key.as_dict())
    assert runtime_head[:7] not in identity.canonical_text


def test_measured_identity_is_stable_across_two_builds(runtime: dict) -> None:
    """Two separate adapter instances producing the same body must produce the same identity."""
    spec = _fixture_catalogue(runtime)[0]
    namespace = workspace_namespace(str(REPO_ROOT))
    digests = set()
    for _ in range(3):
        body = _build_body(runtime, spec, native=False)
        request = canonical_request_from_runtime_body(
            body, workspace_namespace=namespace, provider_id=spec.provider_id
        )
        digests.add(derive_identity(request).request_digest)
    assert len(digests) == 1


def test_runtime_tree_untouched_by_this_module(runtime: dict) -> None:
    """MC1 must not modify Runtime files during test execution."""
    after = _tree_snapshot(RUNTIME_ROOT)
    assert after == runtime["_before_snapshot"]
