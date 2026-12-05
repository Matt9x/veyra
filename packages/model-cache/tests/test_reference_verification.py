"""Layer 7 -- independent reference recomputation of the frozen vectors.

These tests run the reference verifier, which does not import the production implementation. The
`test_verifier_is_independent` control asserts that independence mechanically, so a future edit
cannot quietly turn the verifier into a second caller of the code it is supposed to check.
"""

from __future__ import annotations

import inspect
import json
import sys
from pathlib import Path

import pytest

#: `tests/<this file>` is two levels below the repository root.
REPO_ROOT = Path(__file__).resolve().parents[1]
VECTORS = REPO_ROOT / "outputs" / "MC1-IDENTITY-VECTORS.json"

sys.path.insert(0, str(REPO_ROOT / "tests"))

from reference import verifier  # noqa: E402


@pytest.fixture(scope="module")
def artifact() -> dict:
    assert VECTORS.exists(), f"frozen vector artifact missing: {VECTORS}"
    return json.loads(VECTORS.read_text(encoding="utf-8"))


def test_vectors_artifact_is_present_and_complete(artifact: dict) -> None:
    assert len(artifact["vectors"]) >= 13
    assert [v["id"] for v in artifact["vectors"]][:13] == [f"V{i}" for i in range(1, 14)]


def test_hard_coded_sha256_vector() -> None:
    """At least one hard-coded, externally-known SHA-256 vector must verify."""
    verifier.check_known_sha256_vector()


def test_all_vectors_verify_independently(artifact: dict) -> None:
    summary = verifier.verify_artifact(artifact)
    assert summary["problems"] == [], "\n".join(summary["problems"])


def test_cross_vector_relations_hold(artifact: dict) -> None:
    summary = verifier.verify_artifact(artifact)
    assert summary["relations"], "no cross-vector relations were checked"
    failed = [r["label"] for r in summary["relations"] if not r["passed"]]
    assert failed == [], f"relations failed: {failed}"


def test_verifier_is_independent_of_production_code() -> None:
    """The verifier must not import or reference the production package.

    Checked on the parsed AST rather than on raw text: the module *explains* its independence in
    prose, so a substring search would flag the explanation itself and teach the wrong lesson.
    The import set and the referenced-name set are the real evidence.
    """
    modules = verifier.imported_module_names()
    assert "zonghe_model_cache" not in modules, f"verifier imports production code: {modules}"

    names = verifier.referenced_names()
    for forbidden in ("canonical_json_bytes", "derive_identity", "build_key_material"):
        assert forbidden not in names, f"verifier references production function {forbidden!r}"


def test_independence_check_is_discriminating() -> None:
    """Prove the independence check would catch a real dependency.

    Without this control, the check above passes on any file that simply happens not to import
    the package -- including one where the import was moved into a helper.
    """
    planted = "from zonghe_model_cache import request_digest\nx = request_digest({})\n"
    assert "zonghe_model_cache" in verifier.imported_module_names(planted)
    assert "request_digest" in verifier.referenced_names(planted)


def test_verifier_detects_a_planted_corruption(artifact: dict) -> None:
    """Discrimination control: a corrupted vector must FAIL verification.

    Without this, `test_all_vectors_verify_independently` would pass on a verifier that returned
    no problems unconditionally.

    The mutation is applied to the *structured request*, which is the anchor every other recorded
    field is checked against. Editing the recorded canonical text alone would be a weaker test,
    because a verifier that recomputes the digest from that same text would still agree with
    itself -- the seal added below is what catches that case, and it is tested separately.
    """
    corrupted = json.loads(json.dumps(artifact))
    corrupted["vectors"][0]["canonical_request"]["messages"][0]["content"] += "X"
    summary = verifier.verify_artifact(corrupted)
    assert summary["problems"], "verifier accepted a deliberately corrupted vector"


def test_verifier_detects_a_post_freeze_text_edit(artifact: dict) -> None:
    """Editing the recorded canonical text alone must break the vector seal.

    This is the case a naive verifier misses: it recomputes the digest from the recorded text, so
    text and digest move together and still agree. The seal covers the recorded strings, so the
    edit is caught regardless.
    """
    corrupted = json.loads(json.dumps(artifact))
    original = corrupted["vectors"][0]["canonical_bytes_utf8"]
    # Mutate one character of the recorded TEXT only -- the digest, base64 and hashes are left
    # exactly as frozen, so only a seal over the recorded strings can notice.
    corrupted["vectors"][0]["canonical_bytes_utf8"] = original[:20] + "X" + original[21:]
    assert corrupted["vectors"][0]["canonical_bytes_utf8"] != original
    summary = verifier.verify_artifact(corrupted)
    assert any("seal" in problem for problem in summary["problems"]), summary["problems"]


def test_every_vector_carries_a_seal(artifact: dict) -> None:
    for vector in artifact["vectors"]:
        assert vector.get("vector_seal"), f"{vector['id']} has no seal"
        assert len(vector["vector_seal"]) == 64


def test_verifier_detects_a_planted_digest_change(artifact: dict) -> None:
    """A wrong digest alone must also be caught."""
    corrupted = json.loads(json.dumps(artifact))
    original = corrupted["vectors"][0]["request_digest"]
    corrupted["vectors"][0]["request_digest"] = ("0" if original[0] != "0" else "1") + original[1:]
    summary = verifier.verify_artifact(corrupted)
    assert any("request_digest" in problem for problem in summary["problems"])
