"""M0 contract tests (TEST_PLAN §1, T1–T7).

Structural locks only — no business logic exists yet. The canonical-JSON and
digest helpers below are test fixtures using plain dicts; the production
serializer arrives in M5 (TB-M5-001) and must satisfy the same contract.
"""

import ast
import hashlib
import hmac
import json
from pathlib import Path

import toolbridge
from toolbridge import (
    DESCRIPTOR_SCHEMA_VERSION,
    NORMALIZATION_VERSION,
    PACKAGE_VERSION,
    SNAPSHOT_SCHEMA_VERSION,
)

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = PROJECT_ROOT / "src" / "toolbridge"
DOCS_ROOT = PROJECT_ROOT


# --- canonical fixture (SNAPSHOT_SPEC §2/§3) -------------------------------


def canonical_json(obj) -> bytes:
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def snapshot_digest(semantic_payload) -> str:
    payload = {k: v for k, v in semantic_payload.items() if k != "snapshot_digest"}
    return "sha256:" + hashlib.sha256(canonical_json(payload)).hexdigest()


def verify_snapshot(snapshot: dict) -> bool:
    stored = snapshot.get("snapshot_digest", "")
    return hmac.compare_digest(stored, snapshot_digest(snapshot))


# --- T1 package imports ------------------------------------------------------


def test_t1_package_imports_and_version():
    assert toolbridge.__version__ == PACKAGE_VERSION == "0.1.0"


# --- T2 four version constants ------------------------------------------------


def test_t2_version_constants_exact_and_independent():
    assert PACKAGE_VERSION == "0.1.0"
    assert DESCRIPTOR_SCHEMA_VERSION == "v0.1"
    assert SNAPSHOT_SCHEMA_VERSION == "v0.1"
    assert NORMALIZATION_VERSION == "v0.1"


# --- T3 canonical JSON contract -------------------------------------------------


def test_t3_canonical_json_is_insertion_order_independent():
    order_a = {"b": 1, "a": {"y": 2, "x": 3}, "c": ["z", "w"]}
    order_b = {"c": ["z", "w"], "a": {"x": 3, "y": 2}, "b": 1}
    assert canonical_json(order_a) == canonical_json(order_b)
    assert canonical_json(order_a) == b'{"a":{"x":3,"y":2},"b":1,"c":["z","w"]}'


# --- T4 non-self-referential digest rule (closure A1) ----------------------------


def _sample_payload() -> dict:
    return {
        "snapshot_schema_version": "v0.1",
        "toolbridge_version": "0.1.0",
        "tool_count": 2,
        "tools": [{"tool_id": "tb:cli:git:status"}, {"tool_id": "tb:mcp:fs:read_file"}],
    }


def test_t4_identical_semantic_payload_yields_identical_digest():
    # Same payload, different key insertion order. Array order is a builder
    # responsibility (D07 total order), so the tools list is kept identical —
    # canonical JSON sorts object keys, never array elements.
    reordered = {
        "tools": [{"tool_id": "tb:cli:git:status"}, {"tool_id": "tb:mcp:fs:read_file"}],
        "tool_count": 2,
        "toolbridge_version": "0.1.0",
        "snapshot_schema_version": "v0.1",
    }
    assert snapshot_digest(_sample_payload()) == snapshot_digest(reordered)
    assert snapshot_digest(_sample_payload()).startswith("sha256:")


def test_t4_digest_computation_ignores_existing_digest_field():
    tampered = dict(_sample_payload(), snapshot_digest="sha256:" + "0" * 64)
    assert snapshot_digest(_sample_payload()) == snapshot_digest(tampered)


def test_t4_verify_recomputes_from_payload_not_self_reference():
    good = dict(_sample_payload())
    good["snapshot_digest"] = snapshot_digest(good)
    assert verify_snapshot(good) is True

    bad_digest = dict(good, snapshot_digest="sha256:" + "f" * 64)
    assert verify_snapshot(bad_digest) is False

    tampered_payload = dict(good, tool_count=999)
    assert verify_snapshot(tampered_payload) is False


# --- T5 authority / public-surface lock (closure A5) ----------------------------

ALLOWED_PUBLIC_EXPORTS = {
    "__version__",
    "PACKAGE_VERSION",
    "DESCRIPTOR_SCHEMA_VERSION",
    "SNAPSHOT_SCHEMA_VERSION",
    "NORMALIZATION_VERSION",
}

# Name indicators of authority semantics. Names are indicators, not the sole
# criterion (TEST_PLAN §3); the AST scan plus the export allowlist together
# form the structural proof. Internal, underscore-prefixed probe machinery and
# data-only strings such as the capability constant "mcp.tool_invoke" are
# deliberately exempt (they are not public authority-bearing surface).
FORBIDDEN_EXACT_NAMES = {
    "approve",
    "deny",
    "authorize",
    "plan",
    "finish",
    "done",
    "grant_permission",
    "mutate_taskspec",
    "execute_user_task",
    "invoke_for_task",
    "execute_task",
    "invoke_task",
    "run_task",
    "declare_done",
    "mark_done",
    "complete_task",
    "declare_truth",
}
FORBIDDEN_NAME_PARTS = (
    "taskspec",
    "task_spec",
    "actor_decision",
    "permission_decision",
    "set_truth",
    "declare_truth",
)


def _name_is_authority_bearing(name: str) -> bool:
    lowered = name.lower()
    return lowered in FORBIDDEN_EXACT_NAMES or any(
        part in lowered for part in FORBIDDEN_NAME_PARTS
    )


def test_t5_public_export_allowlist_is_frozen():
    assert set(toolbridge.__all__) == ALLOWED_PUBLIC_EXPORTS


def test_t5_ast_public_definitions_carry_no_authority_semantics():
    for py_file in sorted(SRC_ROOT.glob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in tree.body:
            if not isinstance(
                node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
            ):
                continue
            if node.name.startswith("_"):
                continue  # internal machinery is exempt by contract
            assert not _name_is_authority_bearing(node.name), (
                f"{py_file.name}: public definition '{node.name}' looks authority-bearing"
            )
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                params = list(node.args.args) + list(node.args.kwonlyargs)
                for arg in params:
                    assert not any(
                        part in arg.arg.lower() for part in FORBIDDEN_NAME_PARTS
                    ), f"{py_file.name}: parameter '{arg.arg}' looks like task authority"


# --- T6 sibling-dependency and hygiene lock (M0.7) ------------------------------

FORBIDDEN_IMPORT_ROOTS = {
    # sibling Veritas projects — ToolBridge imports none of them, ever
    "veritas",
    "veritas_agent",
    "veritasbench",
    "veritas_memory_graph",
    "skillforge",
    "retrieval_policy",
    # M0 hygiene: no subprocess/network/database/mcp-sdk/schema-lib yet
    "subprocess",
    "socket",
    "sqlite3",
    "requests",
    "httpx",
    "urllib",
    "urllib3",
    "mcp",
    "jsonschema",
    "asyncio",
}


def _iter_import_roots(tree: ast.AST):
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield alias.name.split(".")[0]
        elif isinstance(node, ast.ImportFrom):
            if node.level == 0 and node.module:
                yield node.module.split(".")[0]


def test_t6_no_sibling_or_forbidden_imports():
    for py_file in sorted(SRC_ROOT.glob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        imported = set(_iter_import_roots(tree))
        offenders = imported & FORBIDDEN_IMPORT_ROOTS
        assert not offenders, f"{py_file.name}: forbidden imports {sorted(offenders)}"


def test_t6_no_environment_secret_access():
    for py_file in sorted(SRC_ROOT.glob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute):
                assert node.attr != "environ", f"{py_file.name}: os.environ access"
            if isinstance(node, ast.Call):
                func = node.func
                if isinstance(func, ast.Name):
                    assert func.id != "getenv", f"{py_file.name}: getenv call"
                elif isinstance(func, ast.Attribute):
                    assert func.attr != "getenv", f"{py_file.name}: getenv call"


# --- T7 frozen docs contain the five P0.1 corrections ---------------------------

DOC_MARKERS = {
    "SNAPSHOT_SPEC.md": [
        "the snapshot_digest field",  # digest excludes itself (A1)
        "hmac.compare_digest",
        "never inlined",  # raw evidence split (A2)
        "recorded evidence state",
    ],
    "SECURITY.md": [
        "Secret values MUST NEVER enter",  # A4 evidence-model rule
        "directly from the machine environment to the child",
        "defence in depth",
        "No full local absolute path",  # A3
        "not machine-path-derived",
    ],
    "DECISIONS.md": [
        "SNAPSHOT_SELF_HASH = CLOSED",
        "RAW_VS_DETERMINISM = CLOSED",
        "PATH_VS_DETERMINISM = CLOSED",
        "SECRET_ENV_CONTRACT = CLOSED",
        "NON_AUTHORITY_TEST_CONTRACT = CLOSED",
    ],
    "DOMAIN_MODEL.md": [
        "encoded_canonical_name",
        "machine-path-derived",
    ],
    "TEST_PLAN.md": [
        "AST",
        "grant_permission",
        "mcp.tool_invoke",
    ],
    "AGENTS.md": [
        "TOOLBRIDGE_HAS_NO_EXECUTION_OR_PERMISSION_AUTHORITY",
    ],
    "AUTHORITY_BOUNDARIES.md": [
        "execute user tasks",
    ],
}


def test_t7_frozen_docs_contain_p0_1_corrections():
    for doc_name, markers in DOC_MARKERS.items():
        text = (DOCS_ROOT / doc_name).read_text(encoding="utf-8")
        for marker in markers:
            assert marker in text, f"{doc_name}: missing P0.1 marker {marker!r}"
