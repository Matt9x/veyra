"""REAL-MODEL-03: the model-facing schema must explain every visible parameter.

These are wire-contract assertions, not prose tests: every parameter the model can
send for the 15 tools observed in the REAL-MODEL-02 request must carry a non-empty
description, and unsupported fields must not be advertised.
"""
from zonghe_runtime.runtime.tool_catalog import CATALOG
from zonghe_runtime.runtime.model_turns import CONTROL_DESCRIPTORS
from zonghe_runtime.runtime.tool_contracts import ToolManifest

VISIBLE = {
    "apply_patch", "delete_path", "grep", "list_dir", "list_files", "list_tree",
    "move_path", "propose_finish", "read_file", "request_input", "run_command",
    "run_tests", "search", "skill", "web_fetch",
}


def _schemas():
    return {schema["name"]: schema for schema in ToolManifest((*CATALOG, *CONTROL_DESCRIPTORS)).model_schema()}


def test_every_visible_parameter_has_a_description():
    schemas = _schemas()
    assert VISIBLE <= set(schemas)
    for name in sorted(VISIBLE):
        properties = schemas[name]["parameters"].get("properties", {})
        for parameter, spec in properties.items():
            assert spec.get("description", "").strip(), f"{name}.{parameter} has no description"


def test_apply_patch_advertises_only_supported_edit_parameters():
    schema = _schemas()["apply_patch"]["parameters"]
    splice_fields = {"expected_sha256", "expected_source_id", "start_byte", "delete_bytes"}
    assert set(schema["properties"]) == {"op", "path", "content"} | splice_fields
    assert set(schema["required"]) == {"op", "path"}
    for name in splice_fields:
        assert "splice only, required" in schema["properties"][name]["description"]


def test_run_tests_says_exactly_one_argv_list():
    description = _schemas()["run_tests"]["parameters"]["properties"]["commands"]["description"]
    assert "exactly one argv list" in description
    assert "python" in description and "pytest" in description


def test_path_parameters_are_workspace_relative():
    schemas = _schemas()
    for name, parameter in (("read_file", "path"), ("apply_patch", "path"),
                            ("list_dir", "path"), ("list_tree", "path")):
        description = schemas[name]["parameters"]["properties"][parameter]["description"]
        assert "workspace-relative" in description
