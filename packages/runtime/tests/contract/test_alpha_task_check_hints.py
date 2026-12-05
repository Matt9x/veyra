"""Task-specific check discovery must describe the exact Host-declared body.

These hints form no grant: Core and the Runtime process guard remain responsible
for admission. No parameter is silently rewritten to make a proposal match.
"""
import json
from types import SimpleNamespace

from zonghe_runtime.runtime.session import RuntimeSession


def session_for(tmp_path, plans):
    host = tmp_path / "host.json"
    host.write_text(json.dumps({"draft": {"verification_plan": plans}}), encoding="utf-8")
    session = RuntimeSession.__new__(RuntimeSession)
    session.extension_tools = None
    session.native_host_config = host
    session.native_command_config = SimpleNamespace()
    session.sdk_config = session.native_child_config = None
    session.native_git_config = session.native_job_config = None
    return session


def properties(session):
    schemas = {schema["name"]: schema for schema in session.model_manifest().model_schema()}
    return schemas["run_tests"]["parameters"]["properties"]


def test_declared_body_is_visible_in_the_actual_model_schema(tmp_path):
    command = ["python", "-B", "acceptance_check.py"]
    plan = {"check_id": "CHECK-1", "argv": command, "cwd": ".", "timeout_s": 30}
    session = session_for(tmp_path, [{"value": plan, "origin": "user", "source_text": "declared"}])
    schema = properties(session)
    assert json.dumps([command]) in schema["commands"]["description"]
    assert '"cwd": "."' in schema["commands"]["description"]
    assert '"timeout_s": 30' in schema["commands"]["description"]
    assert "same Host-declared check" in schema["cwd"]["description"]
    assert "same Host-declared check" in schema["timeout_s"]["description"]
    assert "check_id" not in schema
    verdict = session.model_manifest().validate("run_tests", {"commands": [command], "cwd": "wrong"})
    assert verdict.ok  # A description is not authorization; Core still checks the body.


def test_all_declared_checks_are_named_without_inventing_a_default(tmp_path):
    plans = [{"value": {"check_id": "A", "argv": ["python", "check_a.py"], "cwd": "pkg", "timeout_s": 12}},
             {"value": {"check_id": "B", "argv": ["python", "check_b.py"], "cwd": ".", "timeout_s": 20}}]
    schema = properties(session_for(tmp_path, plans))
    assert '"check_id": "A"' in schema["commands"]["description"]
    assert '"check_id": "B"' in schema["commands"]["description"]
    assert '"cwd": "pkg"' in schema["commands"]["description"]


def test_absent_legacy_plan_keeps_generic_schema(tmp_path):
    schema = properties(session_for(tmp_path, []))
    assert "exactly one argv list" in schema["commands"]["description"]
    assert "Host-declared checks" not in schema["commands"]["description"]


def test_legal_omitted_optional_fields_are_not_invented(tmp_path):
    schema = properties(session_for(tmp_path, [{"value": {"check_id": "A", "argv": ["python", "check.py"]}}]))
    hint = schema["commands"]["description"]
    assert '"commands": [["python", "check.py"]]' in hint
    assert '"cwd":' not in hint and '"timeout_s":' not in hint


def test_null_draft_legacy_host_does_not_break_discovery(tmp_path):
    session = session_for(tmp_path, [])
    session.native_host_config.write_text('{"draft":null,"spec_ref":"legacy"}', encoding="utf-8")
    assert "Host-declared checks" not in properties(session)["commands"]["description"]
