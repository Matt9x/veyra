"""Native flat patch operations must preserve their declared effect."""
import hashlib
import os

from zonghe_runtime.runtime.native_paths import NativePathPolicy, NativeWriteAdapter
from zonghe_runtime.runtime.tools import ToolInvocation
from zonghe_runtime.runtime.workspace_tool_family import ApplyPatchAdapter


def invoke(root, **args):
    policy = NativePathPolicy(root, (".",), (".",))
    adapter = NativeWriteAdapter(workspace_root=root, policy=policy,
                                 wrapped=ApplyPatchAdapter(workspace_root=root))
    return adapter.invoke(ToolInvocation("patch", "apply_patch", "digest", args))


def test_create_preserves_an_existing_file(tmp_path):
    target = tmp_path / "answer.txt"
    target.write_bytes(b"user work\r\n")
    result = invoke(tmp_path, op="create", path="answer.txt", content="new\n")
    assert result.failed
    assert target.read_bytes() == b"user work\r\n"


def test_replace_requires_existing_file(tmp_path):
    result = invoke(tmp_path, op="replace", path="missing.txt", content="new")
    assert result.failed
    assert not (tmp_path / "missing.txt").exists()


def test_delete_removes_file_instead_of_writing_empty_text(tmp_path):
    target = tmp_path / "answer.txt"
    target.write_bytes(b"old")
    result = invoke(tmp_path, op="delete", path="answer.txt")
    assert not result.failed
    assert not target.exists()
    assert result.affected_paths == ("answer.txt",)


def test_replace_preserves_explicit_utf8_bytes(tmp_path):
    target = tmp_path / "answer.txt"
    target.write_bytes(b"old")
    content = "first\r\nsecond\n\x00"
    result = invoke(tmp_path, op="replace", path="answer.txt", content=content)
    assert not result.failed
    assert target.read_bytes() == content.encode("utf-8")


def test_unknown_operation_and_extra_fields_do_not_write(tmp_path):
    target = tmp_path / "answer.txt"
    target.write_bytes(b"old")
    for args in (dict(op="guess", path="answer.txt", content="new"),
                 dict(op="replace", path="answer.txt", content="new", approved=True)):
        assert invoke(tmp_path, **args).failed
        assert target.read_bytes() == b"old"


def test_target_fsync_failure_keeps_actual_effect_unknown(tmp_path,monkeypatch):
    original=os.fsync
    calls=0
    def fail_target(descriptor):
        nonlocal calls
        calls+=1
        if calls==2:raise OSError("fixture target flush failure")
        return original(descriptor)
    monkeypatch.setattr(os,"fsync",fail_target)
    result=invoke(tmp_path,op="create",path="answer.txt",content="new\r\n\x00")
    assert (tmp_path/"answer.txt").read_bytes()==b"new\r\n\x00"
    assert result.failed and result.outcome_unknown
    assert result.affected_paths==("answer.txt",) and result.effect_receipt
