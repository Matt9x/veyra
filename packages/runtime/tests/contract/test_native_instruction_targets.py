import os,subprocess
from pathlib import Path
import pytest
from zonghe_runtime.runtime.instructions import discover_instructions


def test_native_instruction_discovery_refuses_junction_and_preserves_omission(tmp_path):
    if os.name!="nt":pytest.skip("Windows junction contract")
    root=tmp_path/"workspace";root.mkdir();target=tmp_path/"synthetic-secret";target.mkdir();(target/"AGENTS.md").write_text("SYNTHETIC_SECRET_BODY")
    linked=root/"linked"
    made=subprocess.run(["cmd","/c","mklink","/J",str(linked),str(target)],capture_output=True)
    assert made.returncode==0
    result=discover_instructions(cwd=linked,workspace_root=root,native_safe_targets=True)
    assert not any("SYNTHETIC_SECRET_BODY" in i.content for i in result.instructions)
    assert any("REPARSE" in o.detail for o in result.omissions)


def test_native_explicit_instruction_huge_file_is_omitted_before_loading(tmp_path):
    path=tmp_path/"explicit.md";path.write_bytes(b"x"*10000)
    result=discover_instructions(cwd=tmp_path,workspace_root=tmp_path,explicit_files=(path,),max_bytes=1024,native_safe_targets=True)
    assert not result.instructions
    assert any("1024" in o.detail for o in result.omissions)


def test_native_instruction_rejects_secret_target_and_broken_link(tmp_path):
    from zonghe_runtime.runtime.instructions import OmissionReason
    secret=tmp_path/"synthetic.key";secret.write_text("SYNTHETIC_BODY")
    direct=discover_instructions(cwd=tmp_path,workspace_root=tmp_path,explicit_files=(secret,),native_safe_targets=True)
    assert not direct.instructions and any(o.reason is OmissionReason.SENSITIVE_NAME for o in direct.omissions)
    if os.name=="nt":
        linked=tmp_path/"broken"
        made=subprocess.run(["cmd","/c","mklink","/J",str(linked),str(tmp_path/"missing-target")],capture_output=True)
        assert made.returncode==0
        broken=discover_instructions(cwd=linked,workspace_root=tmp_path,native_safe_targets=True)
        assert not broken.instructions and any("REPARSE" in o.detail or "BROKEN" in o.detail for o in broken.omissions)


def test_native_instruction_private_host_path_cannot_be_explicitly_disclosed(tmp_path):
    private=tmp_path/"ordinary.md";private.write_text("SYNTHETIC_PRIVATE_HOST")
    result=discover_instructions(cwd=tmp_path,workspace_root=tmp_path,explicit_files=(private,),native_safe_targets=True,native_private_paths=(private,))
    assert not result.instructions
    assert any("PRIVATE_HOST_PATH" in o.detail for o in result.omissions)
