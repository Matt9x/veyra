from pathlib import Path
import hashlib
import pytest
from zonghe_runtime.runtime.tool_adapters import SkillAdapter
from zonghe_runtime.runtime.tools import ToolInvocation


def invoke(adapter):
    return adapter.invoke(ToolInvocation(attempt_id="skill-read",tool_id="skill",args_digest="digest",args={"name":"reviewed"}))

@pytest.mark.parametrize("contents,complete",[(b"---\nname: reviewed\ndescription: fixture\n---\nbody",True),(b"x"*5000,False)])
def test_skill_output_capture_is_bounded_raw_and_explicit(tmp_path,contents,complete):
    path=tmp_path/"skills"/"reviewed"/"SKILL.md";path.parent.mkdir(parents=True);path.write_bytes(contents)
    adapter=SkillAdapter(workspace_root=tmp_path,max_bytes=4096)
    outcome=invoke(adapter)
    assert outcome.capture_complete is complete
    assert outcome.output_bytes==min(len(contents),4096)
    assert outcome.output_digest==hashlib.sha256(contents[:4096]).hexdigest()
    assert len(outcome.payload.encode())<=4096
    assert not outcome.affected_paths


def test_invalid_utf8_skill_never_becomes_complete_read_evidence(tmp_path):
    path=tmp_path/"skills"/"reviewed"/"SKILL.md";path.parent.mkdir(parents=True);path.write_bytes(b"title\xffbody")
    outcome=invoke(SkillAdapter(workspace_root=tmp_path))
    assert outcome.failed and outcome.capture_complete is False
    assert "INVALID_UTF8" in outcome.payload
