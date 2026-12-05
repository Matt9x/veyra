import json
from pathlib import Path
import pytest
from zonghe_runtime.runtime.tools import ToolInvocation


def call(adapter,tool,**args):
    return adapter.invoke(ToolInvocation(attempt_id="native-fixture",tool_id=tool,args_digest="fixture",args=args))


def test_native_read_denies_secret_outside_scope_and_proof_write(tmp_path):
    from zonghe_runtime.runtime.native_paths import NativePathPolicy,NativeReadFileAdapter,NativeWriteAdapter
    from zonghe_runtime.runtime.workspace_tool_family import ApplyPatchAdapter
    (tmp_path/"answer.txt").write_text("answer")
    (tmp_path/"checks.py").write_text("proof")
    (tmp_path/"other.txt").write_text("outside")
    (tmp_path/".env").write_text("SYNTHETIC_ONLY=no-real-key")
    policy=NativePathPolicy(tmp_path,read_scopes=("answer.txt","checks.py",".env"),write_scopes=("answer.txt",))
    reader=NativeReadFileAdapter(workspace_root=tmp_path,policy=policy)
    assert call(reader,"read_file",path="checks.py").payload=="proof"
    for path,reason in (("other.txt","READ_SCOPE"),(".env","SENSITIVE_PATH")):
        denied=call(reader,"read_file",path=path)
        assert denied.failed and reason in denied.payload
    writer=NativeWriteAdapter(workspace_root=tmp_path,policy=policy,wrapped=ApplyPatchAdapter(workspace_root=tmp_path))
    denied=call(writer,"apply_patch",op="replace",path="checks.py",content="changed")
    assert denied.failed and "WRITE_SCOPE" in denied.payload
    assert (tmp_path/"checks.py").read_text()=="proof"


def test_native_grep_is_bounded_and_reports_omitted_large_file(tmp_path):
    from zonghe_runtime.runtime.native_paths import NativePathPolicy,NativeGrepAdapter
    (tmp_path/"huge.txt").write_bytes(b"hit\n"*100000)
    policy=NativePathPolicy(tmp_path,read_scopes=(".",),write_scopes=(),max_file_bytes=1024,max_input_bytes=2048,max_output_bytes=4096,max_entries=10,max_files=2)
    outcome=call(NativeGrepAdapter(workspace_root=tmp_path,policy=policy),"grep",path=".",pattern="hit")
    document=json.loads(outcome.payload)
    assert len(outcome.payload.encode())<=4096
    assert document["partial"] and any(o["reason"]=="FILE_BYTE_LIMIT" for o in document["omissions"])
    assert outcome.capture_complete is False
    assert document["input_bytes"]<=2048


def test_native_tree_filters_scope_and_secret_with_explicit_omissions(tmp_path):
    from zonghe_runtime.runtime.native_paths import NativePathPolicy,NativeTreeAdapter
    for name in ("answer.txt","private.key","outside.txt"):(tmp_path/name).write_text("synthetic")
    policy=NativePathPolicy(tmp_path,read_scopes=("answer.txt","private.key"),write_scopes=("answer.txt",))
    output=call(NativeTreeAdapter(workspace_root=tmp_path,policy=policy),"list_tree",path=".")
    data=json.loads(output.payload)
    assert data["entries"]==["answer.txt"]
    assert {o["reason"] for o in data["omissions"]}>={"SENSITIVE_PATH","READ_SCOPE"}


@pytest.mark.parametrize("tool",["read_file","grep","list_tree","list_dir"])
def test_native_tools_refuse_windows_junction_targets(tmp_path,tool):
    import os,subprocess
    from zonghe_runtime.runtime.native_paths import NativePathPolicy,NativeReadFileAdapter,NativeGrepAdapter,NativeTreeAdapter,NativeListDirAdapter
    if os.name!="nt":pytest.skip("Windows junction contract")
    root=tmp_path/"workspace";root.mkdir();target=tmp_path/"outside";target.mkdir();(target/"synthetic.txt").write_text("SYNTHETIC_ONLY")
    linked=root/"linked"
    made=subprocess.run(["cmd","/c","mklink","/J",str(linked),str(target)],capture_output=True)
    assert made.returncode==0
    policy=NativePathPolicy(root,read_scopes=(".",),write_scopes=(".",))
    types={"read_file":NativeReadFileAdapter,"grep":NativeGrepAdapter,"list_tree":NativeTreeAdapter,"list_dir":NativeListDirAdapter}
    args={"path":"linked/synthetic.txt" if tool=="read_file" else "linked"}
    if tool=="grep":args["pattern"]="SYNTHETIC"
    output=call(types[tool](workspace_root=root,policy=policy),tool,**args)
    assert output.failed and "REPARSE_PATH" in output.payload
    assert "SYNTHETIC_ONLY" not in output.payload


def test_scope_metadata_cannot_be_substituted_for_core_projection(tmp_path):
    from zonghe_runtime.runtime.native_paths import NativePathPolicy,NativePathRefused
    from zonghe_runtime.abi.authority import TaskAuthorityProjection,TaskCriterion
    with pytest.raises(NativePathRefused,match="CORE_SCOPE_REQUIRED"):
        NativePathPolicy.from_projection(tmp_path,{"allowed_paths":["."],"origin":"CORE"})
    projection=TaskAuthorityProjection(spec_ref="task",spec_version=2,authority_revision="1",allowed_paths=("answer.txt",),must_not_modify=("checks.py",),
        criteria=(TaskCriterion(criterion_id="C",description="check",evidence_method="run_tests",evidence_paths=("checks.py",)),))
    policy=NativePathPolicy.from_projection(tmp_path,projection)
    assert policy.check("checks.py")==tmp_path/"checks.py"
    with pytest.raises(NativePathRefused,match="WRITE_SCOPE"):policy.check("checks.py",write=True)
    incomplete=TaskAuthorityProjection(spec_ref="task",spec_version=2,authority_revision="1")
    with pytest.raises(NativePathRefused,match="CORE_SCOPE_FIELDS_REQUIRED"):NativePathPolicy.from_projection(tmp_path,incomplete)


def test_evidence_snapshot_preserves_output_edit_but_does_not_grant_check_write(tmp_path):
    from zonghe_runtime.runtime.native_paths import NativePathPolicy,NativePathRefused
    from zonghe_runtime.abi.authority import TaskAuthorityProjection,TaskCriterion
    projection=TaskAuthorityProjection(spec_ref="task",spec_version=2,authority_revision="1",allowed_paths=("answer.txt",),must_not_modify=(),
        criteria=(TaskCriterion(criterion_id="C",description="check",evidence_method="run_tests",evidence_paths=("checks.py","answer.txt")),))
    policy=NativePathPolicy.from_projection(tmp_path,projection)
    assert policy.check("answer.txt",write=True)==tmp_path/"answer.txt"
    assert policy.check("checks.py")==tmp_path/"checks.py"
    with pytest.raises(NativePathRefused,match="WRITE_SCOPE"):policy.check("checks.py",write=True)


def test_native_session_surface_and_adapters_use_same_core_derived_scope(tmp_path):
    from types import SimpleNamespace
    from zonghe_runtime.runtime.session import RuntimeSession
    from zonghe_runtime.runtime.workspace_tool_family import workspace_registry
    from zonghe_runtime.runtime.broker import Broker
    from zonghe_runtime.runtime.tools import UnknownTool
    from zonghe_runtime.abi.authority import TaskAuthorityProjection,TaskCriterion,TaskAuthorityResult
    (tmp_path/"checks.py").write_text("proof")
    registry,adapters=workspace_registry(tmp_path)
    session=RuntimeSession.__new__(RuntimeSession)
    session.native_host_config=tmp_path/"trusted-host-placeholder";session.workspace=tmp_path;session._epoch=1
    session.extension_tools=None;session.sdk_config=None;session.native_child_config=None;session.native_command_config=None
    session.registry=registry;session.broker=Broker(registry=registry,authorizer=None,adapter=adapters["read_file"],adapters=adapters)
    session._opened=True
    projection=TaskAuthorityProjection(spec_ref="task",spec_version=2,authority_revision="1",allowed_paths=("answer.txt",),must_not_modify=(),
        criteria=(TaskCriterion(criterion_id="C",description="check",evidence_method="run_tests",evidence_paths=("checks.py",)),))
    session.core=SimpleNamespace(task_authority=lambda **_:TaskAuthorityResult(available=True,projection=projection))
    session._configure_native_file_paths()
    assert call(session.broker.adapters["read_file"],"read_file",path="checks.py").payload=="proof"
    for tool in ("git_status","git_diff","job_start","job_output","job_list","job_kill"):
        assert not session.model_manifest().get(tool).callable_now
        assert tool not in session.broker.adapters
        with pytest.raises(UnknownTool):session.registry.get(tool)
    session.core=SimpleNamespace(task_authority=lambda **_:TaskAuthorityResult(available=True,projection=TaskAuthorityProjection(spec_ref="task",spec_version=2,authority_revision="2",allowed_paths=(),must_not_modify=(),criteria=())))
    assert call(session.broker.adapters["read_file"],"read_file",path="checks.py").failed


def test_native_read_large_invalid_utf8_and_hardlink_are_not_complete(tmp_path):
    from zonghe_runtime.runtime.native_paths import NativePathPolicy,NativeReadFileAdapter
    import os
    (tmp_path/"huge").write_bytes(b"x"*10000)
    (tmp_path/"invalid").write_bytes(b"fixture\xff")
    policy=NativePathPolicy(tmp_path,read_scopes=(".",),write_scopes=(),max_output_bytes=1024)
    adapter=NativeReadFileAdapter(workspace_root=tmp_path,policy=policy)
    huge=call(adapter,"read_file",path="huge")
    assert len(huge.payload.encode())<=1024 and huge.capture_complete is False and "TRUNCATED" in huge.payload
    invalid=call(adapter,"read_file",path="invalid")
    assert invalid.failed and invalid.capture_complete is False
    os.link(tmp_path/"invalid",tmp_path/"alias")
    linked=call(adapter,"read_file",path="alias")
    assert linked.failed and "HARDLINK_PATH" in linked.payload


def test_native_fixed_file_writer_also_checks_actual_bound_target(tmp_path):
    from zonghe_runtime.runtime.native_paths import NativeFixedWriteAdapter,NativePathPolicy
    from zonghe_runtime.runtime.tools import FileWriteAdapter
    policy=NativePathPolicy(tmp_path,read_scopes=("answer.txt",),write_scopes=("answer.txt",))
    original=FileWriteAdapter(path=tmp_path/"outside.txt",content_template="must not write",workspace_root=tmp_path)
    wrapped=NativeFixedWriteAdapter(workspace_root=tmp_path,policy=policy,wrapped=original)
    output=call(wrapped,"file_write")
    assert output.failed and "WRITE_SCOPE" in output.payload
    assert not (tmp_path/"outside.txt").exists()


def test_native_scans_enforce_entry_file_and_total_input_limits(tmp_path):
    from zonghe_runtime.runtime.native_paths import NativePathPolicy,NativeGrepAdapter,NativeTreeAdapter,NativeListDirAdapter
    for number in range(20):(tmp_path/(str(number)+".txt")).write_bytes(b"hit\n"*100)
    entries=NativePathPolicy(tmp_path,read_scopes=(".",),write_scopes=(),max_entries=3,max_output_bytes=2048)
    tree=json.loads(call(NativeTreeAdapter(workspace_root=tmp_path,policy=entries),"list_tree",path=".").payload)
    assert tree["partial"] and any(o["reason"]=="ENTRY_LIMIT" for o in tree["omissions"])
    policy=NativePathPolicy(tmp_path,read_scopes=(".",),write_scopes=(),max_files=2,max_input_bytes=100,max_file_bytes=30,max_output_bytes=2048)
    output=call(NativeGrepAdapter(workspace_root=tmp_path,policy=policy),"grep",path=".",pattern="hit")
    data=json.loads(output.payload)
    assert data["input_bytes"]<=100 and data["partial"]
    assert any(o["reason"]=="FILE_COUNT_LIMIT" for o in data["omissions"])
    (tmp_path/"directory").mkdir()
    listing=call(NativeListDirAdapter(workspace_root=tmp_path,policy=NativePathPolicy(tmp_path,read_scopes=(".",),write_scopes=())),"list_dir",path=".")
    assert listing.capture_complete is True and not json.loads(listing.payload)["partial"]


def test_trusted_host_private_paths_are_denied_even_when_filename_is_ordinary(tmp_path):
    from zonghe_runtime.runtime.native_paths import NativePathPolicy,NativeReadFileAdapter
    path=tmp_path/"ordinary.txt";path.write_text("SYNTHETIC_PRIVATE_PROFILE")
    policy=NativePathPolicy(tmp_path,read_scopes=(".",),write_scopes=(".",),host_private_paths=("ordinary.txt",))
    outcome=call(NativeReadFileAdapter(workspace_root=tmp_path,policy=policy),"read_file",path="ordinary.txt")
    assert outcome.failed and "PRIVATE_HOST_PATH" in outcome.payload
    assert "SYNTHETIC_PRIVATE_PROFILE" not in outcome.payload


def test_session_private_path_alias_resolves_to_extra_denial(tmp_path):
    if __import__("os").name!="nt":pytest.skip("Windows junction contract")
    from types import SimpleNamespace
    import subprocess
    from zonghe_runtime.runtime.session import RuntimeSession
    from zonghe_runtime.runtime.native_paths import NativeReadFileAdapter
    from zonghe_runtime.abi.authority import TaskAuthorityProjection,TaskAuthorityResult
    root=tmp_path/"workspace";root.mkdir();(root/"ordinary.txt").write_text("SYNTHETIC_PRIVATE")
    alias=tmp_path/"alias"
    assert subprocess.run(["cmd","/c","mklink","/J",str(alias),str(root)],capture_output=True).returncode==0
    session=RuntimeSession.__new__(RuntimeSession);session.workspace=root;session._opened=True;session._epoch=1;session.permission_profile=alias/"ordinary.txt"
    projection=TaskAuthorityProjection(spec_ref="task",spec_version=2,authority_revision="1",allowed_paths=(".",),must_not_modify=(),criteria=())
    session.core=SimpleNamespace(task_authority=lambda **_:TaskAuthorityResult(available=True,projection=projection))
    result=call(NativeReadFileAdapter(workspace_root=root,policy=session._current_native_path_policy),"read_file",path="ordinary.txt")
    assert result.failed and "PRIVATE_HOST_PATH" in result.payload
    assert "SYNTHETIC_PRIVATE" not in result.payload


def test_filtered_tree_omissions_do_not_disclose_unapproved_filename_metadata(tmp_path):
    from zonghe_runtime.runtime.native_paths import NativePathPolicy,NativeTreeAdapter
    (tmp_path/"answer.txt").write_text("visible")
    (tmp_path/"UNAPPROVED_PERSON_IDENTIFIER.txt").write_text("synthetic outside scope")
    policy=NativePathPolicy(tmp_path,read_scopes=("answer.txt",),write_scopes=("answer.txt",))
    output=call(NativeTreeAdapter(workspace_root=tmp_path,policy=policy),"list_tree",path=".")
    assert "UNAPPROVED_PERSON_IDENTIFIER" not in output.payload
    assert any(o["reason"]=="READ_SCOPE" for o in json.loads(output.payload)["omissions"])
