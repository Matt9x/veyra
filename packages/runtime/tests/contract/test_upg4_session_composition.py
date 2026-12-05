from pathlib import Path
from unittest.mock import patch
from zonghe_runtime.runtime.session import RuntimeSession


def construct(tmp_path, **kwargs):
    workspace=tmp_path / "workspace"; workspace.mkdir(exist_ok=True)
    with patch("zonghe_runtime.runtime.session.build_production_core_client", return_value=object()):
        return RuntimeSession(core_root=tmp_path / "core", workspace=workspace, meta_root=tmp_path / "meta", run_home=tmp_path / "state", **kwargs)


def test_production_session_has_bounded_context_instructions_and_disk_artifacts(tmp_path):
    session=construct(tmp_path)
    assert session.context_budget.bounded
    assert session.instruction_roots == (str(session.workspace),)
    ptr=session.artifacts.store(artifact_id="inv/stdout", stream="stdout", content="full output")
    assert ptr is not None
    assert list((session.run_home / "artifacts").glob("*.txt"))


def test_execute_loop_receives_the_production_composition(tmp_path):
    from types import SimpleNamespace
    from unittest.mock import Mock
    session=construct(tmp_path)
    session._opened=True
    session._log=object()
    session._recovery=SimpleNamespace(status=SimpleNamespace(may_continue=True),task_authority_snapshot={})
    session._require_owner_thread=lambda:None
    session._heartbeat_writer=lambda:True
    session._snapshot_run=lambda result,elapsed_ms:SimpleNamespace()
    session._spec_ref="spec"
    with patch("zonghe_runtime.runtime.session.RuntimeLoop") as factory:
        factory.return_value.run_opened.return_value=SimpleNamespace()
        session.execute_loop()
        args=factory.call_args.kwargs
        assert args["context_budget"].bounded
        assert args["instruction_roots"]==(str(session.workspace),)
        assert args["artifacts"] is session.artifacts
        assert args["control_state"]()=="running"
