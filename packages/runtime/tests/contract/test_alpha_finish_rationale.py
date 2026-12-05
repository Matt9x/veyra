"""A replayed finish rationale retains its actual, budget-bound model source."""
import json
import pytest

from test_upg2_native_model_v2 import make_session, reply, Transport, PROTOCOLS
import test_upg2_native_model_v2 as fixtures


@pytest.mark.parametrize("protocol", PROTOCOLS)
def test_finish_rationale_survives_crash_after_durable_batch_cursor(tmp_path, monkeypatch, protocol):
    rationale = "Actual fixture model rationale for the human to inspect."
    transport = Transport([reply(protocol, text="", calls=(("propose_finish", dict(rationale=rationale)),))])
    original_files = fixtures.native_files
    def files_with_artifacts(root):
        workspace, host_path, profile = original_files(root)
        host = json.loads(host_path.read_text(encoding="utf-8"))
        (root / "state/artifacts").mkdir(parents=True, exist_ok=True)
        host["artifact_root"] = str(root / "state/artifacts")
        host["draft"]["success_conditions"] = [dict(value=dict(criterion_id="HUMAN-REVIEW",
            description="Inspect the actual output", evidence_method="human_review"),
            origin="trusted_template", source_text="explicit synthetic human-review fixture")]
        host_path.write_text(json.dumps(host), encoding="utf-8")
        return workspace, host_path, profile
    monkeypatch.setattr(fixtures, "native_files", files_with_artifacts)
    session = make_session(tmp_path, protocol, transport)
    try:
        session.open(spec_ref="T-NATIVE-SESSION", idempotency_key="finish-rationale-crash")
        append = session.log.append
        crashed = []
        def interrupt(**kwargs):
            linked = append(**kwargs)
            try: event = json.loads(kwargs.get("detail", ""))
            except ValueError: event = {}
            if not crashed and event.get("event") == "MODEL_V2_CURSOR":
                crashed.append(True)
                raise RuntimeError("durable finish cursor interruption")
            return linked
        monkeypatch.setattr(session.log, "append", interrupt)
        with pytest.raises(RuntimeError, match="finish cursor interruption"):
            session.execute_loop()
        result = session.execute_loop()
        assert result.public_text == rationale
        assert result.response_artifact_id and len(transport.requests) == 1
        assert session.core.budget_view()["occupied"]["requests"] == 1
        events = [json.loads(e.entry.detail) for e in session.log.entries
                  if '"event": "PUBLIC_RESPONSE"' in e.entry.detail]
        assert events[-1]["public_text"] == rationale and events[-1]["source_registered"] is True
        assert events[-1]["model_reservation_id"]
    finally:
        session.close()
