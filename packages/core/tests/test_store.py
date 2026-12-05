import json
import tempfile
import unittest
from pathlib import Path

from veritas.contracts import ActorDecision, ExecutionPlan, Observation, ObservationStatus, ProviderResponse
from veritas.state import RunState
from veritas.store import StateStore


class StateStoreTests(unittest.TestCase):
    def test_state_and_observation_survive_reopen_and_export(self):
        with tempfile.TemporaryDirectory() as directory:
            db = Path(directory) / "state.sqlite3"
            state = RunState(run_id="run-1", task_id="task-1")
            store = StateStore(db)
            store.create_run(state, manifest={"provider": "fixture", "model": "fixture"})
            plan = ExecutionPlan(invocation_id="inv-1", tool="read_file", args={"path": "README.md"})
            store.record_starting(state.run_id, plan)
            observation = Observation(
                invocation_id="inv-1",
                tool="read_file",
                status=ObservationStatus.SUCCEEDED,
                data={"text": "1: hello"},
            )
            store.record_observation(state.run_id, observation)
            store.record_provider_response(
                state.run_id,
                ProviderResponse(decision=ActorDecision(kind="request_input", question="clarify"), request_id="req-1", usage={"input_tokens": 2}),
            )
            state.start()
            store.save_state(state)
            export = Path(directory) / "events.jsonl"
            store.export_jsonl(state.run_id, export)
            store.close()

            reopened = StateStore(db)
            loaded = reopened.load_state(state.run_id)
            events = [json.loads(line) for line in export.read_text(encoding="utf-8").splitlines()]
            self.assertEqual(loaded.phase, state.phase)
            self.assertEqual(loaded.tool_calls, 0)
            self.assertEqual([event["event_type"] for event in events], ["RUN_CREATED", "INVOCATION_STARTING", "OBSERVATION", "PROVIDER_RESPONSE", "STATE"])
            self.assertEqual(events[0]["payload"]["manifest"]["provider"], "fixture")
            reopened.close()


if __name__ == "__main__":
    unittest.main()
