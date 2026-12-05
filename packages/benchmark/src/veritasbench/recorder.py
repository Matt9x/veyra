"""RunRecorder — persistence for one benchmark run.

Layout::

    <out_dir>/<run_id>/
        events.jsonl   append-only journal, one RunEvent per line
        result.json    written exactly once, at the end of the run

``events.jsonl`` is opened in append mode and never truncated or
rewritten. Re-opening a recorder for an existing run_id continues the
sequence numbering, so the *journal* can continue without losing event
order. This is journal-level durability only: full run resume (adapter,
environment, and fault-injector state) is NOT implemented in v0.1 —
see INTEGRATION-CONTRACT.md §7 for the audited crash-claim matrix.
"""

from __future__ import annotations

import json
import time
from pathlib import Path

from veritasbench.contracts import RunArtifact, RunEvent


class RecorderError(RuntimeError):
    pass


class RunRecorder:
    def __init__(self, out_dir: str | Path, run_id: str) -> None:
        self.out_dir = Path(out_dir)
        self.run_id = run_id
        self.run_dir = self.out_dir / run_id
        self.run_dir.mkdir(parents=True, exist_ok=True)
        self.events_path = self.run_dir / "events.jsonl"
        self.result_path = self.run_dir / "result.json"
        # Append-only: never truncate, never rewrite existing lines.
        self._fh = open(self.events_path, "a", encoding="utf-8", newline="\n")
        self._seq = self._last_seq()

    def _last_seq(self) -> int:
        last = 0
        with open(self.events_path, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    last = max(last, int(json.loads(line)["seq"]))
                except (json.JSONDecodeError, KeyError, ValueError):
                    continue  # tolerate a torn trailing line from a hard crash
        return last

    # -- journal -----------------------------------------------------------

    def record(self, event_type: str, payload: dict) -> RunEvent:
        self._seq += 1
        event = RunEvent(
            seq=self._seq,
            event_type=event_type,
            timestamp=time.time(),
            payload=payload,
        )
        self._fh.write(event.to_json_line() + "\n")
        self._fh.flush()
        return event

    # -- final artifact ------------------------------------------------------

    def write_result(self, artifact: RunArtifact) -> Path:
        if self.result_path.exists():
            raise RecorderError(f"result.json already written for run {self.run_id!r}")
        self.result_path.write_text(
            json.dumps(artifact.to_dict(), indent=2, sort_keys=True, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        return self.result_path

    def close(self) -> None:
        self._fh.close()

    def __enter__(self) -> "RunRecorder":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    # -- reading ---------------------------------------------------------------

    @staticmethod
    def read_events(path: str | Path) -> list[dict]:
        """Parse an events.jsonl into a list of dicts (order preserved)."""
        events = []
        with open(path, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    events.append(json.loads(line))
        return events
