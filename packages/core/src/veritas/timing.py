"""Canonical latency attribution -- one definition, both runtimes.

Every field is an **offset in seconds from the moment the runtime was invoked for
the task**, not a duration. A field that did not happen is `None`; it is never 0,
because "we did not measure it" and "it took no time" are different facts.

Canonical fields
----------------
    t_first_feedback_s   first model output the runtime could observe
    t_first_tool_call_s  first tool invocation dispatched
    t_first_edit_s       first successful mutating tool call
    t_verify_s           the verifier started
    t_runtime_ready_s    boot: from process invocation to ready-to-accept-the-task
                         (Pi only -- the native runner is in-process and has no
                         separate boot phase, so it reports None)
    tool_time_ms_total   summed duration of all tool calls

Total wall time is deliberately NOT duplicated here: it lives once at the record
top level as `wall_time_s`. Two fields for one quantity is how they drift apart.

Known asymmetry, stated rather than hidden
------------------------------------------
`t_first_feedback_s` has different granularity per runtime: the native runner
records a PROVIDER_RESPONSE event, so it observes the first response; the Pi
runtime can only observe a turn boundary, so its value is an upper bound. The
other four fields are produced identically and are directly comparable.

Origin choice
-------------
The canonical offsets are measured from **the moment the task is delivered to the
runtime**: for the native runner that is RUN_CREATED, for the Pi runtime it is the
prompt send. Both exclude their own process boot, which makes them symmetric.

This matters and was found the hard way: measuring Pi from the driver *spawn* put
node startup, SDK loading and session creation inside its offsets (Pi's first tool
call read 8.3 s against the native runner's 2.2 s), which conflates boot cost with
model latency. Boot is now reported separately as `t_runtime_ready_s` instead of
being smuggled into the other fields.

Total wall time (the record's `wall_time_s`) deliberately keeps the process-boot
inclusive origin, because that is what a user waits for.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime
from pathlib import Path

LATENCY_FIELDS: tuple[str, ...] = (
    "t_first_feedback_s",
    "t_first_tool_call_s",
    "t_first_edit_s",
    "t_verify_s",
    "t_runtime_ready_s",
    "tool_time_ms_total",
)

MUTATING_TOOLS = frozenset({"apply_patch"})


def _parse(value: str) -> datetime | None:
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None


def latency_from_native_events(db_path: Path) -> dict[str, float | None]:
    """Native runtime: everything comes from its timestamped event stream."""
    result: dict[str, float | None] = {field: None for field in LATENCY_FIELDS}
    if not Path(db_path).exists():
        return result
    connection = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        rows = list(
            connection.execute(
                "SELECT event_type, created_at, payload_json FROM events ORDER BY sequence"
            )
        )
    except sqlite3.Error:
        return result
    finally:
        connection.close()
    if not rows:
        return result

    origin = _parse(rows[0][1])
    if origin is None:
        return result

    total_tool_ms = 0
    for event_type, created_at, payload in rows:
        moment = _parse(created_at)
        if moment is None:
            continue
        offset = round((moment - origin).total_seconds(), 3)

        if event_type == "PROVIDER_RESPONSE" and result["t_first_feedback_s"] is None:
            result["t_first_feedback_s"] = offset
        elif event_type == "INVOCATION_STARTING" and result["t_first_tool_call_s"] is None:
            result["t_first_tool_call_s"] = offset
        elif event_type == "VERIFICATION" and result["t_verify_s"] is None:
            result["t_verify_s"] = offset
        elif event_type == "OBSERVATION":
            try:
                data = json.loads(payload)
            except (TypeError, ValueError):
                continue
            if isinstance(data, dict):
                duration = data.get("duration_ms")
                if isinstance(duration, int):
                    total_tool_ms += duration
                tool = str(data.get("tool_name") or data.get("tool") or "")
                status = str(data.get("status") or "")
                if (
                    (tool in MUTATING_TOOLS or "apply_patch" in tool)
                    and result["t_first_edit_s"] is None
                    and status.upper() not in {"FAILED", "DENIED"}
                ):
                    result["t_first_edit_s"] = offset
    result["tool_time_ms_total"] = total_tool_ms or None
    return result


def latency_from_gateway_log(
    log: list[dict],
    *,
    started: float,
    clock,
    first_feedback_s: float | None = None,
    verify_s: float | None = None,
    runtime_ready_s: float | None = None,
) -> dict[str, float | None]:
    """Pi runtime: tool timings from the gateway audit log, boundaries from the driver.

    `log` entries carry `t_ms` (stamped by ToolGateway.mark_origin). `clock` is the
    callable used to read the current monotonic time, injected so this stays
    testable.
    """
    result: dict[str, float | None] = {field: None for field in LATENCY_FIELDS}
    result["t_first_feedback_s"] = first_feedback_s
    result["t_verify_s"] = verify_s
    result["t_runtime_ready_s"] = runtime_ready_s

    total_tool_ms = 0
    for entry in log:
        # Duration is anchor-independent: a call that took 5 ms took 5 ms whether or
        # not the log knows where it sits on the task timeline. Offsets, however,
        # must never be invented for an unstamped record.
        duration = entry.get("duration_ms")
        if isinstance(duration, int):
            total_tool_ms += duration
        offset_ms = entry.get("t_ms")
        if not isinstance(offset_ms, int):
            continue
        if result["t_first_tool_call_s"] is None:
            result["t_first_tool_call_s"] = round(offset_ms / 1000.0, 3)
        tool = str(entry.get("tool_name") or "")
        status = str(entry.get("status") or "")
        if tool in MUTATING_TOOLS and result["t_first_edit_s"] is None and status.upper() == "SUCCEEDED":
            result["t_first_edit_s"] = round(offset_ms / 1000.0, 3)
    result["tool_time_ms_total"] = total_tool_ms or None
    return result


def summarise(values: list[float | None]) -> dict[str, float | int] | None:
    """Mean/median/p90 plus **the count they were computed over**.

    Reporting a mean without its n is how two numbers that are not comparable get
    placed side by side -- the same defect as the token convention (D-15).
    """
    present = sorted(value for value in values if isinstance(value, (int, float)))
    if not present:
        return None
    index = min(len(present) - 1, int(round(0.9 * (len(present) - 1))))
    return {
        "n": len(present),
        "mean": round(sum(present) / len(present), 2),
        "median": round(present[len(present) // 2], 2),
        "p90": round(present[index], 2),
        "min": round(present[0], 2),
        "max": round(present[-1], 2),
    }
