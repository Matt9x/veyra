"""MC4 non-interference -- telemetry failure must never change an observed outcome.

Permanent rule: TELEMETRY FAILURE != MODEL FAILURE.

A successful model/cache operation stays successful if telemetry recording fails. A cache corruption
result stays corruption; telemetry may not downgrade it to MISS. This module provides the safe emission
path used by the composition harness so the isolation is a property of the code, not a promise.
"""

from __future__ import annotations

from dataclasses import dataclass

__all__ = ["TelemetryGuard", "TelemetryWriteStatus"]


class TelemetryWriteStatus:
    """Outcome of a telemetry emission attempt. Never an MC2/MC3 outcome vocabulary."""

    RECORDED = "RECORDED"
    TELEMETRY_WRITE_FAILED = "TELEMETRY_WRITE_FAILED"
    TELEMETRY_CONFLICT = "TELEMETRY_CONFLICT"


@dataclass
class TelemetryGuard:
    """Wraps a collector so every emission failure is CONTAINED.

    The wrapped operation result is returned unchanged on every path. Failures are recorded OUTSIDE the
    result path as a write status, so observability can never turn success into failure, nor turn
    corruption into a miss.
    """

    collector: object
    write_statuses: list = None

    def __post_init__(self):
        if self.write_statuses is None:
            self.write_statuses = []

    def emit(self, event):
        """Emit one event, containing any failure. Returns a TelemetryWriteStatus constant."""
        try:
            self.collector.ingest(event)
        except Exception as exc:
            from .aggregator import TelemetryConflictError

            status = (
                TelemetryWriteStatus.TELEMETRY_CONFLICT
                if isinstance(exc, TelemetryConflictError)
                else TelemetryWriteStatus.TELEMETRY_WRITE_FAILED
            )
            self.write_statuses.append(status)
            return status
        self.write_statuses.append(TelemetryWriteStatus.RECORDED)
        return TelemetryWriteStatus.RECORDED

    def observe(self, thunk):
        """Run an operation, returning its result UNCHANGED regardless of telemetry health.

        This is the shape that makes "telemetry cannot alter the outcome it observes" structural: the
        result is produced first and returned as-is; emission happens outside the result path.
        """
        result = thunk()
        return result
