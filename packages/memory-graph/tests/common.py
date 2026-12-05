"""Shared test helpers: deterministic stepped clock + graph factory."""

import datetime as dt


class FakeClock:
    """Deterministic clock: advances `step` seconds per call."""

    def __init__(self, base: str = "2026-01-01T00:00:00Z", step: int = 60):
        self.t = dt.datetime.strptime(base, "%Y-%m-%dT%H:%M:%SZ")
        self.step = dt.timedelta(seconds=step)

    def __call__(self) -> str:
        self.t += self.step
        return self.t.strftime("%Y-%m-%dT%H:%M:%SZ")


def make_graph(path=":memory:", base="2026-01-01T00:00:00Z", step=60):
    from veritas_memory_graph import MemoryGraph
    return MemoryGraph(path, clock=FakeClock(base=base, step=step))
