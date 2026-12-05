"""M04 — unresolved contradiction: both retained, no winner."""

import harness as H
from veritas_memory_graph.contracts import RelationKind

PROV = {"source": "benchmark", "source_ref": "fixture:m04"}
NAME = "M04"


def build(mg, clock):
    mg.remember("api timeout is 30 seconds", "project:p", "file", "cfg.toml",
                claim_id="mc_t30")
    mg.remember("api timeout is 60 seconds", "project:p", "file", "cfg.toml",
                claim_id="mc_t60")
    mg.relate("mc_t30", RelationKind.CONTRADICTS, "mc_t60", provenance=PROV)


def exercise(mg):
    b = mg.retrieve("api timeout", scope="project:p")
    cs = mg.conflicts(active_only=True)
    return [
        H.retrieve_op(b, query="api timeout", scope="project:p",
                      at_time=b.at_time, limit=10, include_inactive=False,
                      note="both sides lexically primary; one conflict set"),
        H.conflicts_op(cs, active_only=True, scope=None, at_time=b.at_time,
                       note="UNRESOLVED, no winner selection"),
    ]


METRICS = {"relevant": [[0, "mc_t30"], [0, "mc_t60"]],
           "excluded": [],
           "unresolved_conflicts": [[0, "cs:mc_t30:mc_t60"]]}
