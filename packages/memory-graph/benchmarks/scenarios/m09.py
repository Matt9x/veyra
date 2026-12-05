"""M09 — contradictory claims: NEWER must NOT automatically win."""

import harness as H
from veritas_memory_graph.contracts import RelationKind

PROV = {"source": "benchmark", "source_ref": "fixture:m09"}
NAME = "M09"


def build(mg, clock):
    mg.remember("maximum retry count is three", "global", "file", "cfg-v1",
                claim_id="mc_old")
    mg.remember("maximum retry count is five", "global", "file", "cfg-v2",
                claim_id="mc_new")  # newer by created_at, NO supersession
    mg.relate("mc_old", RelationKind.CONTRADICTS, "mc_new", provenance=PROV)


def exercise(mg):
    b = mg.retrieve("maximum retry count", scope="global")
    cs = mg.conflicts(active_only=True)
    return [
        H.retrieve_op(b, query="maximum retry count", scope="global",
                      at_time=b.at_time, limit=10, include_inactive=False,
                      note="both ACTIVE despite recency difference; older "
                           "claim untouched"),
        H.conflicts_op(cs, active_only=True, scope=None, at_time=b.at_time,
                       note="recency is evidence, not authority"),
    ]


METRICS = {"relevant": [[0, "mc_old"], [0, "mc_new"]],
           "excluded": [],
           "unresolved_conflicts": [[0, "cs:mc_new:mc_old"]]}
