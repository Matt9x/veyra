"""M11 — contradiction cycle yields exactly three PAIRWISE ConflictSets."""

import harness as H
from veritas_memory_graph.contracts import RelationKind

PROV = {"source": "benchmark", "source_ref": "fixture:m11"}
NAME = "M11"


def build(mg, clock):
    mg.remember("theta cycle claim", "global", "user", "u1", claim_id="mc_x")
    mg.remember("iota rival claim", "global", "user", "u2", claim_id="mc_y")
    mg.remember("kappa third claim", "global", "user", "u3", claim_id="mc_z")
    mg.relate("mc_x", RelationKind.CONTRADICTS, "mc_y", provenance=PROV)
    mg.relate("mc_y", RelationKind.CONTRADICTS, "mc_z", provenance=PROV)
    mg.relate("mc_z", RelationKind.CONTRADICTS, "mc_x", provenance=PROV)


def exercise(mg):
    all_sets = mg.conflicts(active_only=True)
    b = mg.retrieve("theta", scope="global")
    return [
        H.conflicts_op(all_sets, active_only=True, scope=None, at_time=b.at_time,
                       note="three pairwise sets; components NOT merged"),
        H.retrieve_op(b, query="theta", scope="global", at_time=b.at_time,
                      limit=10, include_inactive=False,
                      note="querying one member surfaces both rivals"),
    ]


METRICS = {"relevant": [[1, "mc_x"]],
           "excluded": [],
           "unresolved_conflicts": [[1, "cs:mc_x:mc_y"], [1, "cs:mc_x:mc_z"]]}
