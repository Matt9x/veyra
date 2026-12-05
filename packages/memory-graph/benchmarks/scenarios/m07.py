"""M07 — causal edge retrieval (explicit CAUSED_BY attachment)."""

import harness as H
from veritas_memory_graph.contracts import RelationKind

PROV = {"source": "benchmark", "source_ref": "fixture:m07"}
NAME = "M07"


def build(mg, clock):
    mg.remember("deploy failed due to missing environment variable",
                "project:p", "tool", "ci-run-123", claim_id="mc_effect")
    mg.remember("the pipeline did not define DATABASE_URL", "project:p",
                "tool", "ci-config", claim_id="mc_cause")
    mg.relate("mc_effect", RelationKind.CAUSED_BY, "mc_cause", provenance=PROV)


def exercise(mg):
    b = mg.retrieve("deploy failed", scope="project:p")
    return [
        H.retrieve_op(b, query="deploy failed", scope="project:p",
                      at_time=b.at_time, limit=10, include_inactive=False,
                      note="cause attached as causal context; cause is NOT a "
                           "primary lexical hit"),
    ]


METRICS = {"relevant": [[0, "mc_effect"]],
           "excluded": [],
           "unresolved_conflicts": []}
