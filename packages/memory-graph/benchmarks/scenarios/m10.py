"""M10 — retrieving one side of an unresolved contradiction surfaces the rival."""

import harness as H
from veritas_memory_graph.contracts import RelationKind

PROV = {"source": "benchmark", "source_ref": "fixture:m10"}
NAME = "M10"


def build(mg, clock):
    mg.remember("the project uses pytest framework", "project:p", "file",
                "pyproject.toml", claim_id="mc_pytest")
    mg.remember("the project uses unittest framework", "project:p", "file",
                "legacy notes", claim_id="mc_unittest")
    mg.relate("mc_pytest", RelationKind.CONTRADICTS, "mc_unittest",
              provenance=PROV)


def exercise(mg):
    b = mg.retrieve("pytest", scope="project:p")
    rival_explanation = mg.explain(b.results[1])
    conflict_explanation = mg.explain(b.conflict_sets[0])
    return [
        H.retrieve_op(b, query="pytest", scope="project:p", at_time=b.at_time,
                      limit=10, include_inactive=False,
                      note="lexical rank cannot suppress the competing side"),
        H.explain_op(rival_explanation, target="retrieval_result",
                     note="prose is derived; codes are authoritative"),
        H.explain_op(conflict_explanation, target="conflict_set"),
    ]


METRICS = {"relevant": [[0, "mc_pytest"]],
           "excluded": [],
           "unresolved_conflicts": [[0, "cs:mc_pytest:mc_unittest"]]}
