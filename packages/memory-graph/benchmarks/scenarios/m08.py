"""M08 — derived-from provenance chain."""

import harness as H
from veritas_memory_graph.contracts import RelationKind

PROV = {"source": "benchmark", "source_ref": "fixture:m08"}
NAME = "M08"


def build(mg, clock):
    mg.remember("baseline runbook for deploys", "project:p", "file",
                "runbook-v1.md", claim_id="mc_a")
    mg.remember("runbook second edition with rollback steps", "project:p",
                "file", "runbook-v2.md", claim_id="mc_b")
    mg.remember("deployment runbook summary v3", "project:p", "agent",
                "summarizer-run-7", claim_id="mc_c")
    mg.relate("mc_b", RelationKind.DERIVED_FROM, "mc_a", provenance=PROV)
    mg.relate("mc_c", RelationKind.DERIVED_FROM, "mc_b", provenance=PROV)


def exercise(mg):
    chain = mg.provenance_chain("mc_c")
    b = mg.retrieve("deployment runbook", scope="project:p")
    return [
        H.provenance_chain_op(chain, claim_id="mc_c",
                              note="ordered lineage: self then sources"),
        H.retrieve_op(b, query="deployment runbook", scope="project:p",
                      at_time=b.at_time, limit=10, include_inactive=False,
                      note="1-hop source attached as context"),
    ]


METRICS = {"relevant": [[1, "mc_c"]],
           "excluded": [],
           "unresolved_conflicts": []}
