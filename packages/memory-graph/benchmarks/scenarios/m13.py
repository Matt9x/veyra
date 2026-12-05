"""M13 — zero lexical hit: empty bundle despite visible-scope claims.

Scope alone must never create a candidate (Final Closure item 1 / G13).
Independent conflict discovery stays available through conflicts().
"""

import harness as H
from veritas_memory_graph.contracts import RelationKind

PROV = {"source": "benchmark", "source_ref": "fixture:m13"}
NAME = "M13"


def build(mg, clock):
    mg.remember("alpha build uses cmake", "project:alpha", "file",
                "CMakeLists.txt", claim_id="mc_v1")
    mg.remember("alpha tests run nightly", "project:alpha", "file", "ci.md",
                claim_id="mc_v2")
    mg.remember("alpha timeout is 30", "project:alpha", "file", "cfg.toml",
                claim_id="mc_c1")
    mg.remember("alpha timeout is 60", "project:alpha", "file", "cfg.toml",
                claim_id="mc_c2")
    mg.relate("mc_c1", RelationKind.CONTRADICTS, "mc_c2", provenance=PROV)


def exercise(mg):
    empty = mg.retrieve("zzzunmatchable", scope="project:alpha")
    cs = mg.conflicts(active_only=True, scope="project:alpha")
    return [
        H.retrieve_op(empty, query="zzzunmatchable", scope="project:alpha",
                      at_time=empty.at_time, limit=10, include_inactive=False,
                      note="zero FTS hits -> zero results, zero conflicts"),
        H.conflicts_op(cs, active_only=True, scope="project:alpha",
                       at_time=empty.at_time,
                       note="independent conflict discovery unaffected"),
    ]


METRICS = {"relevant": [],
           "excluded": [[0, "mc_v1", "lexical_zero"],
                        [0, "mc_v2", "lexical_zero"],
                        [0, "mc_c1", "lexical_zero"],
                        [0, "mc_c2", "lexical_zero"]],
           "unresolved_conflicts": []}
