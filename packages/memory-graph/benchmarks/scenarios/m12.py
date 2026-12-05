"""M12 — scope edge case: siblings isolated, ancestors visible, exact first."""

import harness as H

PROV = {"source": "benchmark", "source_ref": "fixture:m12"}
NAME = "M12"


def build(mg, clock):
    mg.remember("alpha uses sqlite storage", "project:alpha", "file",
                "alpha/db.md", claim_id="mc_p")
    mg.remember("beta uses postgres storage", "project:beta", "file",
                "beta/db.md", claim_id="mc_q")
    mg.remember("every project uses git", "global", "user", "handbook",
                claim_id="mc_g")


def exercise(mg):
    b = mg.retrieve("uses", scope="project:alpha")
    return [
        H.retrieve_op(b, query="uses", scope="project:alpha",
                      at_time=b.at_time, limit=10, include_inactive=False,
                      note="exact match ranks before global ancestor; sibling "
                           "project:beta invisible"),
    ]


METRICS = {"relevant": [[0, "mc_p"], [0, "mc_g"]],
           "excluded": [[0, "mc_q", "out_of_scope"]],
           "unresolved_conflicts": []}
