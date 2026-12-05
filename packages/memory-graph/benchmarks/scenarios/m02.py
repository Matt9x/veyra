"""M02 — explicit correction + supersession (old excluded from active)."""

import harness as H

PROV = {"source": "benchmark", "source_ref": "fixture:m02"}
NAME = "M02"


def build(mg, clock):
    mg.remember("entry point is app.py", "project:alpha", "file", "repo:app.py",
                claim_id="mc_old")
    mg.supersede("mc_old",
                 {"content": "entry point was moved to main.py",
                  "scope": "project:alpha", "source": "tool",
                  "source_ref": "mv app.py main.py", "claim_id": "mc_new"},
                 provenance=PROV)


def exercise(mg):
    active = mg.retrieve("entry point", scope="project:alpha")
    inactive = mg.retrieve("entry point", scope="project:alpha",
                           include_inactive=True)
    lv = mg.lineage("mc_old")
    return [
        H.retrieve_op(active, query="entry point", scope="project:alpha",
                      at_time=active.at_time, limit=10, include_inactive=False,
                      note="superseded claim must not appear"),
        H.retrieve_op(inactive, query="entry point", scope="project:alpha",
                      at_time=inactive.at_time, limit=10, include_inactive=True,
                      note="include_inactive shows old with SUPERSEDED_BY"),
        H.lineage_op(lv, claim_id="mc_old", note="no event history; "
                                                "current-state + lineage"),
    ]


METRICS = {"relevant": [[0, "mc_new"]],
           "excluded": [[0, "mc_old", "superseded"]],
           "unresolved_conflicts": []}
