"""M01 — simple active recall."""

import harness as H

PROV = {"source": "benchmark", "source_ref": "fixture:m01"}
NAME = "M01"


def build(mg, clock):
    mg.remember("the deploy script lives in scripts/deploy.py", "project:alpha",
                "file", "README.md", claim_id="mc_task",
                observed_at="2026-01-01T00:00:30Z")


def exercise(mg):
    b = mg.retrieve("deploy script", scope="project:alpha")
    return [H.retrieve_op(b, query="deploy script", scope="project:alpha",
                          at_time=b.at_time, limit=10, include_inactive=False,
                          note="simple active recall")]


METRICS = {"relevant": [[0, "mc_task"]], "excluded": [],
           "unresolved_conflicts": []}
