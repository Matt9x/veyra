"""M03 — complementary claims in different scopes coexist."""

import harness as H

PROV = {"source": "benchmark", "source_ref": "fixture:m03"}
NAME = "M03"


def build(mg, clock):
    mg.remember("alpha test runner is pytest", "project:alpha", "file",
                "alpha/pyproject.toml", claim_id="mc_alpha")
    mg.remember("beta test runner is unittest", "project:beta", "file",
                "beta/pyproject.toml", claim_id="mc_beta")
    mg.remember("the organisation language is python", "global", "user",
                "handbook", claim_id="mc_glob")


def exercise(mg):
    b_alpha = mg.retrieve("test runner", scope="project:alpha")
    b_beta = mg.retrieve("test runner", scope="project:beta")
    b_glob = mg.retrieve("organisation language", scope="project:alpha")
    return [
        H.retrieve_op(b_alpha, query="test runner", scope="project:alpha",
                      at_time=b_alpha.at_time, limit=10,
                      include_inactive=False, note="alpha scope"),
        H.retrieve_op(b_beta, query="test runner", scope="project:beta",
                      at_time=b_beta.at_time, limit=10,
                      include_inactive=False, note="beta scope: sibling claim "
                                                   "must not leak"),
        H.retrieve_op(b_glob, query="organisation language",
                      scope="project:alpha", at_time=b_glob.at_time, limit=10,
                      include_inactive=False, note="global ancestor visible"),
    ]


METRICS = {"relevant": [[0, "mc_alpha"], [1, "mc_beta"], [2, "mc_glob"]],
           "excluded": [[0, "mc_beta", "out_of_scope"],
                        [1, "mc_alpha", "out_of_scope"]],
           "unresolved_conflicts": []}
