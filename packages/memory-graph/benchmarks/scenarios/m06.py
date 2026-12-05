"""M06 — expired memory excluded from active retrieval."""

import harness as H

PROV = {"source": "benchmark", "source_ref": "fixture:m06"}
NAME = "M06"


def build(mg, clock):
    mg.remember("stale cache server is redis-1", "project:p", "file",
                "infra.md", claim_id="mc_exp")
    mg.expire("mc_exp", "2026-01-01T00:03:00Z",
              provenance={"source": "tool", "source_ref": "infra-audit"})


def exercise(mg):
    active = mg.retrieve("stale cache server", scope="project:p",
                         at_time="2026-01-01T00:05:00Z")
    inactive = mg.retrieve("stale cache server", scope="project:p",
                           at_time="2026-01-01T00:05:00Z", include_inactive=True)
    return [
        H.retrieve_op(active, query="stale cache server", scope="project:p",
                      at_time="2026-01-01T00:05:00Z", limit=10,
                      include_inactive=False, note="expired: excluded"),
        H.retrieve_op(inactive, query="stale cache server", scope="project:p",
                      at_time="2026-01-01T00:05:00Z", limit=10,
                      include_inactive=True, note="visible with EXPIRED_AT"),
    ]


METRICS = {"relevant": [],
           "excluded": [[0, "mc_exp", "expired"]],
           "unresolved_conflicts": []}
