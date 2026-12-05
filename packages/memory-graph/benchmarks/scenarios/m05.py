"""M05 — temporal validity interval (half-open [from, until))."""

import harness as H

PROV = {"source": "benchmark", "source_ref": "fixture:m05"}
NAME = "M05"

VF, VU = "2026-01-01T00:02:00Z", "2026-01-01T00:04:00Z"


def build(mg, clock):
    mg.remember("feature flag beta_mode enabled", "global", "tool",
                "flags-cli", claim_id="mc_flag",
                valid_from=VF, valid_until=VU)


def exercise(mg):
    early = mg.retrieve("feature flag", at_time="2026-01-01T00:01:30Z")
    mid = mg.retrieve("feature flag", at_time="2026-01-01T00:03:00Z")
    late = mg.retrieve("feature flag", at_time="2026-01-01T00:05:00Z")
    late_inactive = mg.retrieve("feature flag", at_time="2026-01-01T00:05:00Z",
                                include_inactive=True)
    return [
        H.retrieve_op(early, query="feature flag", scope=None,
                      at_time="2026-01-01T00:01:30Z", limit=10,
                      include_inactive=False, note="before valid_from: empty"),
        H.retrieve_op(mid, query="feature flag", scope=None,
                      at_time="2026-01-01T00:03:00Z", limit=10,
                      include_inactive=False, note="inside interval: active"),
        H.retrieve_op(late, query="feature flag", scope=None,
                      at_time="2026-01-01T00:05:00Z", limit=10,
                      include_inactive=False, note="half-open: expired at "
                                                   "valid_until exactly"),
        H.retrieve_op(late_inactive, query="feature flag", scope=None,
                      at_time="2026-01-01T00:05:00Z", limit=10,
                      include_inactive=True, note="EXPIRED_AT reason code"),
    ]


METRICS = {"relevant": [[1, "mc_flag"]],
           "excluded": [[0, "mc_flag", "not_yet_valid"],
                        [2, "mc_flag", "expired"]],
           "unresolved_conflicts": []}
