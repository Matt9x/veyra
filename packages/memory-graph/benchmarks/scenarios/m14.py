"""M14 — both candidates MATCH the same single-token query; the denser
(stronger) FTS match ranks FIRST. Spike-proven on the target SQLite build
(3.50.4): bm25 lower = better; repeated occurrences lower the value.

Assertions are ORDINAL only: strong precedes weak AND
fts_rank(strong) < fts_rank(weak). Absolute bm25 numbers are never asserted
nor frozen (they are masked in the expected JSON).
"""

import harness as H

PROV = {"source": "benchmark", "source_ref": "fixture:m14"}
NAME = "M14"


def build(mg, clock):
    mg.remember("pytest pytest pytest pytest is the configured test runner "
                "for this repository", "global", "file", "pyproject.toml",
                claim_id="mc_strong")
    mg.remember("pytest runs the tests", "global", "file", "notes.md",
                claim_id="mc_weak")


def exercise(mg):
    b = mg.retrieve("pytest", scope="global")
    ids = [r.claim.id for r in b.results]
    assert ids == ["mc_strong", "mc_weak"], f"ranking broken: {ids}"
    assert b.results[0].fts_rank < b.results[1].fts_rank, (
        "fts_rank direction violated: lower must be better "
        f"({b.results[0].fts_rank} !< {b.results[1].fts_rank})")
    return [
        H.retrieve_op(b, query="pytest", scope="global", at_time=b.at_time,
                      limit=10, include_inactive=False,
                      note="strong (repeated term) ranks first; ranks are "
                           "masked in frozen JSON, ordinal asserted live"),
    ]


METRICS = {"relevant": [[0, "mc_strong"], [0, "mc_weak"]],
           "excluded": [],
           "unresolved_conflicts": []}
