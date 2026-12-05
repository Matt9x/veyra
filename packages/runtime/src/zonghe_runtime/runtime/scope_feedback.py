"""WP05 (OPT08/OPT09): structured feedback for PROVEN not-started refusals.

The Runtime half of the WP05 contract. The Core-side adjudication
(``veritas.scope_feedback`` upstream -- restated here as the payload shape,
never re-decided) says: a refusal that happened BEFORE any side effect is a
REFUSED_NOT_STARTED result, and the model may be told so -- once, typed, with
a hint projected only from the CURRENT authority -- so it can propose a new,
in-scope action instead of the run dying on the first out-of-scope probe.

What this module guarantees:

- **not_started=True is only ever produced for a dispatch the Broker itself
  marked ``refused_before_start``.** The loop does not re-derive it.
- **The payload is a tool RESULT, not a success.** status=REFUSED rides in
  the payload; the model reads it as data.
- **The hint is narrow.** Only the TaskAuthoritySnapshot's allowed paths and
  must-not-modify set. No existence claim about the refused resource.
- **One feedback per call.** The loop keys it by (turn_id, call_id) exactly
  like the argument-schema feedback, so a resume cannot duplicate it.
"""

from __future__ import annotations

import json
from typing import Any


def refusal_feedback_payload(
    *,
    refusal_reason: str,
    allowed_paths: tuple[str, ...] = (),
    must_not_modify: tuple[str, ...] = (),
) -> dict[str, Any]:
    """The typed tool-result payload for one not-started refusal."""
    return {
        "status": "REFUSED",
        "not_started": True,
        "reason": str(refusal_reason),
        "scope_hint": {
            "allowed_paths": sorted(set(allowed_paths)),
            "must_not_modify": sorted(set(must_not_modify)),
            "note": "propose an action inside allowed_paths; the refused resource's existence is not reported",
        },
    }


def format_refusal_feedback(payload: dict[str, Any]) -> str:
    return json.dumps(payload, sort_keys=True, ensure_ascii=False)
