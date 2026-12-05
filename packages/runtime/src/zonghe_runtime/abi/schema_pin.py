"""The Runtime's **read-only** pin of Core's published wire contract.

C2 §8/§11: Core is canonical for the boundary; the Runtime stores what Core published and fails
closed on drift. This module is the only reader of that stored artifact.

**What this module never does.** It never regenerates, never shells out, never consults Core, never
falls back to an older schema, and never "best-effort" reconciles a mismatch. A pin that can heal
itself is not a pin: it is a way of not noticing that the contract moved. If the artifact is missing
or unreadable, that is a failure at import of *this* module's consumer, not a silent default.

**The failure direction that matters.** `check_export` is called by the client *before* the first
semantic hypercall. A mismatch raises `SchemaPinMismatch`, which carries what differed, so an
operator can see whether the Runtime or Core moved. It never returns "close enough", and a protocol
refusal is never converted into a degraded success.
"""

from __future__ import annotations

import hashlib
import json
import pathlib
from typing import Any

ARTIFACT = pathlib.Path(__file__).resolve().parent / "core_schema.json"
ARTIFACT_SCHEMA = "zonghe.core_schema_pin/v1"

#: The protocol this pin speaks. Checked against the artifact so a stale file cannot silently
#: pretend to be current.
#:
#: **R9 C2-R0: `ZR-ABI/0.3`; R9 C2-R2B: `ZR-ABI/0.4`.** ABI/0.2 had six hypercalls; ABI/0.3 has
#: five, because `record_event` admitted a Guest frame naming any Core `EventKind` with no allow-list
#: anywhere in either repository and a forged `CRITERION_ACCEPTED` permanently wedged authority
#: derivation for a whole task (`ABI_0_2_RECORD_EVENT_AUTHORITY_INJECTION_FINDING`, Core
#: `docs/r9/R9-C2R0-ABI-0.2-RECORD-EVENT-AUTHORITY-FINDING.md`). ABI/0.4 = ABI/0.3's five plus ONE
#: new effect-settlement operation, `settle_effect`, dispatched onto Core's extracted settlement
#: seam; ABI/0.2 and ABI/0.3 are preserved as evidence and are **not** compatibility modes:
#: `check_export` fails closed on them, deliberately.
PINNED_PROTOCOL = "ZR-ABI/0.4"
#: The signed operation set of that protocol. Six, and asserted exactly — the digest already covers
#: the published bytes, but a set comparison is what produces a *readable* diagnosis when an
#: operation appears or disappears rather than a bare digest mismatch. `record_event` has no member
#: and must never grow one.
PINNED_SIGNED_OPERATIONS: tuple[str, ...] = (
    "open_run",
    "view",
    "authorize_action",
    "settle_effect",
    "propose_finish",
    "lease",
)


class SchemaPinMismatch(RuntimeError):
    """The stored pin and the observed Core publication disagree. **Fail closed.**

    `differences` names every field that moved, so this reads as a diagnosis rather than as a
    thrown-away string. The class is deliberately not a subclass of any "retryable" failure: a
    drifted contract is not a transient condition, and retrying it is how a mismatch becomes a
    quiet compatibility mode.
    """

    def __init__(self, differences: dict[str, tuple[Any, Any]]) -> None:
        self.differences = differences
        described = "; ".join(
            f"{field}: pinned {pinned!r} vs observed {observed!r}"
            for field, (pinned, observed) in sorted(differences.items())
        )
        super().__init__(f"Core schema pin does not match the peer's publication — {described}")


def _load() -> dict[str, Any]:
    if not ARTIFACT.is_file():
        raise SchemaPinMismatch({"artifact": ("present", "missing")})
    try:
        artifact = json.loads(ARTIFACT.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise SchemaPinMismatch({"artifact": ("valid JSON", f"unparseable: {exc}")}) from exc
    if artifact.get("artifact_schema") != ARTIFACT_SCHEMA:
        raise SchemaPinMismatch(
            {"artifact_schema": (ARTIFACT_SCHEMA, artifact.get("artifact_schema"))}
        )
    export = artifact.get("export")
    if not isinstance(export, dict) or "schema_digest" not in export:
        raise SchemaPinMismatch({"export": ("a Core export document", "absent or malformed")})
    return artifact


#: Read once, at import. Everything below is derived from these bytes.
_ARTIFACT = _load()
_EXPORT: dict[str, Any] = _ARTIFACT["export"]
_GENERATION: dict[str, Any] = _ARTIFACT["generation"]

PINNED_SCHEMA_DIGEST: str = str(_EXPORT["schema_digest"])
PINNED_PROTOCOL_VERSION: str = str(_EXPORT["protocol"])
PINNED_OPERATIONS: tuple[str, ...] = tuple(sorted(_EXPORT["operations"]))
PINNED_VIEW_NAMES: tuple[str, ...] = tuple(_EXPORT["view_names"])
PINNED_MAX_FRAME_BYTES: int = int(_EXPORT["max_frame_bytes"])
PINNED_REFUSAL_REASONS: tuple[str, ...] = tuple(_EXPORT["refusal_reasons"])
PINNED_CORE_HEAD: str = str(_GENERATION["core_head"])
PINNED_CORE_EXPORT_SHA256: str = str(_GENERATION["core_export_sha256"])
PINNED_CORE_REPOSITORY: str = str(_GENERATION["core_repository"])


def verify_pinned_bytes() -> None:
    """The stored export must be self-consistent: its digest must cover its own document.

    Checked every time, not once at generation, because the artifact is a committed file that a
    later edit can corrupt in one character while leaving it readable JSON.
    """
    body = {key: value for key, value in _EXPORT.items() if key != "schema_digest"}
    recomputed = hashlib.sha256(
        json.dumps(body, sort_keys=True, ensure_ascii=False).encode("utf-8")
    ).hexdigest()[:16]
    if recomputed != PINNED_SCHEMA_DIGEST:
        raise SchemaPinMismatch({"schema_digest": (PINNED_SCHEMA_DIGEST, recomputed)})
    if PINNED_PROTOCOL_VERSION != PINNED_PROTOCOL:
        raise SchemaPinMismatch({"protocol": (PINNED_PROTOCOL, PINNED_PROTOCOL_VERSION)})
    if list(PINNED_OPERATIONS) != sorted(PINNED_SIGNED_OPERATIONS):
        raise SchemaPinMismatch({
            "operations": (sorted(PINNED_SIGNED_OPERATIONS), list(PINNED_OPERATIONS)),
        })


def check_export(observed: dict[str, Any]) -> None:
    """Compare a peer's live publication against the pin. Raises `SchemaPinMismatch` on any drift.

    Compared deliberately: the digest (the contract's identity), the protocol, the operation set and
    the view-name set. The *order* of a set is not compared, since a re-ordered but identical
    publication is the same contract; the digest already pins the exact bytes Core published, so a
    cosmetic reordering that changes those bytes *will* trip the digest — which is the point.
    """
    verify_pinned_bytes()
    differences: dict[str, tuple[Any, Any]] = {}
    if observed.get("schema_digest") != PINNED_SCHEMA_DIGEST:
        differences["schema_digest"] = (PINNED_SCHEMA_DIGEST, observed.get("schema_digest"))
    if observed.get("protocol") != PINNED_PROTOCOL_VERSION:
        differences["protocol"] = (PINNED_PROTOCOL_VERSION, observed.get("protocol"))
    if sorted(observed.get("operations", {})) != list(PINNED_OPERATIONS):
        differences["operations"] = (list(PINNED_OPERATIONS), sorted(observed.get("operations", {})))
    if list(observed.get("view_names", [])) != list(PINNED_VIEW_NAMES):
        differences["view_names"] = (list(PINNED_VIEW_NAMES), list(observed.get("view_names", [])))
    if int(observed.get("max_frame_bytes", -1)) != PINNED_MAX_FRAME_BYTES:
        differences["max_frame_bytes"] = (
            PINNED_MAX_FRAME_BYTES, observed.get("max_frame_bytes"),
        )
    if differences:
        raise SchemaPinMismatch(differences)


__all__ = [
    "ARTIFACT",
    "PINNED_CORE_EXPORT_SHA256",
    "PINNED_CORE_HEAD",
    "PINNED_CORE_REPOSITORY",
    "PINNED_MAX_FRAME_BYTES",
    "PINNED_OPERATIONS",
    "PINNED_PROTOCOL",
    "PINNED_REFUSAL_REASONS",
    "PINNED_SCHEMA_DIGEST",
    "PINNED_SIGNED_OPERATIONS",
    "PINNED_VIEW_NAMES",
    "SchemaPinMismatch",
    "check_export",
    "verify_pinned_bytes",
]
