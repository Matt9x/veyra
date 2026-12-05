"""Replay capsule: enough to rebuild one request offline (PW-5.3).

A capsule is the minimum durable description of "what was sent, under which
transformations", so a later reader can rebuild the request and CHECK its
hash without a model, a network, or the original process.

What it carries (and deliberately does not):

- **versions**: the prompt version/hash and the compiler's contract version,
  so a rebuild under a different compiler is detectably different rather
  than silently "close enough".
- **message-order hash**: the ordered digest of the messages that were sent.
- **transformations**: the declared transformations applied before sending
  (compaction, in-history updates, agent-instruction injection), each with
  its own digest -- the lineage of how the request became what it was.
- **refs**: pointers to the durable artifacts the request cited. A rebuild
  with a missing ref FAILS LOUDLY; it never invents a substitute.
- **NO credentials, NO raw payload bodies.** A capsule is metadata: it can
  prove identity, never reproduce secret material.

Offline rebuild: ``rebuild_request_hash(capsule, messages)`` recomputes the
order hash from the messages the caller supplies and compares. A mismatch
means the caller is holding a different request, not that the capsule is
stale -- the caller decides which side to trust, and the capsule never
rewrites itself to match.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass

__all__ = [
    "CAPSULE_VERSION",
    "CapsuleMismatch",
    "CapsuleRefMissing",
    "ReplayCapsule",
    "build_capsule",
    "rebuild_request_hash",
]

CAPSULE_VERSION = "veritas.replay-capsule/v1"


class CapsuleMismatch(Exception):
    """The rebuilt request hash does not equal the capsule's."""


class CapsuleRefMissing(Exception):
    """A ref the capsule cites is not available to the rebuilder."""


@dataclass(frozen=True)
class ReplayCapsule:
    version: str
    prompt_version: str
    prompt_hash: str
    compiler_version: str
    message_order_hash: str
    transformations: tuple[dict, ...] = ()
    refs: tuple[str, ...] = ()

    def as_dict(self) -> dict:
        return {
            "version": self.version,
            "prompt_version": self.prompt_version,
            "prompt_hash": self.prompt_hash,
            "compiler_version": self.compiler_version,
            "message_order_hash": self.message_order_hash,
            "transformations": list(self.transformations),
            "refs": list(self.refs),
        }


def _order_hash(messages: list) -> str:
    """The ordered digest of the messages that were actually sent."""
    canonical = json.dumps(
        [json.dumps(message, sort_keys=True, ensure_ascii=False, separators=(",", ":")) for message in messages],
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def build_capsule(
    *,
    messages: list,
    prompt_version: str,
    prompt_hash: str,
    compiler_version: str,
    transformations: tuple[dict, ...] | list[dict] = (),
    refs: tuple[str, ...] | list[str] = (),
) -> ReplayCapsule:
    """Describe one sent request. Deterministic: same inputs, same capsule."""
    for name, value in (("prompt_version", prompt_version), ("prompt_hash", prompt_hash),
                        ("compiler_version", compiler_version)):
        if not isinstance(value, str) or not value:
            raise ValueError(f"{name} is required")
    normalized_transformations = tuple(
        json.loads(json.dumps(item, sort_keys=True, ensure_ascii=False)) for item in transformations
    )
    return ReplayCapsule(
        version=CAPSULE_VERSION,
        prompt_version=prompt_version,
        prompt_hash=prompt_hash,
        compiler_version=compiler_version,
        message_order_hash=_order_hash(list(messages)),
        transformations=normalized_transformations,
        refs=tuple(sorted(str(ref) for ref in refs)),
    )


def rebuild_request_hash(
    capsule: ReplayCapsule,
    messages: list,
    *,
    available_refs: set[str] | frozenset[str] | None = None,
) -> str:
    """Recompute the order hash offline and compare it to the capsule.

    ``available_refs`` (when supplied) is checked FIRST: a missing ref fails
    loudly with the ref named, because a rebuild that silently skipped a
    cited artifact would produce a hash for a DIFFERENT request. Returns the
    recomputed hash; raises ``CapsuleMismatch`` when it differs.
    """
    if available_refs is not None:
        missing = sorted(set(capsule.refs) - set(available_refs))
        if missing:
            raise CapsuleRefMissing(f"capsule cites unavailable refs: {missing}")
    recomputed = _order_hash(list(messages))
    if recomputed != capsule.message_order_hash:
        raise CapsuleMismatch(
            f"rebuilt request hash {recomputed[:16]}… != capsule {capsule.message_order_hash[:16]}…"
        )
    return recomputed
