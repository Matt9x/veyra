"""The one canonical form for tool-call arguments, and the digest derived from it.

**Why this module exists.** Before DD1 the same canonicalisation was written twice —
`openai_compatible.args_digest_of` and `session._args_digest` — with a docstring in the second
conceding that *"the two must agree"* and a test asserting they did. Two implementations of one
canonical form is a drift hazard with a test as its only guard; DD1 adds a third consumer (the
tool adapters, which now execute the arguments), so the form is single-sourced here instead.

**The invariant DD1 introduces.** `args_digest` is no longer supplied *alongside* the arguments —
it is **derived from them**. `ToolCallArgs` computes its own digest in `__post_init__`, so there
is no constructor by which a caller can pair digest A with body B. Before this, the desktop path
built `body` locally and digested it, while the adapter was configured with the same values
elsewhere (`session.py`); the two agreed only because an author kept them in step. That is the
"receipt asserted next to the effect rather than derived from it" failure this project forbids for
world effects, and it is no more acceptable for the body an authorization binds to.

**What the digest binds, and what it does not.** `args_digest` is what Core's authorization binds
(`authorizer.py`: the digest Core echoes back is the digest of this attempt's tool and args). It is
truncated to 32 hex because that is the established width across the codebase; changing the width
here would silently change every existing binding.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any, Mapping

#: The established digest width. Truncated sha256, hex. Changing it re-binds every authorization.
ARGS_DIGEST_HEX_LENGTH = 32


def canonical_args_json(arguments: Any) -> str:
    """The canonical JSON text of a tool call's arguments.

    `sort_keys` and no incidental whitespace, so two identical calls canonicalise identically and
    duplicate detection keeps working. A value that cannot be JSON-serialised at all falls back to
    the canonicalisation of its `str()`, which is what the pre-DD1 implementations did — the
    fallback is preserved rather than tightened because tightening it would turn a previously
    accepted call into a crash at the provider boundary.
    """
    try:
        return json.dumps(arguments, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    except (TypeError, ValueError):
        return json.dumps(str(arguments))


def args_digest_of(arguments: Any) -> str:
    """The canonical digest of a tool call's arguments.

    Kept as a module-level function because the provider boundary needs to digest a raw mapping
    before it can construct a `ToolCallArgs`, and because tests and diagnostics use it directly.
    """
    canonical = canonical_args_json(arguments)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:ARGS_DIGEST_HEX_LENGTH]


@dataclass(frozen=True)
class ToolCallArgs:
    """A tool call's arguments, carrying their own digest. **The digest is not a separate input.**

    `digest` is computed in `__post_init__` from `canonical`, so the pair cannot disagree. A caller
    that wants a different digest must supply different arguments — which is the point: an
    authorization for `tool X(args A)` must be structurally unusable to start `tool X(args B)`.

    **`args` is opaque downstream.** DD1's owner decision carries one constraint: the arguments are
    *data flowing down* to the adapter and never influence Runtime control flow. Nothing may parse
    `args` to decide policy, permission, effect class or completion — those stay with the registry
    (`effect_class`), Core (`authorize_action`) and Core (`finish`). The provider boundary is the
    only producer, and the adapter is the only consumer.
    """

    #: The normalized argument mapping, for the adapter to execute.
    args: Mapping[str, Any] = field(default_factory=dict)
    #: Derived in `__post_init__`. Never passed in.
    digest: str = field(default="", init=False)
    #: The canonical text the digest was taken over. Kept so the derivation is auditable without
    #: re-serialising (and so a future digest-width change has one call site).
    canonical: str = field(default="", init=False)

    def __post_init__(self) -> None:
        canonical = canonical_args_json(dict(self.args))
        object.__setattr__(self, "canonical", canonical)
        object.__setattr__(
            self,
            "digest",
            hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:ARGS_DIGEST_HEX_LENGTH],
        )

    @classmethod
    def from_canonical(cls, arguments: Any) -> "ToolCallArgs":
        """Build from a raw mapping, normalising a non-mapping to `{"value": …}`.

        The `{"value": …}` wrap matches what the provider boundary already did for a bare scalar,
        so a provider that returns a non-object does not change shape under DD1.
        """
        if isinstance(arguments, Mapping):
            return cls(args=dict(arguments))
        if arguments in (None, ""):
            return cls(args={})
        return cls(args={"value": arguments})

    def without_digest(self) -> "ToolCallArgs":
        """Self, for call sites that once passed `args_digest` explicitly.

        Exists so the DD1 migration has a named, greppable bridge rather than a silent `args_digest=""`.
        """
        return self


#: The empty call. A tool that takes no arguments.
EMPTY_ARGS = ToolCallArgs()
