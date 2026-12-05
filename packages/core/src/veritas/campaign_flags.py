"""Campaign flag registry (Phase 0 / PW-0.2) -- one frozen vocabulary for the
whole upgrade campaign.

The upgrade campaign lands every bold capability behind an environment flag
that is OFF by default, and flips a default only after a measured A/B verdict
(VeritasBench paired subsets + the Agnes protocol). Spreading those flags
across the modules that eventually consume them is how defaults silently drift
and how a flag gets invented twice under two names. This module is the single
place where the campaign's flag vocabulary lives.

Three properties, deliberately boring:

1. **The registry is data.** A flag is a frozen ``FlagSpec``; adding one is one
   tuple entry plus a test-table row. No logic branches on a flag here --
   today the module has zero behaviour consumers by design (PW-0.2 lands the
   vocabulary; the consuming packages attach later), so every flag below is
   inert. A test pins the full default set so the day a consumer appears, the
   diff that touches this table is visible.

2. **Defaults always equal shipped behaviour.** A capability flag defaults to
   OFF because the capability does not exist yet. A kill-switch defaults to
   OFF until the package that builds its consumer changes the default in the
   same change set that proves the behaviour (``ARTIFACT_READBACK`` is the one
   exception, born ON per its package contract, because WP02's readback path
   is a correctness repair, not a bold capability). "Default ON for a
   behaviour that does not exist" is the lie this table must never tell.

3. **Env-only, same truthiness as the adapters.** Values are read from the
   environment at resolve time and never from config files, matching the
   ``VERITAS_MEMORY_GRAPH`` convention. A value is truthy exactly when
   ``str(value).strip().lower()`` is one of ``1/true/yes/on``; everything else
   -- including a value present but falsy -- leaves the default standing.

Unknown keys: ``unknown_campaign_env`` reports environment variables that wear
a campaign prefix but are not in the registry. A typo'd flag must fail loudly
at the call site that cares, not silently resolve to OFF forever.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from enum import StrEnum
from typing import Mapping

__all__ = [
    "CAPABILITY_PREFIX",
    "FlagKind",
    "FlagSpec",
    "KILL_SWITCH_PREFIX",
    "REGISTRY",
    "flag_by_name",
    "flag_by_env_var",
    "resolve_all",
    "resolve_flag",
    "resolved_snapshot",
    "truthy",
    "unknown_campaign_env",
]

CAPABILITY_PREFIX = "VERITAS_FLAG_"
KILL_SWITCH_PREFIX = "VERITAS_SWITCH_"

#: The adapter truthiness rule, restated here so the campaign vocabulary and
#: the feature flags that predate it cannot diverge (memory_graph_adapter and
#: retrieval_policy_adapter carry the same tuple).
TRUTHY_TOKENS = ("1", "true", "yes", "on")


def truthy(value: str | None) -> bool:
    """The campaign truthiness rule: explicit tokens only, whitespace tolerated."""
    if value is None:
        return False
    return str(value).strip().lower() in TRUTHY_TOKENS


class FlagKind(StrEnum):
    """CAPABILITY gates a new behaviour (default OFF); KILL_SWITCH is an
    escape hatch over a correctness repair (default OFF until its package
    ships the behaviour and flips the default in the same change set)."""

    CAPABILITY = "capability"
    KILL_SWITCH = "kill-switch"


@dataclass(frozen=True)
class FlagSpec:
    """One campaign flag. ``env_var`` must wear the prefix its kind dictates."""

    name: str
    env_var: str
    kind: FlagKind
    default: bool
    purpose: str
    owner_package: str

    def __post_init__(self) -> None:
        expected_prefix = CAPABILITY_PREFIX if self.kind is FlagKind.CAPABILITY else KILL_SWITCH_PREFIX
        if not self.env_var.startswith(expected_prefix):
            raise ValueError(f"flag {self.name!r}: env_var {self.env_var!r} must wear {expected_prefix}")
        if self.env_var != expected_prefix + self.name:
            raise ValueError(f"flag {self.name!r}: env_var must be {expected_prefix + self.name}, got {self.env_var!r}")
        if self.kind is FlagKind.CAPABILITY and self.default is not False:
            raise ValueError(f"capability flag {self.name!r} must default OFF")


def _capability(name: str, purpose: str, owner_package: str) -> FlagSpec:
    return FlagSpec(
        name=name,
        env_var=CAPABILITY_PREFIX + name,
        kind=FlagKind.CAPABILITY,
        default=False,
        purpose=purpose,
        owner_package=owner_package,
    )


def _kill_switch(name: str, default: bool, purpose: str, owner_package: str) -> FlagSpec:
    return FlagSpec(
        name=name,
        env_var=KILL_SWITCH_PREFIX + name,
        kind=FlagKind.KILL_SWITCH,
        default=default,
        purpose=purpose,
        owner_package=owner_package,
    )


#: The campaign vocabulary. Order is registration order, kept stable so the
#: pinned-default diff reads as a list append, not a shuffle.
REGISTRY: tuple[FlagSpec, ...] = (
    # --- Phase 1 (10-29 P0/P1 production wiring) ---
    _kill_switch(
        "ARTIFACT_READBACK",
        True,
        "model-facing artifact continuation contract (WP02): spill files become "
        "paged, hash-pinned read_output surfaces. Born ON: correctness repair, "
        "not a bold capability.",
        "PW-1.2",
    ),
    # --- Phase 2 (context engineering) ---
    _capability(
        "COMPACTION_LLM",
        "LLM summarization above the deterministic ladder (tool-pairing aligned "
        "cut points, verbatim user messages and evidence refs, 3-failure breaker).",
        "PW-2.1",
    ),
    _capability(
        "AGENTS_MD",
        "AGENTS.md discovery and Z1 injection (root-down collection, escaped, "
        "TaskSpec wins on conflict).",
        "PW-2.2",
    ),
    # --- Phase 3 (loop and streaming) ---
    _capability(
        "STREAMING",
        "ordered delta consumption on the v2 turn path (three-channel separation, "
        "no executable surface until the turn closes).",
        "PW-3.2",
    ),
    _capability(
        "DURABLE_INBOX",
        "persisted steer/follow-up queues with at-most-once delivery across the "
        "five suspension points.",
        "PW-3.3",
    ),
    # --- Phase 4 (tools and environment) ---
    _capability(
        "TOOL_SEARCH",
        "deferred tool details and >5KB schema shrink-to-summary with tool_info "
        "pointers.",
        "PW-4.2",
    ),
    _capability(
        "CODE_MODE",
        "restricted AST evaluator for model-authored orchestration scripts; "
        "child tool calls still cross the parent authorize gate, fully logged.",
        "PW-4.4",
    ),
    _kill_switch(
        "TOOL_ENFORCE",
        False,
        "TOOL_POLICY enforcement (timeout_s -> UNKNOWN settlement, "
        "max_output_bytes cap, needs_approval into the PROMPT flow). Flips ON "
        "only with PW-4.1's acceptance.",
        "PW-4.1",
    ),
    # --- Phase 5 (session management) ---
    _capability(
        "SESSION_TREE",
        "session lineage with fork/rewind from tool-pairing-aligned checkpoints; "
        "external effects are never rolled back.",
        "PW-5.1",
    ),
    # --- Phase 6 (defense in depth) ---
    _capability(
        "NGRAM_DOOM",
        "n-gram repetition detection (CJK-aware) wired into the doom-loop gate.",
        "PW-6.4",
    ),
    _capability(
        "EXACT_APPROVAL_CONT",
        "doom-loop continuation via exact re-approval bound to tool/args digest "
        "(PW-1.7 option B; option A, the hard refusal, ships without a flag).",
        "PW-1.7",
    ),
    # --- Phase 7 (parallelism and subagents) ---
    _capability(
        "PARALLEL_READS",
        "read-batch parallel execution behind the existing gate (read shared / "
        "write exclusive; any conflict falls back to serial).",
        "PW-7.1",
    ),
    _capability(
        "SUBAGENT_PARALLEL",
        "subagent capability matrix (depth-1 enforced, typed returns, budget "
        "charged to the parent, read-only Explore profile).",
        "PW-7.2",
    ),
    # --- Phase 8 (model access) ---
    _capability(
        "FAILOVER",
        "classified provider failover with cooldown probes; no replay across "
        "providers for aborted/unknown-effect turns; owner-declared candidate "
        "sequence only.",
        "PW-8.2",
    ),
)

_BY_NAME: dict[str, FlagSpec] = {spec.name: spec for spec in REGISTRY}
_BY_ENV_VAR: dict[str, FlagSpec] = {spec.env_var: spec for spec in REGISTRY}


def flag_by_name(name: str) -> FlagSpec:
    return _BY_NAME[name]


def flag_by_env_var(env_var: str) -> FlagSpec:
    return _BY_ENV_VAR[env_var]


def resolve_flag(spec: FlagSpec, environ: Mapping[str, str] | None = None) -> bool:
    """Resolve one flag against an environment mapping.

    ``None`` means ``os.environ``. Absent or falsy values leave the spec
    default standing; a truthy value turns a kill switch ON just like a
    capability. There is deliberately no third state.
    """
    env = os.environ if environ is None else environ
    raw = env.get(spec.env_var)
    if raw is None:
        return spec.default
    return truthy(raw)


def resolve_all(environ: Mapping[str, str] | None = None) -> dict[str, bool]:
    """Resolve every registry flag; keyed by canonical name. Pure."""
    return {spec.name: resolve_flag(spec, environ) for spec in REGISTRY}


def resolved_snapshot(environ: Mapping[str, str] | None = None) -> dict[str, bool]:
    """Resolve every flag, keyed by env_var, in registry order.

    This is the shape a run manifest records (PW-1.2's overlay mechanism is
    the first intended consumer; the module itself still has none).
    """
    return {spec.env_var: resolve_flag(spec, environ) for spec in REGISTRY}


def unknown_campaign_env(environ: Mapping[str, str] | None = None) -> tuple[str, ...]:
    """Environment keys wearing a campaign prefix but absent from the registry.

    A typo like ``VERITAS_FLAG_COMPACTION`` resolves to nothing today and
    would resolve to nothing forever; surfacing it keeps invented-outside-the-
    table flags from feeling like they work.
    """
    env = os.environ if environ is None else environ
    return tuple(
        sorted(
            key
            for key in env
            if (key.startswith(CAPABILITY_PREFIX) or key.startswith(KILL_SWITCH_PREFIX))
            and key not in _BY_ENV_VAR
        )
    )
