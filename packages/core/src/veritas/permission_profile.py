"""Permission Profile v2 -- orthogonal authorization dimensions (ADR-0025).

Governance: ADR-0025 (`docs/adr/0025-permission-profile-v2.md`, ACCEPTED). This
module delivers ONLY the profile model and a pure evaluator. It is **not** a
second authorization path: `ToolRuntime.authorize` (src/veritas/tools.py)
remains the sole decision point, and this module's output is an *input* to that
decision point (wiring is WP-15; recording into `AUTHORIZATION_DECIDED` with a
profile-v2 source label happens there too).

Six orthogonal dimensions (ADR-0025 decision 1):

    capabilities    read | write | command | network | spawn_process
    resource_scope  workspace roots / protected paths / domains / ports
    authorization   forbidden | prompt | allow
    risk_threshold  low | medium | high | unknown
    lifetime        one_call | run_segment | task
    policy_version + binding_hash

Decision algebra (pure, no IO, no clock, no side effects):

* Multiple matching rules resolve to the STRICTEST authorization:
  forbidden > prompt > allow. The result is independent of rule order.
* A capability with NO matching rule is UNKNOWN and defaults to PROMPT,
  never to allow (fail-closed projection onto the permission side).
* The `network` capability defaults to DENIED (fail-closed) when no rule
  matches it, even though every other uncovered capability defaults to
  PROMPT. A matching rule still decides normally (strictest match).
* `model_risk` -- any model-supplied risk score / risk explanation -- is DATA,
  never a verdict (ADR-0025 decision 4). `evaluate()` accepts it and provably
  ignores it (`del model_risk` before any logic runs). Pumping a risk score
  must not and cannot change any decision; the negative-control test in
  `tests/levels/l1_wp12_permission_profile.py` locks this.
* `risk_threshold` and `lifetime` are carried and hashed but do NOT alter the
  decision here: risk_threshold is an input to human review (prompt
  presentation / escalation), and lifetime's enforcement point is the wiring
  layer driven by persisted facts (WP-15). This module is a pure evaluator and
  must not grow a clock to enforce lifetimes.

Resource matching is structural: the wiring layer (WP-15) is responsible for
normalizing a real path / host / socket into the `resource` string before
calling `evaluate()`. Documented matching rules (see `resource_matches_scope`):
path entries match by separator-normalized prefix with a "/" boundary, domains
match exactly (case-insensitive) against the host portion of the resource
string, ports match the port extracted from that string, an empty scope
matches any resource, and a rule with a non-empty scope only matches when a
resource is supplied and matches every non-empty dimension (OR within a
dimension, AND across dimensions).

`binding_hash` is derived, never stored: sha256 over the profile's canonical
JSON (`model_dump(mode="json")`, `sort_keys=True`, compact separators -- the
`ExecutionPlan.plan_digest` idiom in contracts.py). Any profile change,
including rule reordering, changes the hash and therefore invalidates
approvals bound to it (WP-15 wires `revalidate(binding_hash, expiry)`).
NOTE: `policy_version` here is the profile's OWN version field. It has nothing
to do with the frozen `ExecutionPlan.policy_version="v0.1"` literal in
contracts.py, which stays untouched (ADR-0025 decision 8).

v1 frozen semantics are untouched: `allow_writes` / `allow_commands` keep
living in tools.py with their exact current meaning (ADR-0025 decision 6).

Public surface (stable; WP-13 consumes the evaluator + scope matcher, WP-14
moves these DTOs mechanically into contracts.py, WP-15 wires the runtime):

    Capability(StrEnum)                 READ WRITE COMMAND NETWORK SPAWN_PROCESS
    AuthorizationKind(StrEnum)          FORBIDDEN PROMPT ALLOW
    RiskThreshold(StrEnum)              LOW MEDIUM HIGH UNKNOWN
    Lifetime(StrEnum)                   ONE_CALL RUN_SEGMENT TASK
    ResourceScope(StrictModel)          workspace_roots protected_paths domains ports
    PermissionRule(StrictModel)         id name capabilities resource_scope
                                        authorization risk_threshold lifetime
    PermissionProfileV2(StrictModel)    policy_version rules (+ .binding_hash)
    AuthorizationOutcome(StrEnum)       FORBIDDEN PROMPT ALLOW DENIED
    AuthorizationDecision(StrictModel)  outcome capability matched_rule_id
                                        binding_hash reason
    evaluate(profile, capability, resource=None, *, model_risk=None)
                                        -> AuthorizationDecision
    resource_matches_scope(resource, scope) -> bool
    REASON_STRICTEST_MATCH / REASON_UNKNOWN_DEFAULT_PROMPT /
    REASON_NETWORK_DEFAULT_DENIED       stable reason strings for audit records
"""

from __future__ import annotations

# WP-14 (ADR-0026 decision 1): the profile DTOs are defined verbatim in
# veritas.contracts; this module re-exports them under the same top-level
# names and keeps the pure evaluator (evaluate, resource_matches_scope), its
# helpers, and the stable reason strings.
from .contracts import (
    DEFAULT_PROFILE_POLICY_VERSION,
    AuthorizationDecision,
    AuthorizationKind,
    AuthorizationOutcome,
    Capability,
    Lifetime,
    PermissionProfileV2,
    PermissionRule,
    ResourceScope,
    RiskThreshold,
)

__all__ = [
    "AuthorizationDecision",
    "AuthorizationKind",
    "AuthorizationOutcome",
    "COMMAND_RESOURCE_PREFIX",
    "Capability",
    "DEFAULT_PROFILE_POLICY_VERSION",
    "DEFAULT_WORKSPACE_WRITE_COMMANDS",
    "Lifetime",
    "PermissionProfileV2",
    "PermissionRule",
    "REASON_NETWORK_DEFAULT_DENIED",
    "REASON_STRICTEST_MATCH",
    "REASON_UNKNOWN_DEFAULT_PROMPT",
    "ResourceScope",
    "RiskThreshold",
    "WORKSPACE_WRITE_POLICY_VERSION",
    "evaluate",
    "resource_matches_scope",
    "workspace_write_profile",
]

# DEFAULT_PROFILE_POLICY_VERSION moved to veritas.contracts (WP-14, ADR-0026
# decision 1); the import above re-exports it under the same name.

# Stable reason strings so the wiring layer (WP-15) can assert provenance in
# AUTHORIZATION_DECIDED audit records without re-deriving them.
REASON_STRICTEST_MATCH = "strictest_match"
REASON_UNKNOWN_DEFAULT_PROMPT = "unknown_default_prompt"
REASON_NETWORK_DEFAULT_DENIED = "network_default_denied"


# Strictness ranking for the multi-rule resolution: lower wins.
_STRICTNESS_ORDER = {
    AuthorizationKind.FORBIDDEN: 0,
    AuthorizationKind.PROMPT: 1,
    AuthorizationKind.ALLOW: 2,
}


# Capability / AuthorizationKind / RiskThreshold / Lifetime / ResourceScope /
# PermissionRule / PermissionProfileV2 / AuthorizationOutcome /
# AuthorizationDecision moved to veritas.contracts (WP-14, ADR-0026 decision
# 1); the import above re-exports them under the same names, so every consumer
# and test keeps working unmodified. The evaluator below stays here verbatim.


def _normalize_path(value: str) -> str:
    return value.replace("\\", "/").rstrip("/")


def _path_matches(resource: str, entry: str) -> bool:
    """Separator-normalized prefix match with a "/" boundary.

    An entry that normalizes to "" (authored as "/" or "\\") deliberately
    matches every path: a root wildcard is an explicit authoring choice.
    """
    root = _normalize_path(entry)
    candidate = _normalize_path(resource)
    return candidate == root or candidate.startswith(root + "/")


def _split_host_port(resource: str) -> tuple[str, int | None]:
    """Split a resource string into (host, port) for scope matching.

    Accepts the forms the wiring layer is expected to pass:
    "[scheme://]host[:port][/path]", "[v6]:port", and a bare "port".
    Deterministic and pure; anything else falls through as host=whole string,
    port=None rather than guessing.
    """
    candidate = resource.strip()
    if "://" in candidate:
        candidate = candidate.split("://", 1)[1]
    candidate = candidate.split("/", 1)[0]
    if candidate.isdigit():
        return "", int(candidate)
    if candidate.startswith("[") and "]:" in candidate:  # [v6]:port
        head, _, tail = candidate.partition("]:")
        if tail.isdigit():
            return head + "]", int(tail)
        return candidate, None
    if candidate.count(":") == 1:  # host:port (bare IPv6 stays whole)
        head, _, tail = candidate.partition(":")
        if tail.isdigit():
            return head, int(tail)
    return candidate, None


def resource_matches_scope(resource: str | None, scope: ResourceScope) -> bool:
    """Pure structural match between a resource string and a scope.

    * resource is None: only an empty (wildcard) scope matches -- a scoped
      rule never matches a call that carries no resource context.
    * resource is a string: an empty scope matches anything; otherwise the
      resource must match EVERY non-empty dimension (paths, domains, ports),
      with OR within each dimension's entries.
      - paths (workspace_roots + protected_paths): prefix + "/" boundary
      - domains: exact, case-insensitive, against the HOST portion of the
        resource (any "scheme://" prefix, "/path" suffix and trailing
        ":port" are stripped before comparison)
      - ports: the port extracted from the resource string
    """
    path_entries = [*scope.workspace_roots, *scope.protected_paths]
    if resource is None:
        return not (path_entries or scope.domains or scope.ports)

    checks: list[bool] = []
    if path_entries:
        checks.append(any(_path_matches(resource, entry) for entry in path_entries))
    if scope.domains or scope.ports:
        host, port = _split_host_port(resource)
        if scope.domains:
            checks.append(host.lower() in {domain.lower() for domain in scope.domains})
        if scope.ports:
            checks.append(port is not None and port in scope.ports)
    if not checks:
        return True
    return all(checks)


def _rule_matches(rule: PermissionRule, capability: Capability, resource: str | None) -> bool:
    return capability in rule.capabilities and resource_matches_scope(resource, rule.resource_scope)


def _rule_locator(rule: PermissionRule, index: int) -> str:
    """Deterministic audit locator: explicit id, else name, else position."""
    return rule.id or rule.name or f"rule[{index}]"


def evaluate(
    profile: PermissionProfileV2,
    capability: Capability | str,
    resource: str | None = None,
    *,
    model_risk: object = None,
) -> AuthorizationDecision:
    """Pure evaluation of one capability request against a profile.

    No IO, no clock, no side effects (ADR-0025 decision 2). `model_risk` is
    accepted for call-site compatibility with model output but is provably
    ignored: model-supplied risk explanations are data, never verdicts
    (ADR-0025 decision 4). See the module docstring for the full algebra.

    Raises ValueError for a capability string outside the Capability enum --
    a malformed capability name is a caller bug, not an "unknown capability"
    to fail closed on.
    """
    del model_risk  # ADR-0025 (4): data, never a verdict. Must not be read.
    cap = Capability(capability)
    binding_hash = profile.binding_hash

    matched = [
        (index, rule)
        for index, rule in enumerate(profile.rules)
        if _rule_matches(rule, cap, resource)
    ]
    if not matched:
        if cap is Capability.NETWORK:
            return AuthorizationDecision(
                outcome=AuthorizationOutcome.DENIED,
                capability=cap,
                matched_rule_id=None,
                binding_hash=binding_hash,
                reason=REASON_NETWORK_DEFAULT_DENIED,
            )
        return AuthorizationDecision(
            outcome=AuthorizationOutcome.PROMPT,
            capability=cap,
            matched_rule_id=None,
            binding_hash=binding_hash,
            reason=REASON_UNKNOWN_DEFAULT_PROMPT,
        )

    strictest = min(_STRICTNESS_ORDER[rule.authorization] for _, rule in matched)
    # Ties at the strictest level are broken by the lexicographically smallest
    # locator so the decision (including its echo) never depends on rule order.
    index, rule = min(
        ((index, rule) for index, rule in matched if _STRICTNESS_ORDER[rule.authorization] == strictest),
        key=lambda pair: _rule_locator(pair[1], pair[0]),
    )
    return AuthorizationDecision(
        outcome=AuthorizationOutcome(rule.authorization.value),
        capability=cap,
        matched_rule_id=_rule_locator(rule, index),
        binding_hash=binding_hash,
        reason=REASON_STRICTEST_MATCH,
    )


# =============================================================================
# The `workspace-write` preset (DD1)
# =============================================================================

#: The policy version the preset declares. Distinct from the delegation profile's
#: `FORCED_PROFILE_POLICY_VERSION` and from `DEFAULT_PROFILE_POLICY_VERSION`: a
#: binding_hash is taken over the whole profile, so reusing a version across two
#: different rule sets would make two different profiles claim one identity.
WORKSPACE_WRITE_POLICY_VERSION = "workspace-write/v1"

#: The resource prefix under which a command name is matched, so a command allow-list
#: reuses the profile's existing separator-boundary prefix matcher
#: (`_path_matches`). `command/git` matches the resource `command/git` and
#: `command/git/status`, but **not** `command/gitlab` -- which is the property that
#: makes this a prefix *boundary* rather than a `startswith` on the raw string.
COMMAND_RESOURCE_PREFIX = "command"

#: Commands the preset permits without a prompt. Matched on the resolved program name
#: (see the DD1 adapter, which strips a Windows executable suffix before comparing), and
#: compared here against the resource string the wiring layer passes as
#: `f"{COMMAND_RESOURCE_PREFIX}/{program}"`.
#:
#: This is an **allow**-list, not a deny-list: a deny-list fails open on the command
#: nobody thought of, and "guessing that a command is safe to repeat is the defect, not
#: the fix" is the same rule ADR-0025 already applies one layer down.
DEFAULT_WORKSPACE_WRITE_COMMANDS: tuple[str, ...] = (
    "git",
    "python",
    "python3",
    "py",
    "pytest",
    "ruff",
)


def workspace_write_profile(
    workspace_root: str,
    *,
    allow_writes_without_prompt: bool = False,
    allowed_commands: tuple[str, ...] = DEFAULT_WORKSPACE_WRITE_COMMANDS,
    writable_paths: tuple[str, ...] | None = None,
    protected_paths: tuple[str, ...] = (),
) -> PermissionProfileV2:
    """The owner-facing `workspace-write` preset: read open, write configurable, commands by prefix.

    **What each capability gets, and why.**

    * `READ` -- `ALLOW`, unscoped. This profile exists for a driver working inside one
      workspace the owner selected; prompting on every read would make the product
      unusable and would train the operator to approve without reading.
    * `WRITE` -- `PROMPT` by default, `ALLOW` only when the caller opts in. A write is
      the capability with a durable, externally visible effect, so the default is the
      one that keeps a human in the loop; `allow_writes_without_prompt=True` is how a
      caller states that it holds an approval binding already.
    * `COMMAND` -- `PROMPT` for a program outside `allowed_commands`, `ALLOW` inside it.
      The two rules are scoped so the *timing* comes from the program name, using the
      existing prefix matcher rather than a new one.
    * `SPAWN_PROCESS` -- `PROMPT`. Deliberately not folded into `COMMAND`: they are
      distinct capabilities (ADR-0025), and a caller that grants one has not granted
      the other.
    * `NETWORK` -- no rule is emitted at all. An unmatched NETWORK request is
      `DENIED` by `REASON_NETWORK_DEFAULT_DENIED` (`evaluate` above), the fail-closed
      default. Emitting an explicit `PROMPT` here would *widen* the preset relative to
      the default, which is the opposite of what a named safety preset should do.

    **Scope of the write rule.** A write is `ALLOW`/`PROMPT` only for resources under
    `workspace_root` plus any `writable_paths`.

    **`protected_paths` becomes a FORBIDDEN rule, not a scope field.** The name is
    misleading here and using it in the write rule's scope would be a security bug:
    `resource_matches_scope` treats `workspace_roots` and `protected_paths` as one
    **OR-set for matching**, so putting the sensitive subtree in that scope *widens* the
    write rule to cover it rather than excluding it. The two agree on the resource and
    the evaluator resolves by STRICTEST WINS, so the correct construction is a separate
    `FORBIDDEN` write rule scoped to the protected subtree: it is strictly stricter than
    the `PROMPT`/`ALLOW` rule and therefore always wins on an overlap. A `FORBIDDEN`
    verdict cannot be satisfied by any approval binding either (the same property
    `forced_read_only_profile` relies on), so no operator approval can open it.

    Fresh instance each call, like `forced_read_only_profile`, so a caller cannot
    mutate one preset and silently change another's `binding_hash`.
    """
    root = _normalize_path(workspace_root)
    scoped_paths = [root, *(writable_paths or ())]
    write_scope = ResourceScope(workspace_roots=scoped_paths)

    rules: list[PermissionRule] = [
        PermissionRule(
            id="workspace-read-allow",
            capabilities=[Capability.READ],
            authorization=AuthorizationKind.ALLOW,
        ),
        PermissionRule(
            id="workspace-write-authorized",
            capabilities=[Capability.WRITE],
            resource_scope=write_scope,
            authorization=(
                AuthorizationKind.ALLOW
                if allow_writes_without_prompt
                else AuthorizationKind.PROMPT
            ),
        ),
        # Commands inside the allow-list: scoped by a path-style prefix under
        # `command/`, matched by the same boundary rule as a directory prefix.
        #
        # **No catch-all COMMAND rule follows this one, and that is the point.** A
        # `PermissionRule(capabilities=[COMMAND], authorization=PROMPT)` with an empty
        # scope would match every command, including allow-listed ones -- and the
        # evaluator resolves multiple matches by STRICTEST WINS, so the catch-all would
        # silently downgrade every allow-listed command to PROMPT. The failure is quiet:
        # the allow-list rule matches, the decision comes from the other rule, and a
        # reader debugging it sees `matched_rule_id="workspace-command-other-prompt"` on
        # a command they explicitly allowed. An unmatched COMMAND already resolves to
        # `PROMPT` via `REASON_UNKNOWN_DEFAULT_PROMPT` (`evaluate` above), which is
        # exactly the behaviour wanted for an unlisted program -- so the correct way to
        # get "prompt unless allow-listed" is to scope the ALLOW and emit nothing else.
        PermissionRule(
            id="workspace-command-allowlisted",
            capabilities=[Capability.COMMAND],
            resource_scope=ResourceScope(
                workspace_roots=[
                    f"{COMMAND_RESOURCE_PREFIX}/{command}" for command in allowed_commands
                ]
            ),
            authorization=AuthorizationKind.ALLOW,
        ),
        PermissionRule(
            id="workspace-spawn-prompt",
            capabilities=[Capability.SPAWN_PROCESS],
            authorization=AuthorizationKind.PROMPT,
        ),
        # NETWORK is intentionally absent -- see the docstring. `evaluate` denies an
        # unmatched NETWORK request with REASON_NETWORK_DEFAULT_DENIED.
    ]

    # A protected subtree is expressed as its own FORBIDDEN rule rather than as a scope
    # field on the write rule: see the docstring. STRICTEST WINS makes it authoritative
    # on any overlap with the ALLOW/PROMPT write rule above.
    for index, protected in enumerate(protected_paths):
        rules.append(
            PermissionRule(
                id=f"workspace-write-protected-{index}",
                capabilities=[Capability.WRITE],
                resource_scope=ResourceScope(workspace_roots=[_normalize_path(protected)]),
                authorization=AuthorizationKind.FORBIDDEN,
            )
        )

    return PermissionProfileV2(
        policy_version=WORKSPACE_WRITE_POLICY_VERSION,
        rules=rules,
    )
