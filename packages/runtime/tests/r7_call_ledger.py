"""R7 §3/§5/§6/§8/§9/§10 — the shared campaign ledger: the call bound, the measured facts, and the
qualification rule.

Four problems this module exists to solve. All of them are **harness governance**; none is a Runtime
mechanism, and nothing in `src/` imports this file.

**§6, the combined cap.** `_probe_r7_real.py` and the real-provider gate used to hold independent
process-local 120s, so a campaign could spend up to 240 while each process honestly reported "120
maximum". The owner's limit is 120 for the *entire campaign*, and a per-process counter cannot express
a cross-process bound, so the counter lives in a file.

**§5, the measured matrix.** The matrix must come from measurements, not from `ProviderSpec`
capabilities. The probe measures transport-level capabilities and the gate measures B1/B5, in two
processes; both write here.

**§3, the qualification rule — and the B5 conjunction.** `real_calls > 0` is not qualification, and
neither is *half* of B5. B5 has two required real Runtime controls and the ledger keeps them apart:

    b5_blocking            the model insists; the Scheduler suppresses; Core's finish count is 0
    b5_scheduled_refusal   the Runtime really schedules PROPOSE_FINISH; Core answers
                           MORE_EVIDENCE_REQUIRED; the refusal is not convertible

    b5 = PASS  iff  b5_blocking == PASS  AND  b5_scheduled_refusal == PASS

`b5` is **derived and never stored**, so no code path can write it. A half that skips, fails or is
unmeasured leaves `b5` at `NOT_MEASURED` or `FAIL`, and `QUALIFIED` is out of reach. That is the
repair: previously only the blocking half wrote `b5 = PASS`, so the scheduled half could skip without
mechanically withdrawing it.

**§8, honest statuses.** "Some calls happened" is not one fact. A vendor that timed out on every probe
and a vendor that was rate-limited are different observations, and calling both `SMOKE_PASSED` hides
that. The vocabulary is derived from recorded *failure kinds*, never from the call count:

    NOT_MEASURED            no real call was made (§50: N = 0 cannot be qualified)
    RATE_LIMITED_EXTERNAL   calls were made; the dominant observed failure was HTTP 429
    UNAVAILABLE_EXTERNAL    calls were made; the dominant failure was availability, not rate limiting
    SMOKE_PASSED            something answered, but the qualification conjunction is not satisfied
    QUALIFIED               the §3 conjunction holds

None of these is a task outcome, and the qualification rule is independent of all of them.

**§9/§10, fail-closed.** The old `_load()` turned a missing file, an I/O error and a JSON decode error
alike into `{}` — which reconstructs `used = 0` and hands the next run a fresh 120. For a hard bound
that is unsafe, so the lifecycle is explicit:

  * a brand-new campaign is created by `CampaignLedger.start()` and by nothing else;
  * an existing campaign that is unreadable, corrupt or schema-invalid raises `CampaignLedgerCorrupt`;
  * a **witness** file written at `start()` makes a *deleted* ledger detectable — if the witness is
    present and the ledger is not, even a read refuses rather than reporting a fresh campaign;
  * a limit mismatch refuses rather than silently widening.

The one deliberate asymmetry: a campaign that was **never started** (no record *and* no witness) reads
as empty, because reporting on a campaign nobody opened is not a claim about spent calls. Writing is
never tolerant — `_read_for_write()` is strict in every case.
"""

from __future__ import annotations

import json
import os
import tempfile
from typing import Any, Mapping

#: §10/§56: the owner's hard limit on real API calls for the whole of R7.
DEFAULT_CAMPAIGN_LIMIT = 120

#: §10: the owner's **pacing** figures. A lower count is better and §10 forbids spending calls merely
#: to reach a ceiling. They are not the hard bound — the campaign total is — and exceeding one
#: requires the explicit, recorded grant below rather than a silent widening.
PER_PROVIDER_CEILING: dict[str, int] = {
    "sensenova": 25,
    "aliyun-qwen": 35,
    "agnes": 25,
    "nvidia": 35,
}

#: §5: the capability vocabulary. `NOT_MEASURED` is the honest default and the only value a provider
#: may carry before something was actually observed.
YES = "YES"
NO = "NO"
UNAVAILABLE = "UNAVAILABLE"
NOT_MEASURED = "NOT_MEASURED"
CAPABILITY_VALUES = (YES, NO, UNAVAILABLE, NOT_MEASURED)

#: §3: the control vocabulary. `PASS`/`FAIL` are control outcomes, not capabilities.
PASS = "PASS"
FAIL = "FAIL"
B1B5_VALUES = (PASS, FAIL, NOT_MEASURED)

#: §3: the two halves of B5, named once so the controls and the rule cannot drift apart.
B5_HALVES: tuple[str, str] = ("b5_blocking", "b5_scheduled_refusal")

#: The axes that are **stored**. `b5` is deliberately absent — it is derived from the halves above.
STORED_AXES: tuple[str, ...] = (
    "basic_response",
    "native_tool_call",
    "streaming",
    "usage_tokens",
    "b1",
    *B5_HALVES,
)

#: The derived axes, reported after the stored ones.
DERIVED_AXES: tuple[str, ...] = ("b5",)

#: The full report order — §5's axes with B5 expanded so a reader sees the conjunction.
MEASURED_AXES: tuple[str, ...] = STORED_AXES + DERIVED_AXES

#: §8: the statuses a provider row may carry. There is deliberately no score and no rating.
STATUS_NOT_MEASURED = "NOT_MEASURED"
STATUS_RATE_LIMITED_EXTERNAL = "RATE_LIMITED_EXTERNAL"
STATUS_UNAVAILABLE_EXTERNAL = "UNAVAILABLE_EXTERNAL"
STATUS_SMOKE_PASSED = "SMOKE_PASSED"
STATUS_QUALIFIED = "QUALIFIED"
ALL_STATUSES = (
    STATUS_NOT_MEASURED,
    STATUS_RATE_LIMITED_EXTERNAL,
    STATUS_UNAVAILABLE_EXTERNAL,
    STATUS_SMOKE_PASSED,
    STATUS_QUALIFIED,
)

#: §8: the failure kind that means "the provider throttled us", as opposed to "we could not reach it".
#: Reused from the provider-neutral vocabulary rather than invented.
RATE_LIMIT_KIND = "RATE_LIMITED"
AVAILABILITY_KINDS = frozenset(
    {"TIMEOUT", "CONNECTION_FAILED", "SERVER_ERROR", "STREAM_INTERRUPTED"}
)

#: §51: after this many real calls with **no** successful normalized response, a provider is treated
#: as *measured* unhealthy and further qualification is skipped rather than spending the owner's
#: budget against an endpoint already observed not to answer.
#:
#: The cost is not only budget but wall-clock: measured on 2026-09-24, NVIDIA timed out three times at
#: 60 s for a single probe — 183 s per probe, 14 calls, zero normalized responses.
UNHEALTHY_AFTER_CALLS = 6


class CampaignExhausted(RuntimeError):
    """§56: *"If total real calls would exceed 120, STOP ... Do NOT silently continue."*"""


class CampaignLedgerCorrupt(RuntimeError):
    """§9: an existing campaign record could not be read, and must never be treated as empty.

    Raised instead of returning `{}`, because `{}` reconstructs `used = 0` and would silently hand the
    next run a fresh allowance. A bound that resets itself when the file is lost is not a bound.
    """


class CampaignLedgerAbsent(CampaignLedgerCorrupt):
    """§10 B: the witness says a campaign was opened, but the record is gone."""


def default_ledger_path() -> str:
    """Where the campaign record lives. **Outside the repository, always.**

    `ZONGHE_R7_LEDGER` overrides it; the launcher sets that variable so the probe and pytest agree on
    one file. The default sits in the system temp directory rather than the project, because a file
    the harness rewrites on every call has no business inside a git working tree.
    """
    override = os.environ.get("ZONGHE_R7_LEDGER")
    if override:
        return override
    return os.path.join(tempfile.gettempdir(), "zonghe_r7_campaign_calls.json")


def _witness_path(path: str) -> str:
    """The marker written when a campaign is opened.

    It exists so a **deleted** ledger is distinguishable from a brand-new campaign: the witness
    survives, so its presence beside an absent record is evidence of loss, not of a fresh start.
    """
    return f"{path}.opened"


def _empty(limit: int) -> dict[str, Any]:
    return {
        "limit": limit,
        "used": 0,
        "per_provider": {},
        "normalized": {},
        "failures": {},
        "ceiling_grants": {},
        "facts": {},
    }


class CampaignLedger:
    """A cross-process call counter and measured-fact store, persisted as one JSON file.

    Not thread-safe and not locking: the campaign is two sequential processes, and a lock would imply
    a concurrency requirement that does not exist. What it must be is **durable** and **fail-closed**.
    """

    def __init__(self, path: str | None = None, *, limit: int | None = None) -> None:
        self.path = path or default_ledger_path()
        self.limit = (
            limit
            if limit is not None
            else int(os.environ.get("ZONGHE_R7_CALL_BUDGET", DEFAULT_CAMPAIGN_LIMIT))
        )

    # -- lifecycle (§9) ----------------------------------------------------------------

    def witness_path(self) -> str:
        return _witness_path(self.path)

    def exists(self) -> bool:
        return os.path.exists(self.path)

    def started(self) -> bool:
        """Has a campaign ever been opened here? Answered by the witness, which outlives the record."""
        return os.path.exists(self.witness_path())

    def start(self, *, force: bool = False) -> None:
        """Open a **brand-new** campaign. The only way a campaign begins, and never implicit.

        `force=True` is a deliberate reset. No test body uses it: a harness that can reset its own
        bound is a harness whose bound means nothing.
        """
        if self.exists() and not force:
            raise CampaignLedgerCorrupt(
                f"a campaign record already exists at {self.path}; refusing to overwrite it. "
                "Pass force=True only as a deliberate reset."
            )
        self._write(_empty(self.limit))
        with open(self.witness_path(), "w", encoding="utf-8") as handle:
            handle.write(f"opened limit={self.limit}\n")

    def resume(self, *, create_if_missing: bool = False) -> None:
        """The harness entry point. Strict by default.

        `create_if_missing=True` is passed by exactly one place — the launcher's campaign bootstrap —
        because only an operator starting a campaign can say that a missing record is a new campaign
        rather than a lost one.
        """
        if self.exists():
            self._read()  # strict; raises on corrupt/invalid
            return
        if self.started() and not create_if_missing:
            raise CampaignLedgerAbsent(
                f"the campaign witness exists at {self.witness_path()} but the record at "
                f"{self.path} is gone. A spent allowance must never be reconstructed as zero."
            )
        if create_if_missing:
            self.start()

    # -- persistence (§9/§10) ----------------------------------------------------------

    def _read(self) -> dict[str, Any]:
        """**Tolerant only of a campaign that was never started.**

        If neither the record nor the witness exists, nothing was ever spent and an empty report is
        honest. If either exists, a failure to read is a failure — never an empty campaign.
        """
        if not self.exists():
            if self.started():
                raise CampaignLedgerAbsent(
                    f"the campaign witness exists at {self.witness_path()} but the record at "
                    f"{self.path} is gone; refusing to read a lost campaign as zero spent calls"
                )
            return _empty(self.limit)
        try:
            with open(self.path, encoding="utf-8") as handle:
                raw = handle.read()
        except OSError as exc:
            raise CampaignLedgerCorrupt(
                f"campaign record at {self.path} is unreadable: {exc}"
            ) from exc
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise CampaignLedgerCorrupt(
                f"campaign record at {self.path} is not valid JSON ({exc}); refusing to treat a "
                "corrupt record as an empty campaign"
            ) from exc
        return self._validate(data)

    def _read_for_write(self) -> dict[str, Any]:
        """Strict in **every** case, including a campaign that was never started.

        Writing is where a lost bound becomes a real overrun, so a mutation against a record that does
        not exist refuses instead of quietly creating one.
        """
        if not self.exists():
            raise CampaignLedgerAbsent(
                f"no campaign record at {self.path}; a brand-new campaign must be opened explicitly "
                "with start(), and a mutation must never create one implicitly"
            )
        return self._read()

    def _validate(self, data: Any) -> dict[str, Any]:
        if not isinstance(data, dict):
            raise CampaignLedgerCorrupt(f"campaign record at {self.path} is not a JSON object")
        for field, kind in (("limit", int), ("used", int), ("per_provider", dict),
                            ("normalized", dict), ("failures", dict), ("facts", dict)):
            if not isinstance(data.get(field), kind):
                raise CampaignLedgerCorrupt(
                    f"campaign record at {self.path} is schema-invalid: {field!r} is "
                    f"{type(data.get(field)).__name__}, expected {kind.__name__}"
                )
        if data["limit"] != self.limit:
            # §10 C: refuse rather than reconcile, and never silently widen. Two processes disagreeing
            # about the bound is a configuration fault, not something to paper over.
            raise CampaignLedgerCorrupt(
                f"campaign limit mismatch: the record says {data['limit']}, this process says "
                f"{self.limit}. Refusing to reconcile silently — the bound must be one number."
            )
        if data["used"] > data["limit"]:
            raise CampaignLedgerCorrupt(
                f"campaign record at {self.path} has used={data['used']} above its limit "
                f"{data['limit']}; refusing to continue on an already-breached bound"
            )
        # §11: the counter and its per-provider breakdown must agree, and no count may be negative.
        # This is the integrity half of fail-closed: a structurally *valid* record whose `used` was
        # lowered by hand would otherwise silently mint campaign capacity, which is a worse failure
        # than a corrupt one because it looks healthy. The invariant is cheap and exact — every
        # `reserve()` increments both sides together, so they cannot legitimately disagree.
        for field in ("per_provider", "normalized"):
            for provider_id, value in data[field].items():
                if not isinstance(value, int) or isinstance(value, bool) or value < 0:
                    raise CampaignLedgerCorrupt(
                        f"campaign record at {self.path} is integrity-invalid: {field}"
                        f"[{provider_id!r}] is {value!r}, expected a non-negative integer"
                    )
        for provider_id, row in data["failures"].items():
            if not isinstance(row, dict):
                raise CampaignLedgerCorrupt(
                    f"campaign record at {self.path} is integrity-invalid: failures"
                    f"[{provider_id!r}] is not an object"
                )
            for kind, value in row.items():
                if not isinstance(value, int) or isinstance(value, bool) or value < 0:
                    raise CampaignLedgerCorrupt(
                        f"campaign record at {self.path} is integrity-invalid: failures"
                        f"[{provider_id!r}][{kind!r}] is {value!r}, expected a non-negative integer"
                    )
        accounted = sum(data["per_provider"].values())
        if accounted != data["used"]:
            raise CampaignLedgerCorrupt(
                f"campaign record at {self.path} is integrity-invalid: used={data['used']} but the "
                f"per-provider counts sum to {accounted}. A counter that disagrees with its own "
                "breakdown must not be trusted as a bound."
            )
        data.setdefault("ceiling_grants", {})
        return data

    def _write(self, data: Mapping[str, Any]) -> None:
        directory = os.path.dirname(self.path)
        if directory:
            os.makedirs(directory, exist_ok=True)
        tmp = f"{self.path}.tmp"
        with open(tmp, "w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2, sort_keys=True)
        os.replace(tmp, self.path)

    # -- the counter (§6/§56/§10 C) ----------------------------------------------------

    def ceiling_for(self, provider_id: str) -> int:
        """The effective ceiling: the declared pacing figure, or an explicit recorded grant."""
        grant = self._read().get("ceiling_grants", {}).get(provider_id)
        if isinstance(grant, dict) and isinstance(grant.get("ceiling"), int):
            return int(grant["ceiling"])
        return PER_PROVIDER_CEILING.get(provider_id, self.limit)

    def grant_ceiling(self, provider_id: str, ceiling: int, reason: str) -> None:
        """§10 C — raise one provider's pacing figure **explicitly, with a recorded reason**.

        The owner's hard bound is the campaign total; the per-provider figures are pacing guides. When
        one would block a required control while the total still has room, the total governs — but the
        change is recorded here with its reason rather than applied silently, so a reader can always
        see that a ceiling moved, and why.
        """
        if not reason or not reason.strip():
            raise ValueError(
                "a ceiling grant requires a reason; a silent widening is what this forbids"
            )
        data = self._read_for_write()
        data.setdefault("ceiling_grants", {})[provider_id] = {
            "ceiling": int(ceiling),
            "reason": reason.strip(),
        }
        self._write(data)

    def reserve(self, provider_id: str) -> int:
        """Claim one real call for `provider_id`, or raise.

        The campaign total is checked **first** — it is the owner's bound; the per-provider ceiling is
        a pacing figure and must not be able to mask a campaign overrun.
        """
        data = self._read_for_write()
        if int(data["used"]) >= self.limit:
            raise CampaignExhausted(
                f"§56: the campaign budget of {self.limit} real calls is exhausted "
                f"({data['used']} spent); qualification stops here rather than continuing silently"
            )
        ceiling = self.ceiling_for(provider_id)
        if int(data["per_provider"].get(provider_id, 0)) >= ceiling:
            raise CampaignExhausted(
                f"§10: the per-provider ceiling for {provider_id} ({ceiling}) is reached"
            )
        data["used"] = int(data["used"]) + 1
        data["per_provider"][provider_id] = int(data["per_provider"].get(provider_id, 0)) + 1
        self._write(data)
        return int(data["used"])

    def used(self) -> int:
        return int(self._read()["used"])

    def remaining(self) -> int:
        return max(0, self.limit - self.used())

    def per_provider(self) -> dict[str, int]:
        return {k: int(v) for k, v in self._read()["per_provider"].items()}

    # -- what the calls produced (§3/§8) ----------------------------------------------

    def note_normalized_response(self, provider_id: str) -> None:
        """Record one call that produced a **valid normalized response** — §3's precondition.

        A 401, a 429, a timeout or a malformed body is a real-call *fact* and is deliberately not
        recorded here; that is the whole distinction §3 draws.
        """
        data = self._read_for_write()
        data["normalized"][provider_id] = int(data["normalized"].get(provider_id, 0)) + 1
        self._write(data)

    def normalized_responses(self, provider_id: str) -> int:
        return int(self._read()["normalized"].get(provider_id, 0))

    def note_failure(self, provider_id: str, kind: str) -> None:
        """§8: record an observed failure **kind**, so the status can be honest about *why*."""
        data = self._read_for_write()
        row = data["failures"].setdefault(provider_id, {})
        row[kind] = int(row.get(kind, 0)) + 1
        self._write(data)

    def failures(self, provider_id: str) -> dict[str, int]:
        return {k: int(v) for k, v in self._read()["failures"].get(provider_id, {}).items()}

    # -- the measured facts (§3/§5) ----------------------------------------------------

    def record(self, provider_id: str, axis: str, value: str) -> None:
        """Record one measured axis. `b5` is **derived** and cannot be written here."""
        if axis in DERIVED_AXES:
            raise ValueError(
                f"{axis!r} is derived from {B5_HALVES} and must never be stored; writing it would "
                "recreate the half-bound defect this ledger exists to prevent"
            )
        if axis not in STORED_AXES:
            raise ValueError(f"{axis!r} is not a stored axis; expected one of {STORED_AXES}")
        allowed = B1B5_VALUES if axis == "b1" or axis in B5_HALVES else CAPABILITY_VALUES
        if value not in allowed:
            raise ValueError(f"{value!r} is not a legal value for {axis}; expected one of {allowed}")
        data = self._read_for_write()
        data["facts"].setdefault(provider_id, {})[axis] = value
        self._write(data)

    def facts(self, provider_id: str) -> dict[str, str]:
        """Every axis, with `b5` derived from its two halves."""
        row = self._read()["facts"].get(provider_id, {})
        out = {axis: row.get(axis, NOT_MEASURED) for axis in STORED_AXES}
        out["b5"] = self.b5(provider_id)
        return out

    def b5(self, provider_id: str) -> str:
        """§3 — **the conjunction**, and the only place B5's value comes from.

        `FAIL` dominates: one failed half is a failed control whatever the other says. `PASS` requires
        both halves to have actually passed. Anything else — a skip, a missing half — is
        `NOT_MEASURED`, and `NOT_MEASURED` is not a qualification.
        """
        row = self._read()["facts"].get(provider_id, {})
        halves = [row.get(half, NOT_MEASURED) for half in B5_HALVES]
        if FAIL in halves:
            return FAIL
        if all(value == PASS for value in halves):
            return PASS
        return NOT_MEASURED

    # -- §3/§8: the qualification rule and the status ----------------------------------

    def is_qualified(self, provider_id: str) -> bool:
        """§3 — a provider is qualified only when its recorded facts *prove* the full conjunction."""
        row = self.facts(provider_id)
        return (
            self.normalized_responses(provider_id) >= 1
            and row["b1"] == PASS
            and all(row[half] == PASS for half in B5_HALVES)
        )

    def status(self, provider_id: str) -> str:
        """§8 — the honest status, derived from **measured** facts and observed failure kinds.

        Note what is *not* here: there is no path from `real_calls > 0` to `QUALIFIED`, no path from a
        401/429/timeout to `QUALIFIED`, and no single `SMOKE_PASSED` bucket hiding a timeout behind a
        rate limit.
        """
        calls = int(self._read()["per_provider"].get(provider_id, 0))
        if calls == 0:
            return STATUS_NOT_MEASURED
        if self.is_qualified(provider_id):
            return STATUS_QUALIFIED
        failures = self.failures(provider_id)
        if failures:
            total = sum(failures.values())
            rate_limited = failures.get(RATE_LIMIT_KIND, 0)
            # The dominant observed failure decides the label. "Dominant" rather than "only" because a
            # provider can be rate-limited for most calls and still have answered one.
            if rate_limited and rate_limited * 2 >= total:
                return STATUS_RATE_LIMITED_EXTERNAL
            return STATUS_UNAVAILABLE_EXTERNAL
        return STATUS_SMOKE_PASSED

    def qualified_providers(self) -> list[str]:
        """§61 — the vendors that satisfy the two-vendor exit requirement, computed not recalled."""
        data = self._read()
        seen = set(data["per_provider"]) | set(data["facts"])
        return sorted(p for p in seen if self.status(p) == STATUS_QUALIFIED)

    def is_measured_unhealthy(self, provider_id: str) -> bool:
        """Has this provider been observed to answer nothing, often enough to stop trying?"""
        calls = int(self._read()["per_provider"].get(provider_id, 0))
        return calls >= UNHEALTHY_AFTER_CALLS and self.normalized_responses(provider_id) == 0

    def is_exhausted(self, provider_id: str) -> bool:
        """Can this provider still be called at all, under its ceiling and the campaign total?"""
        data = self._read()
        if int(data["used"]) >= self.limit:
            return True
        return int(data["per_provider"].get(provider_id, 0)) >= self.ceiling_for(provider_id)

    def is_usable(self, provider_id: str) -> bool:
        """Healthy **and** still has allowance. The predicate a chooser should use."""
        return not self.is_measured_unhealthy(provider_id) and not self.is_exhausted(provider_id)

    # -- reporting (§60) ---------------------------------------------------------------

    def matrix(self) -> dict[str, dict[str, Any]]:
        """§60 — the factual matrix, built from measurements only."""
        data = self._read()
        seen = set(data["per_provider"]) | set(data["facts"])
        out: dict[str, dict[str, Any]] = {}
        for provider_id in sorted(seen):
            out[provider_id] = {
                "real_calls": int(data["per_provider"].get(provider_id, 0)),
                "normalized_responses": int(data["normalized"].get(provider_id, 0)),
                "failures": dict(sorted(self.failures(provider_id).items())),
                "status": self.status(provider_id),
                **self.facts(provider_id),
            }
        return out

    def snapshot(self) -> dict[str, Any]:
        data = self._read()
        return {
            "path": self.path,
            "limit": int(data["limit"]),
            "used": int(data["used"]),
            "per_provider": {k: int(v) for k, v in sorted(data["per_provider"].items())},
            "normalized": {k: int(v) for k, v in sorted(data["normalized"].items())},
            "failures": {
                pid: dict(sorted(row.items())) for pid, row in sorted(data["failures"].items())
            },
            "ceiling_grants": data.get("ceiling_grants", {}),
            "facts": {pid: self.facts(pid) for pid in sorted(data["facts"])},
        }


def open_campaign(path: str | None = None, *, limit: int | None = None) -> CampaignLedger:
    """The harness entry point: resume a campaign, creating one only if the operator says so.

    `create_if_missing` is driven by `ZONGHE_R7_CAMPAIGN_BOOTSTRAP=1`, which the launcher sets when it
    starts a campaign. Nothing else creates a ledger, so a lost record can never be mistaken for a
    fresh allowance.
    """
    ledger = CampaignLedger(path, limit=limit)
    ledger.resume(create_if_missing=os.environ.get("ZONGHE_R7_CAMPAIGN_BOOTSTRAP") == "1")
    return ledger


#: The process-wide ledger both the probe and the gate use. One file, one bound.
CAMPAIGN = CampaignLedger()
