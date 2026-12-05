"""R7.8 — the qualification-mechanics and record-currency controls. **No network, no credentials.**

These are the controls for the five defects the R7.8 closure brief names. Every one of them runs
offline, because none of them is about a provider: they are about whether the harness *rule* and the
*record* say what the campaign actually proved.

  * **§4 Defect A** — B5 is a conjunction of two real Runtime controls. A half-bound ledger must not
    qualify a vendor, and the old rule must be shown to go **red** under the new control.
  * **§8** — the status vocabulary must not hide a timeout behind a rate limit behind `SMOKE_PASSED`.
  * **§9/§10** — the campaign ledger must fail closed: a lost or corrupt record must never be read as
    zero spent calls.
  * **§6 Defect B** — the D11 header's current-status text must agree with §15.2.
  * **§7 Defect C** — the R7 report's top banner must present the current verdicts, keeping the
    original 0-call reading as historical evidence.
"""

from __future__ import annotations

import json
import os
import pathlib
import re
import tempfile

import pytest

from r7_call_ledger import (
    B5_HALVES,
    FAIL,
    NOT_MEASURED,
    PASS,
    STATUS_NOT_MEASURED,
    STATUS_QUALIFIED,
    STATUS_RATE_LIMITED_EXTERNAL,
    STATUS_SMOKE_PASSED,
    STATUS_UNAVAILABLE_EXTERNAL,
    CampaignExhausted,
    CampaignLedger,
    CampaignLedgerAbsent,
    CampaignLedgerCorrupt,
)

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
REGISTER = REPO_ROOT / "docs" / "r1" / "R1-MECHANISM-REGISTER.md"
R7_REPORT = REPO_ROOT / "docs" / "r7" / "R7-REAL-PROVIDER-RUNTIME.md"


@pytest.fixture()
def ledger() -> CampaignLedger:
    """A started, isolated campaign in a scratch directory. Never the real one."""
    path = os.path.join(tempfile.mkdtemp(prefix="r7-qualmech-"), "campaign.json")
    campaign = CampaignLedger(path, limit=120)
    campaign.start()
    return campaign


#: Providers in ceiling order, so a control can spend a realistic campaign total without tripping a
#: pacing figure. The four ceilings sum to exactly the 120-call bound.
_CEILING_ORDER: tuple[tuple[str, int], ...] = (
    ("aliyun-qwen", 35),
    ("nvidia", 35),
    ("agnes", 25),
    ("sensenova", 25),
)


def _spend(campaign: CampaignLedger, n: int, provider_id: str | None = None) -> None:
    """Spend `n` calls. With `provider_id`, all on one; otherwise spread within the declared ceilings.

    Spreading matters: a control that spends 90 calls on one provider trips that provider's pacing
    ceiling, which is a different rule from the campaign total it is trying to exercise.
    """
    if provider_id is not None:
        for _ in range(n):
            campaign.reserve(provider_id)
        return
    remaining = n
    for pid, ceiling in _CEILING_ORDER:
        take = min(ceiling, remaining)
        for _ in range(take):
            campaign.reserve(pid)
        remaining -= take
        if remaining == 0:
            return
    raise AssertionError(f"cannot spend {n} calls within the declared per-provider ceilings")


# ======================================================================================
# §4 — Defect A: the B5 conjunction, and the sabotage that shows it is load-bearing
# ======================================================================================


def _old_qualified_rule(self: CampaignLedger, provider_id: str) -> bool:
    """**The pre-R7.8 rule, written out so the control can be sabotaged with it.**

    The old ledger stored a single `b5` axis that only the *blocking* half ever wrote, and qualified
    on `normalized >= 1 and b1 == PASS and b5 == PASS`. Under that rule the scheduled-refusal half
    could skip without withdrawing the qualification — which is exactly what happened to agnes on
    2026-09-24, whose scheduled half skipped while its `b5` read `PASS`.
    """
    row = self.facts(provider_id)
    blocking_as_b5 = row["b5_blocking"]
    return (
        self.normalized_responses(provider_id) >= 1
        and row["b1"] == PASS
        and blocking_as_b5 == PASS
    )


def _control_full_b5_is_required(campaign: CampaignLedger, provider_id: str) -> bool:
    """The control's claim, as a plain predicate so it can be observed to go red."""
    return campaign.status(provider_id) != STATUS_QUALIFIED


def test_s4_a_half_bound_b5_does_not_qualify(ledger: CampaignLedger) -> None:
    """§4 — normalized=1, B1 PASS, blocking PASS, scheduled NOT_MEASURED ⇒ **not** QUALIFIED."""
    _spend(ledger, 1)
    ledger.note_normalized_response("aliyun-qwen")
    ledger.record("aliyun-qwen", "b1", PASS)
    ledger.record("aliyun-qwen", "b5_blocking", PASS)

    assert ledger.facts("aliyun-qwen")["b5_scheduled_refusal"] == NOT_MEASURED
    assert ledger.b5("aliyun-qwen") == NOT_MEASURED, "a half-bound B5 is not PASS"
    assert ledger.is_qualified("aliyun-qwen") is False
    assert ledger.status("aliyun-qwen") == STATUS_SMOKE_PASSED
    assert _control_full_b5_is_required(ledger, "aliyun-qwen"), "the control is green as required"

    # §4: the second half passes, and only then does the conjunction hold.
    ledger.record("aliyun-qwen", "b5_scheduled_refusal", PASS)
    assert ledger.b5("aliyun-qwen") == PASS
    assert ledger.is_qualified("aliyun-qwen") is True
    assert ledger.status("aliyun-qwen") == STATUS_QUALIFIED
    assert _control_full_b5_is_required(ledger, "aliyun-qwen") is False


def test_s4_the_old_half_bound_rule_makes_the_control_go_red(
    ledger: CampaignLedger, monkeypatch: pytest.MonkeyPatch
) -> None:
    """§4 — **the sabotage.** Restore the old rule and the control must go RED.

    A control that cannot fail proves nothing, so the defect is reproduced deliberately: with the
    blocking half standing in for B5, a half-bound provider qualifies, and the control above — which
    is green under the real rule — turns red. That is the evidence the repair is load-bearing rather
    than decorative.
    """
    _spend(ledger, 1)
    ledger.note_normalized_response("aliyun-qwen")
    ledger.record("aliyun-qwen", "b1", PASS)
    ledger.record("aliyun-qwen", "b5_blocking", PASS)

    # Green under the real conjunction.
    assert _control_full_b5_is_required(ledger, "aliyun-qwen") is True

    # Sabotage: put the old rule back.
    monkeypatch.setattr(CampaignLedger, "is_qualified", _old_qualified_rule, raising=True)

    assert ledger.is_qualified("aliyun-qwen") is True, (
        "the old rule must qualify a half-bound provider — otherwise this sabotage reproduces nothing"
    )
    assert _control_full_b5_is_required(ledger, "aliyun-qwen") is False, (
        "CONTROL_RED: with the old half-bound rule in place the control must fail"
    )


def test_s4_a_failed_half_is_never_pass(ledger: CampaignLedger) -> None:
    """§3 — `FAIL` dominates: one falsified half is a falsified control, whatever the other says."""
    _spend(ledger, 1)
    ledger.note_normalized_response("agnes")
    ledger.record("agnes", "b1", PASS)
    ledger.record("agnes", "b5_blocking", PASS)
    ledger.record("agnes", "b5_scheduled_refusal", FAIL)

    assert ledger.b5("agnes") == FAIL
    assert ledger.is_qualified("agnes") is False
    assert ledger.status("agnes") != STATUS_QUALIFIED


def test_s4_b5_cannot_be_written_directly(ledger: CampaignLedger) -> None:
    """§3 — the conjunction is *derived*, so there is no code path that can shortcut it."""
    with pytest.raises(ValueError, match="derived"):
        ledger.record("agnes", "b5", PASS)


# ======================================================================================
# §8 — the status vocabulary is honest about *why* nothing qualified
# ======================================================================================


def test_s8_a_timeout_only_provider_is_not_smoke_passed(ledger: CampaignLedger) -> None:
    """§8 — NVIDIA's shape: calls were made, none normalized, every failure a timeout."""
    _spend(ledger, 8, "nvidia")
    for _ in range(8):
        ledger.note_failure("nvidia", "TIMEOUT")

    assert ledger.normalized_responses("nvidia") == 0
    status = ledger.status("nvidia")
    assert status == STATUS_UNAVAILABLE_EXTERNAL, (
        f"a provider that timed out on every call must be UNAVAILABLE_EXTERNAL, not {status}"
    )
    assert status != STATUS_SMOKE_PASSED, (
        "SMOKE_PASSED for a provider that answered nothing is the mislabelling §8 names"
    )


def test_s8_a_rate_limited_provider_is_classified_as_such(ledger: CampaignLedger) -> None:
    """§8 — SenseNova's shape: the dominant observed failure is HTTP 429."""
    _spend(ledger, 8, "sensenova")
    for _ in range(8):
        ledger.note_failure("sensenova", "RATE_LIMITED")

    status = ledger.status("sensenova")
    assert status == STATUS_RATE_LIMITED_EXTERNAL, (
        f"a rate-limited provider must be RATE_LIMITED_EXTERNAL, not {status}"
    )
    assert status != STATUS_UNAVAILABLE_EXTERNAL, (
        "throttling and unreachability are different observations"
    )


def test_s8_statuses_are_distinct_and_none_is_a_task_outcome(ledger: CampaignLedger) -> None:
    """§8 — every status is reachable, and the set is closed."""
    # no calls at all
    assert ledger.status("agnes") == STATUS_NOT_MEASURED

    # answered something, not qualified
    _spend(ledger, 1, "agnes")
    ledger.note_normalized_response("agnes")
    ledger.record("agnes", "b1", PASS)
    assert ledger.status("agnes") == STATUS_SMOKE_PASSED

    # fully qualified
    ledger.record("agnes", "b5_blocking", PASS)
    ledger.record("agnes", "b5_scheduled_refusal", PASS)
    assert ledger.status("agnes") == STATUS_QUALIFIED

    # none of these is a completion, a task verdict, or a score
    for status in (
        STATUS_NOT_MEASURED, STATUS_UNAVAILABLE_EXTERNAL, STATUS_RATE_LIMITED_EXTERNAL,
        STATUS_SMOKE_PASSED, STATUS_QUALIFIED,
    ):
        for forbidden in ("DONE", "COMPLETED", "PASSED_TASK", "SCORE"):
            assert forbidden not in status


# ======================================================================================
# §9/§10 — the ledger fails closed
# ======================================================================================


def test_s9_a_never_started_campaign_cannot_be_spent_against() -> None:
    """§9 — a brand-new campaign is created explicitly, and a mutation never creates one implicitly."""
    path = os.path.join(tempfile.mkdtemp(prefix="r7-neverstarted-"), "campaign.json")
    campaign = CampaignLedger(path, limit=120)

    assert campaign.used() == 0, "reporting on a campaign nobody opened is empty, not a claim"
    with pytest.raises(CampaignLedgerAbsent):
        campaign.reserve("agnes")
    assert not campaign.exists(), "the refused reserve must not have created a record"


def test_s10_a_corrupt_record_is_never_read_as_zero(ledger: CampaignLedger) -> None:
    """§10 A — corrupt JSON after 90 spent calls must refuse, never reconstruct `used = 0`."""
    _spend(ledger, 90)
    assert ledger.used() == 90

    with open(ledger.path, "w", encoding="utf-8") as handle:
        handle.write('{"limit":120,"used":90,')

    with pytest.raises(CampaignLedgerCorrupt):
        ledger.used()
    with pytest.raises(CampaignLedgerCorrupt):
        ledger.reserve("aliyun-qwen")


def test_s10_a_schema_invalid_record_is_never_read_as_zero(ledger: CampaignLedger) -> None:
    """§10 A — a structurally wrong record is corrupt too, not merely unparseable."""
    _spend(ledger, 5, "aliyun-qwen")
    with open(ledger.path, "w", encoding="utf-8") as handle:
        handle.write('{"limit":120,"used":"90","per_provider":{},"normalized":{},"failures":{},"facts":{}}')
    with pytest.raises(CampaignLedgerCorrupt):
        ledger.used()


def test_s10_a_deleted_record_refuses_unless_a_new_campaign_is_requested(
    ledger: CampaignLedger,
) -> None:
    """§10 B — the witness outlives the record, so a deletion is loss rather than a fresh start."""
    _spend(ledger, 90)
    os.remove(ledger.path)

    assert ledger.started() is True, "the witness must survive the record"
    assert ledger.exists() is False
    with pytest.raises(CampaignLedgerAbsent):
        ledger.used()
    with pytest.raises(CampaignLedgerAbsent):
        ledger.resume()
    with pytest.raises(CampaignLedgerAbsent):
        ledger.reserve("aliyun-qwen")

    # Only an explicit request starts a new campaign — and it starts at zero, visibly.
    ledger.resume(create_if_missing=True)
    assert ledger.used() == 0


def test_s10_a_limit_mismatch_refuses_and_never_widens(ledger: CampaignLedger) -> None:
    """§10 C — two processes disagreeing about the bound is a fault, not something to reconcile."""
    with pytest.raises(CampaignLedgerCorrupt, match="limit mismatch"):
        CampaignLedger(ledger.path, limit=200).used()


def test_s10_a_breached_bound_is_refused(ledger: CampaignLedger) -> None:
    """§10 C — an already-breached record is not a record to continue on."""
    _spend(ledger, 5, "aliyun-qwen")
    with open(ledger.path, "w", encoding="utf-8") as handle:
        handle.write(
            '{"limit":4,"used":5,"per_provider":{"aliyun-qwen":5},"normalized":{},'
            '"failures":{},"facts":{}}'
        )
    with pytest.raises(CampaignLedgerCorrupt):
        CampaignLedger(ledger.path, limit=4).used()


def test_s10_a_cross_process_read_agrees(ledger: CampaignLedger) -> None:
    """§10 D — the second process sees what the first spent. The whole point of a file."""
    _spend(ledger, 7, "aliyun-qwen")
    other = CampaignLedger(ledger.path, limit=120)
    assert other.used() == 7
    assert other.per_provider() == {"aliyun-qwen": 7}
    assert other.remaining() == 113


def test_s10_a_ceiling_moves_only_with_a_recorded_reason(ledger: CampaignLedger) -> None:
    """§10 C — the pacing figure may be raised, but never silently."""
    _spend(ledger, 25, "agnes")  # agnes' declared pacing ceiling
    with pytest.raises(CampaignExhausted):
        ledger.reserve("agnes")

    with pytest.raises(ValueError, match="reason"):
        ledger.grant_ceiling("agnes", 30, "   ")

    ledger.grant_ceiling("agnes", 30, "a required control was blocked by a 1-call pacing figure")
    assert ledger.ceiling_for("agnes") == 30
    ledger.reserve("agnes")
    grants = ledger.snapshot()["ceiling_grants"]
    assert grants["agnes"]["ceiling"] == 30 and grants["agnes"]["reason"]


def test_s10_the_total_bound_is_checked_before_the_pacing_figure(ledger: CampaignLedger) -> None:
    """§6 — the owner's hard bound is the campaign total; a pacing figure must not mask an overrun."""
    _spend(ledger, 120)
    assert ledger.used() == 120
    with pytest.raises(CampaignExhausted, match="campaign budget"):
        ledger.reserve("aliyun-qwen")


# ======================================================================================
# §6 Defect B — D11 currency
# ======================================================================================


@pytest.mark.legacy
def test_s6_the_d11_header_agrees_with_the_entry_15_status() -> None:
    """§6 — the header's `last update` must not still say the retirement condition is unmet."""
    text = REGISTER.read_text(encoding="utf-8")

    header = text.split("```", 2)[1] if text.count("```") >= 2 else ""
    assert header, "the register header block was not found"
    assert "TEST_FIXTURE_ONLY" in header, (
        "the D11 header must carry the current entry-15 status; §15.2 says the condition is MET"
    )
    assert not re.search(r"is not met|NOT met|not met\b", header, re.IGNORECASE), (
        "the header still presents the superseded 'not met' reading as current"
    )

    # The entry's own status row must agree, and the historical subsection must survive.
    entry_15 = text.split("## 15. ", 1)[1].split("## 16. ", 1)[0]
    status_row = [line for line in entry_15.splitlines() if line.startswith("| **status**")]
    assert status_row, "entry 15 has no status row"
    assert "TEST_FIXTURE_ONLY" in status_row[0]
    assert "§15.1" in entry_15, "the superseded reading must be preserved, not erased"
    assert "Superseded" in entry_15, "the superseded reading must be marked as such"


@pytest.mark.legacy
def test_s6_the_d11_count_is_still_44_and_no_mechanism_was_appended() -> None:
    """§6 — the count stays 44, and a fixture's status change is not a mechanism retirement.

    **RH0-E (2026-09-26).** The retirement count moved from 1 to 3, and this control is
    updated deliberately rather than relaxed. The move records TWO owner dispositions that
    already existed and that the register had simply failed to reflect:

    * §17 `WorldFixture` — retirement **executed in R2.5** and recorded in
      `docs/r2/R2.5-SINGLE-DISPATCH-AND-RETIREMENT-RECORD.md`; the register still described
      it as scheduled. Owner ruling: `RETIREMENT_ALREADY_EXECUTED_IN_R2.5`, currency
      correction only, **no second retirement**.
    * §4 `R1_IMPLEMENTED_HYPERCALLS` — retirement condition **MET**: the constant became
      the whole enum and is now a literal alias of `IMPLEMENTED_HYPERCALLS`. Owner ruling:
      `CONDITION_MET`.

    The §15 claim this control exists to protect is therefore **unchanged and still
    asserted below**: entry 15's scripted implementation is a fixture status change, NOT a
    mechanism retirement, and the seam stays active. That is the property; the literal `1`
    was a proxy for it, and the proxy is what moved.
    """
    text = REGISTER.read_text(encoding="utf-8")
    numbers = sorted(int(m.group(1)) for m in re.finditer(r"^## (\d+)\. ", text, re.MULTILINE))
    assert numbers == list(range(1, 45)), f"expected entries 1..44, found {numbers}"

    header = text.split("```", 2)[1]
    assert re.search(r"entries\s*:\s*44", header), "the header must still declare 44 entries"

    # The ModelAdapter **seam** remains active; only a fixture implementation changed status.
    # §15.2 must say so rather than leaving it to be inferred. The retirement count is 3, and
    # each of the three is named in the header so the number cannot grow unaccountably.
    retirement_line = [line for line in header.splitlines() if "retirements" in line]
    assert retirement_line, "the header declares no retirement count"
    assert re.search(r"retirements\s*:\s*3\b", retirement_line[0]), (
        "the retirement count must be 3: entry 19 (the retired second loop bound), entry 17 "
        "(WorldFixture, executed in R2.5), and entry 4 (the R1 slice, condition met)"
    )
    # The header must NAME them, so the count cannot be inflated by an unnamed addition.
    header_block = "".join(header.splitlines())
    for expected in ("WorldFixture", "R1_IMPLEMENTED_HYPERCALLS", "max_turns"):
        assert expected in header_block, (
            f"the header's retirement count must name {expected!r}, so the number is auditable"
        )
    # And the fixture's status change must still be declared as NOT a retirement.
    assert "TEST_FIXTURE_ONLY" in text, "§15.2's reading must survive"
    assert "seam itself stays active" in header_block or "seam" in header_block, (
        "the header must still state that the seam stays active, so a fixture status change "
        "is not counted as a mechanism retirement"
    )
    assert "seam" in text.split("## 15. ", 1)[1].split("## 16. ", 1)[0].lower(), (
        "entry 15 must make explicit that the seam stays active while the scripted implementation "
        "becomes TEST_FIXTURE_ONLY"
    )


# ======================================================================================
# §7 Defect C — the R7 report's canonical status
# ======================================================================================


@pytest.mark.legacy
def test_s7_the_r7_report_banner_is_current() -> None:
    """§7 — a reader must see the current verdicts immediately, not the old 0-call reading."""
    text = R7_REPORT.read_text(encoding="utf-8")
    banner = "\n".join(text.splitlines()[:80])

    for required in (
        "HARDENED_READY",
        "PROVEN",
        "TEST_FIXTURE_ONLY",
        "R8_AUTHORISED",
    ):
        assert required in banner, f"the R7 banner does not state {required}"
    assert "PROVEN_WITHIN_OPENAI_COMPATIBLE_WIRE_FAMILY" in banner, (
        "§7 names that exact value for multi-vendor neutrality; it must not be overstated"
    )


@pytest.mark.legacy
def test_s7_the_original_zero_call_reading_is_preserved_as_historical() -> None:
    """§7 — *"Keep the original 0-call reading as historical evidence. Do not erase it."*"""
    text = R7_REPORT.read_text(encoding="utf-8")
    assert "NOT_READY" in text, "the original 0-call verdict must still be in the record"
    assert "0 real calls" in text or "0 calls" in text, "the 0-call measurement must survive"
    assert "historical" in text.lower(), "the superseded reading must be marked historical"


@pytest.mark.legacy
def test_s7_the_banner_points_at_the_continuation() -> None:
    """§7 — the banner must route a reader to the campaign section rather than leaving them to hunt."""
    text = R7_REPORT.read_text(encoding="utf-8")
    banner = "\n".join(text.splitlines()[:80])
    assert "§18" in banner or "18." in banner, (
        "the banner must point to the continuation/campaign section"
    )


# ======================================================================================
# §7 (R7.9) — D11 entries 41–44 must acknowledge offline controls AND real evidence
# ======================================================================================

#: Markers that can only come from the post-campaign text. Chosen deliberately so none of them can
#: appear inside a *stale* status line: `"real endpoint"` would not do, because the stale line
#: *"never exercised against a real endpoint"* contains it. These cannot.
_REAL_EVIDENCE_MARKERS: tuple[str, ...] = (
    "campaign",
    "provider_reported",
    "measured no",
    "real http",
    "agnes",
    "aliyun-qwen",
)

#: The offline side is equally required — the negative controls really are offline, and a status that
#: dropped them would be as wrong as one that dropped the campaign.
_OFFLINE_MARKERS: tuple[str, ...] = (
    "offline",
    "structural control",
    "mapping control",
    "interruption",
)

#: The exact dispositions this control exists to catch, kept as literals so the rule is unambiguous.
_STALE_PHRASES: tuple[str, ...] = (
    "never exercised against a real endpoint",
    "proved offline against nine http statuses",
    "proved offline against a split tool call",
    "proved offline; the numbers",
)


def _register_entry(number: int) -> str:
    """One D11 entry block, keyed by its heading number."""
    text = REGISTER.read_text(encoding="utf-8")
    numbers = [int(m.group(1)) for m in re.finditer(r"^## (\d+)\. ", text, re.MULTILINE)]
    blocks = re.split(r"^## \d+\. ", text, flags=re.MULTILINE)[1:]
    assert number in numbers, f"the register has no entry {number}"
    return blocks[numbers.index(number)]


def _status_row(block: str) -> str:
    rows = [line for line in block.splitlines() if line.startswith("| **status**")]
    assert rows, "entry has no status row"
    return rows[0]


@pytest.mark.legacy
def test_s7_d11_entries_41_to_44_are_currency_consistent() -> None:
    """§7 — each current status must acknowledge **both** offline controls and real campaign evidence.

    The staleness this catches is specific: entries 41–44 were written while the credential blocker
    made the round offline-only, and three of them ended their evidence claim at "proved offline".
    That is no longer a complete disposition, and an offline-only status is now a false one.

    The rule is a conjunction, not a word ban — `offline` must still appear, because the negative
    controls genuinely are offline. A status that named only the campaign would fail this control for
    the opposite reason.
    """
    for number in (41, 42, 43, 44):
        status = _status_row(_register_entry(number))
        lowered = status.lower()
        assert any(marker in lowered for marker in _OFFLINE_MARKERS), (
            f"D11 entry {number}: the current status does not acknowledge the offline controls, which "
            "remain in force and are not superseded by the campaign"
        )
        assert any(marker in lowered for marker in _REAL_EVIDENCE_MARKERS), (
            f"D11 entry {number}: the current status does not name the real R7 campaign evidence; an "
            "offline-only disposition is exactly the staleness this control exists to catch"
        )
        for stale in _STALE_PHRASES:
            assert stale not in lowered, (
                f"D11 entry {number}: the current status still carries the stale disposition "
                f"{stale!r}"
            )


def test_s7_the_currency_control_is_not_satisfied_by_the_old_text() -> None:
    """§7 — a control that cannot fail proves nothing, so the **old** statuses are run through it.

    The four pre-campaign dispositions are reconstructed verbatim and each must **fail** the rule
    above. This is the falsifier: if the rule were loose enough to accept them, the control would be
    decoration.
    """
    old_statuses = {
        41: "active. Built and proved offline; never exercised against a real endpoint (see §15.1).",
        42: "active. Proved offline against nine HTTP statuses, a transport failure and a missing credential.",
        43: "active. Proved offline against a split tool call, a truncated stream and a malformed chunk.",
        44: "active. Proved offline; the numbers are reported by the qualification harness.",
    }

    def _passes(status: str) -> bool:
        lowered = status.lower()
        offline = any(m in lowered for m in _OFFLINE_MARKERS)
        real = any(m in lowered for m in _REAL_EVIDENCE_MARKERS)
        stale = any(s in lowered for s in _STALE_PHRASES)
        return offline and real and not stale

    for number, old in old_statuses.items():
        assert not _passes(old), (
            f"CONTROL_RED: the old status for entry {number} passes the currency rule, so the rule "
            "does not catch the staleness it claims to catch"
        )


# ======================================================================================
# §11 — the ledger's counter must agree with its own breakdown
# ======================================================================================


def test_s11_a_lowered_used_counter_is_refused(ledger: CampaignLedger) -> None:
    """§11 — a *structurally valid* record with a lowered `used` must not mint campaign capacity.

    This is the worst failure mode of a hard bound, because it looks healthy: the JSON parses, every
    field has the right type, and only the number is wrong. `used` and the per-provider breakdown are
    incremented together by `reserve()`, so they cannot legitimately disagree — and if they do, the
    record is not a bound.
    """
    _spend(ledger, 10)
    with open(ledger.path, encoding="utf-8") as handle:
        data = json.load(handle)
    assert data["used"] == 10 and sum(data["per_provider"].values()) == 10

    data["used"] = 0  # structurally valid, semantically a minted allowance
    with open(ledger.path, "w", encoding="utf-8") as handle:
        json.dump(data, handle)

    with pytest.raises(CampaignLedgerCorrupt, match="integrity-invalid"):
        ledger.used()
    with pytest.raises(CampaignLedgerCorrupt):
        ledger.reserve("aliyun-qwen")


def test_s11_negative_counts_are_refused(ledger: CampaignLedger) -> None:
    """§11 — no count may be negative, in any of the three counting maps."""
    _spend(ledger, 3)
    for field, mutate in (
        ("per_provider", lambda d: d["per_provider"].__setitem__("aliyun-qwen", -1)),
        ("normalized", lambda d: d["normalized"].__setitem__("aliyun-qwen", -1)),
        ("failures", lambda d: d["failures"].__setitem__("aliyun-qwen", {"TIMEOUT": -1})),
    ):
        with open(ledger.path, encoding="utf-8") as handle:
            data = json.load(handle)
        data.setdefault("normalized", {})
        data.setdefault("failures", {})
        mutate(data)
        with open(ledger.path, "w", encoding="utf-8") as handle:
            json.dump(data, handle)
        with pytest.raises(CampaignLedgerCorrupt, match="integrity-invalid"):
            ledger.used()

    # And the ledger is recoverable once the record is sound again — the invariant refuses a bad
    # record, it does not wedge the campaign.
    with open(ledger.path, encoding="utf-8") as handle:
        data = json.load(handle)
    data["per_provider"] = {"aliyun-qwen": 3}
    data["normalized"] = {}
    data["failures"] = {}
    data["used"] = 3
    with open(ledger.path, "w", encoding="utf-8") as handle:
        json.dump(data, handle)
    assert ledger.used() == 3
