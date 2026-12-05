"""PC-03 regression locks: a deterministic G7 denial must not bypass the
repeated-failure breaker.

Evidence base: DF-01_ATTEMPT_2B ended BLOCKED with reason "budget exhausted" at
tool budget 60/60 after 48 ACTIONABILITY_GATE refusals (47 of them read_file),
with same-args repetition UNVERIFIED because a denied call persisted no argument
identity. Root cause: the G7 denial branch executed an early ``continue`` ahead
of the run's single repeated-failure accounting, so a denial was never counted
(REPEATED_DENIAL_BREAKER = ABSENT_ON_G7_DENIAL_PATH).

These locks pin:

- the same effective attempt denied repeatedly reaches the EXISTING breaker and
  blocks the run well before the tool budget (positive control);
- denials that differ in their arguments are NOT collapsed into one repeat
  identity (negative control -- load-bearing);
- a denial is still a DENIED observation with error_class ACTIONABILITY_GATE,
  never a success, a ToolRuntime refusal or verifier evidence;
- the denied request leaves an argument-free forensic record that can tell
  same-args from different-args denials apart;
- the pre-existing non-G7 failure identities are byte-for-byte unchanged.

The "before" half of that contrast -- the arm that ran the pre-repair runner over
this same fixture -- is historical causal evidence and is intentionally preserved
OUTSIDE the canonical regression surface, in the ignored audit area of this
workspace. It is not a long-term regression test: it depends on a specific frozen
commit remaining reachable in history, which is not something a canonical suite may
rely on. This module is the permanent post-repair lock, and depends on nothing but
the product itself.
"""

import json
import tempfile
import unittest
from pathlib import Path

from veritas.contracts import ActorDecision, Criterion, IntentAssertion, ProviderResponse, TaskSpec
from veritas.owner_migration import DisposableFixtureScope
from veritas.runner import AgentRunner
from veritas.store import StateStore
from veritas.tools import ToolRuntime


def pc03_spec(root: str) -> TaskSpec:
    """The smallest spec that can reach the G7 read-only gate.

    One criterion whose evidence method can only be satisfied by acting: the
    scripted actor never proposes a finish, so the run's terminal state is decided
    purely by the breaker, not by the verifier.
    """
    return TaskSpec(
        task_id="pc03-denial-loop",
        repo_root=root,
        request="act on the repo instead of re-reading it",
        success_conditions=[Criterion(criterion_id="C1", description="acted", evidence_method="apply_patch")],
        intent_assertions=[
            IntentAssertion(
                assertion_id="a-acted-symbol",
                criterion_ids=["C1"],
                kind="required_symbol",
                params={"path": "acted.py", "symbol": "acted", "symbol_kind": "function"},
            )
        ],
    )


def read(path: str) -> ActorDecision:
    return ActorDecision(kind="tool_call", name="read_file", args={"path": path})


def read_with_range(path: str) -> ActorDecision:
    """A materially DIFFERENT read of the same file: different args, so a
    different effective attempt -- the negative control's raw material."""
    return ActorDecision(kind="tool_call", name="read_file", args={"path": path, "start_line": 1, "max_lines": 5})


class RepeatingActor:
    """Plays a schedule, then keeps repeating its LAST entry forever.

    Repeating the last entry is what makes the denial loop deterministic: the
    model never decides to stop, so only the runner's own discipline can end it.
    """

    provider_id = "fixture"
    model_id = "pc03-scripted"

    def __init__(self, decisions, tail=None):
        self.decisions = list(decisions)
        self.tail = tail if tail is not None else self.decisions[-1]
        self.calls = 0

    @property
    def manifest(self):
        return {"provider_id": self.provider_id, "model_id": self.model_id, "config_hash": "fixture"}

    def decide_response(self, context):
        decision = self.decisions[self.calls] if self.calls < len(self.decisions) else self.tail
        self.calls += 1
        return ProviderResponse(decision=decision)

    @property
    def decision_calls(self):
        return self.calls


def run_fixture(tmp, actor, *, max_tool_calls=60):
    """Run the fixture against the CURRENT product and return everything a test
    needs: the result, the persisted events, and how many provider turns ran."""
    with DisposableFixtureScope() as fixture_scope:
        root = fixture_scope.root
        (root / "README.md").write_text("fixture\n", encoding="utf-8")
        (root / "package.py").write_text("VALUE = 1\n", encoding="utf-8")
        store = StateStore(root / "state.sqlite3")
        try:
            spec = pc03_spec(str(root))
            # No budget change: the point of PC-03 is that the breaker stops the loop
            # long before the default budget (60) is reached.
            assert spec.budget.max_tool_calls == max_tool_calls, spec.budget.max_tool_calls
            runner = AgentRunner(
                provider=fixture_scope.bind_provider(actor),
                runtime=ToolRuntime(root),
                store=store,
                fixture_scope=fixture_scope,
            )
            # UPG9.2 relaxation: PC-03's scripts repeat IDENTICAL denied reads
            # on purpose -- that is the loop the G7/PC-03 breaker exists to
            # bound, and the doom-loop gate (threshold 3) would deny the same
            # calls first with a different class. The doom gate's own
            # behaviour lives in tests/test_upg9_doom_loop.py.
            runner._doom_loop_threshold = 1_000_000
            result = runner.run(spec)
            events = store.events(run_id=result.run_id)
        finally:
            store.close()
    return result, events


def denied_observations(events):
    """Gate/authority denials only.

    PW-3.4a's closing-turn refusal is a BUDGET verdict (its own error class),
    not a gate denial; folding it in here would make this suite's
    "the gate never denied it" assertions read the budget's refusal.
    """
    return [
        event["payload"]
        for event in events
        if event["event_type"] == "OBSERVATION"
        and event["payload"].get("status") == "DENIED"
        and "BUDGET_EXHAUSTED_NO_TOOL_TURNS_GATE" not in str(event["payload"].get("error_class", ""))
    ]


class RepeatingDenialIsBoundedTests(unittest.TestCase):
    def test_same_denied_request_repeated_blocks_before_the_budget(self):
        """Positive control: the identical denied question, asked again and
        again, is counted by the EXISTING breaker and ends the run fast."""
        with tempfile.TemporaryDirectory() as tmp:
            # 10 reads execute (streak reaches the gate), everything after is a
            # denial of the identical request.
            actor = RepeatingActor([read("README.md") for _ in range(10)], tail=read("README.md"))
            result, events = run_fixture(tmp, actor)

        self.assertEqual(result.terminal_status, "BLOCKED")
        self.assertEqual(result.summary, "repeated failure without new evidence")
        # The breaker fired on the SECOND identical denial, i.e. at 12 tool calls
        # -- nowhere near the 60-call budget that DF-01_ATTEMPT_2B burned.
        self.assertLess(result.metrics["tool_calls"], 20)
        self.assertEqual(result.metrics["actionability"]["gated_reads_denied"], 2)
        # the unresolved item names the denial's own repeat identity
        self.assertTrue(result.unresolved_items[0].startswith("read_file:ACTIONABILITY_GATE:"))

    def test_denial_is_never_turned_into_anything_else(self):
        """§5/§7: the refusal stays a DENIED observation. It does not become a
        success, a ToolRuntime refusal or verifier evidence."""
        with tempfile.TemporaryDirectory() as tmp:
            actor = RepeatingActor([read("README.md") for _ in range(10)], tail=read("README.md"))
            result, events = run_fixture(tmp, actor)

        denied = denied_observations(events)
        self.assertEqual(len(denied), 2)
        for payload in denied:
            self.assertEqual(payload["error_class"], "ACTIONABILITY_GATE")
            self.assertIn("READ_ONLY_GATE", (payload["data"] or {}).get("message", ""))
        # not one SUCCEEDED observation came out of a denial, and the verifier
        # never ran (the actor never proposed a finish)
        self.assertEqual(
            sum(1 for event in events if event["event_type"] == "VERIFICATION"),
            0,
        )
        self.assertNotEqual(result.terminal_status, "DONE")

    def test_budget_exhaustion_is_not_the_terminal_reason(self):
        """§9 success criterion, stated as the DF-01 failure mode it replaces.

        DF-01_ATTEMPT_2B ran the shadow tool budget all the way to 60/60 before
        it could stop. The breaker must end this loop far short of that, so the
        bound asserted here is the budget itself -- not a tautology.
        """
        with tempfile.TemporaryDirectory() as tmp:
            actor = RepeatingActor([read("README.md") for _ in range(10)], tail=read("README.md"))
            result, _ = run_fixture(tmp, actor)
        self.assertNotEqual(result.summary, "budget exhausted")
        self.assertLess(result.metrics["tool_calls"], 60)
        self.assertLess(result.metrics["model_requests"], 80)

    def test_denial_does_not_advance_the_read_only_streak(self):
        """A denial executes nothing, so the gate's own telemetry is unchanged --
        and pure denials can never walk the streak backwards past the gate."""
        with tempfile.TemporaryDirectory() as tmp:
            actor = RepeatingActor([read("README.md") for _ in range(10)], tail=read("README.md"))
            result, _ = run_fixture(tmp, actor)
        actionability = result.metrics["actionability"]
        # ten reads executed; the two denials moved neither counter
        self.assertEqual(actionability["read_only_streak_max"], 10)
        self.assertEqual(actionability["gated_reads_denied"], 2)


class DifferentArgsDenialTests(unittest.TestCase):
    """§11 negative control (load-bearing).

    Three denials of the SAME gate on the SAME tool but with materially different
    arguments are three different effective attempts. The breaker must NOT
    collapse them into one repeat identity -- otherwise the repair would degrade
    into "48 denials -> stop" and a legitimate agent asking three different
    questions would be blocked on the second.

    PC-05 note: the counting rule these tests sit on top of changed (recurrence is
    now per signature within an evidence epoch, so it need not be adjacent). The
    number of denials tolerated before the breaker fires is therefore one lower
    where a repeat is separated from its original by a different denial; the
    IDENTITY property asserted here is unchanged.
    """

    def test_different_arguments_are_distinct_repeat_identities(self):
        with tempfile.TemporaryDirectory() as tmp:
            schedule = [
                *[read("README.md") for _ in range(10)],
                read("README.md"),                                   # denial 1
                read_with_range("README.md"),                        # denial 2 (different args)
                ActorDecision(kind="tool_call", name="read_file", args={"path": "package.py"}),  # denial 3
                ActorDecision(kind="tool_call", name="search", args={"query": "VALUE"}),         # denial 4, different tool
            ]
            # the tail repeats denial 3 from try 15, so the run ends on the
            # identical question -- not on the four distinct ones
            actor = RepeatingActor(schedule, tail=read("package.py"))
            result, events = run_fixture(tmp, actor)

        denied = denied_observations(events)
        fingerprints = [(payload["data"] or {}).get("args_fingerprint") for payload in denied]
        # PC-05 moved the counting rule from "the immediately previous failure"
        # to "per signature within the current evidence epoch", so a recurrence
        # no longer has to be ADJACENT. This fixture's 5th denial is a repeat of
        # its 3rd, one denial apart: it used to need a second consecutive repeat
        # (6 denials) before the breaker fired, and now ends the run immediately
        # (5 denials). The PC-03 property under test is untouched -- four
        # materially different denied requests were each tolerated, and the run
        # ends only on the repeated one. The bound got STRICTER, not looser.
        self.assertEqual(len(denied), 5)
        self.assertNotIn(None, fingerprints)
        # four DISTINCT attempts were tolerated first (tries 11-14), each with
        # its own fingerprint: same gate, same tool, different arguments are not
        # one repeat identity
        first_four = fingerprints[:4]
        self.assertEqual(len(set(first_four)), 4)
        self.assertEqual(set(first_four), set(dict.fromkeys(first_four)))
        # ... and NONE of them was counted twice: the breaker did not fire on a
        # distinct attempt, only on the recurrence of denial 3
        self.assertEqual(sorted(first_four.count(value) for value in set(first_four)), [1, 1, 1, 1])
        self.assertEqual(fingerprints[4], fingerprints[2])
        self.assertEqual(
            result.unresolved_items[0],
            f"read_file:ACTIONABILITY_GATE:{fingerprints[2]}",
        )
        self.assertEqual(result.terminal_status, "BLOCKED")
        self.assertLess(result.metrics["tool_calls"], 20)

    def test_the_run_is_not_ended_by_the_different_args_denials_themselves(self):
        # The final search is repeated forever, so the run does end -- but the
        # denial that ends it is the repeated `search`, not the earlier distinct
        # reads, and it happens after they had their turn.
        with tempfile.TemporaryDirectory() as tmp:
            schedule = [
                *[read("README.md") for _ in range(10)],
                read("README.md"),
                read_with_range("README.md"),
                ActorDecision(kind="tool_call", name="read_file", args={"path": "package.py"}),
                ActorDecision(kind="tool_call", name="search", args={"query": "VALUE"}),
            ]
            actor = RepeatingActor(schedule, tail=ActorDecision(kind="tool_call", name="search", args={"query": "VALUE"}))
            result, events = run_fixture(tmp, actor)

        self.assertEqual(result.terminal_status, "BLOCKED")
        self.assertEqual(result.summary, "repeated failure without new evidence")
        self.assertTrue(result.unresolved_items[0].startswith("search:ACTIONABILITY_GATE:"))


class DenialForensicsTests(unittest.TestCase):
    """§12 evidence persistence: a denied call must leave enough to recover the
    tool, the denial class, the gate, the invocation id and a stable request
    identity -- WITHOUT persisting the arguments themselves."""

    def test_denial_record_is_actionable_and_argument_free(self):
        with tempfile.TemporaryDirectory() as tmp:
            actor = RepeatingActor([read("README.md") for _ in range(10)], tail=read("README.md"))
            result, events = run_fixture(tmp, actor)

        denied = denied_observations(events)
        payload = denied[0]
        data = payload["data"]
        self.assertEqual(payload["tool"], "read_file")
        self.assertEqual(payload["invocation_id"], denied[0]["invocation_id"])
        self.assertTrue(payload["invocation_id"].startswith("inv-"))
        self.assertEqual(payload["error_class"], "ACTIONABILITY_GATE")
        self.assertEqual(data["denial_class"], "ACTIONABILITY_GATE")
        self.assertEqual(data["denial_rule"], "READ_ONLY_GATE")
        self.assertIs(data["args_persisted"], False)
        self.assertEqual(len(data["args_fingerprint"]), 64)
        # the raw argument value must not appear anywhere in the persisted record
        blob = json.dumps(payload)
        self.assertNotIn("README.md", blob)
        # ... and the same request denied twice yields the SAME fingerprint, while
        # a different request yields a different one
        self.assertEqual(denied[0]["data"]["args_fingerprint"], denied[1]["data"]["args_fingerprint"])
        self.assertNotEqual(
            denied[0]["data"]["args_fingerprint"],
            _fingerprint_of("read_file", {"path": "package.py"}),
        )

    def test_forensic_query_can_separate_same_args_from_different_args(self):
        """The exact question DF-01 could not answer: how many of these denials
        were the SAME request repeated?"""
        with tempfile.TemporaryDirectory() as tmp:
            schedule = [
                *[read("README.md") for _ in range(10)],
                read("README.md"),
                read_with_range("README.md"),
                ActorDecision(kind="tool_call", name="read_file", args={"path": "package.py"}),
            ]
            actor = RepeatingActor(schedule, tail=read("package.py"))
            _, events = run_fixture(tmp, actor)

        denied = denied_observations(events)
        grouped: dict[str, int] = {}
        for payload in denied:
            key = (payload["tool"], payload["data"]["denial_class"], payload["data"]["args_fingerprint"])
            grouped[key] = grouped.get(key, 0) + 1
        repeated = {key: count for key, count in grouped.items() if count > 1}
        self.assertEqual(sum(grouped.values()), 4)
        # three distinct attempts happened before the repeat; only the identical
        # one is identifiable as a repeat
        self.assertEqual(len(grouped), 3)
        self.assertEqual(sorted(repeated.values()), [2])


def _fingerprint_of(tool: str, args: dict) -> str:
    from veritas.runner import _denial_args_fingerprint

    return _denial_args_fingerprint(tool, args)


class PreExistingBreakerIsUnchangedTests(unittest.TestCase):
    """§14: the pre-existing NON-G7 failure identity must be byte-for-byte what
    it always was. PC-03 appends an args fingerprint ONLY to an actionability
    denial, and only when the denial carries one in its own data."""

    def test_ordinary_failure_signature_keeps_the_original_shape(self):
        from veritas.contracts import Observation, ObservationStatus

        cases = [
            Observation(invocation_id="inv-1", tool="run_tests", status=ObservationStatus.FAILED, error_class="TEST_FAILED"),
            Observation(invocation_id="inv-2", tool="read_file", status=ObservationStatus.FAILED, error_class="FILE_NOT_FOUND"),
            # no error_class at all -> the status value is the discriminator
            Observation(invocation_id="inv-3", tool="run_command", status=ObservationStatus.FAILED),
            # a DENIED observation that is NOT ours (ToolRuntime refusal) keeps
            # the base signature too
            Observation(invocation_id="inv-4", tool="run_command", status=ObservationStatus.DENIED, error_class="PERMISSION_DENIED"),
        ]
        for observation in cases:
            with self.subTest(tool=observation.tool, error_class=observation.error_class):
                expected = f"{observation.tool}:{observation.error_class or observation.status.value}"
                self.assertEqual(AgentRunner._failure_signature(observation), expected)
                # the base signature is exactly two components joined by one colon
                self.assertEqual(AgentRunner._failure_signature(observation).count(":"), 1)

    def test_negative_control_injected_violation_is_detectable(self):
        """Guard against a vacuous pass: prove the assertion above can fail.

        A 'denial' whose error_class is the actionability class but that carries
        NO fingerprint in its data must still produce the plain base signature --
        i.e. the extra component is driven by the fingerprint's presence, not by
        the class name alone.
        """
        from veritas.contracts import Observation, ObservationStatus
        from veritas.runner import ACTIONABILITY_GATE_CLASS

        no_fingerprint = Observation(
            invocation_id="inv-x",
            tool="read_file",
            status=ObservationStatus.DENIED,
            error_class=ACTIONABILITY_GATE_CLASS,
        )
        self.assertEqual(
            AgentRunner._failure_signature(no_fingerprint),
            f"read_file:{ACTIONABILITY_GATE_CLASS}",
        )
        self.assertEqual(AgentRunner._failure_signature(no_fingerprint).count(":"), 1)

        with_fingerprint = no_fingerprint.model_copy(update={"data": {"args_fingerprint": "a" * 64}})
        self.assertEqual(AgentRunner._failure_signature(with_fingerprint).count(":"), 2)
        with self.assertRaises(AssertionError):
            self.assertEqual(
                AgentRunner._failure_signature(with_fingerprint),
                AgentRunner._failure_signature(no_fingerprint),
            )

    def test_two_distinct_gate_denials_do_not_trip_the_breaker(self):
        """The other half of the negative control, at run level: DIFFERENT
        requests denied by the SAME gate must not be counted as one repeat."""
        with tempfile.TemporaryDirectory() as tmp:
            actor = RepeatingActor(
                [
                    *[read("README.md") for _ in range(10)],
                    read_with_range("README.md"),
                    ActorDecision(kind="tool_call", name="read_file", args={"path": "package.py"}),
                ],
                tail=ActorDecision(kind="tool_call", name="read_file", args={"path": "package.py"}),
            )
            result, events = run_fixture(tmp, actor)
        # Two DISTINCT denied requests were tolerated (tries 11-12); only the
        # identical package.py read repeated and ended the run.
        self.assertEqual(result.summary, "repeated failure without new evidence")
        denied = denied_observations(events)
        self.assertEqual(len(denied), 3)
        distinct = {payload["data"]["args_fingerprint"] for payload in denied[:2]}
        self.assertEqual(len(distinct), 2)
        self.assertEqual(denied[1]["data"]["args_fingerprint"], denied[2]["data"]["args_fingerprint"])


class NormalGateBehaviourIsPreservedTests(unittest.TestCase):
    """§13: the repair must not make DF-01 easier at the gate's expense. Below the
    threshold, reads still execute; the BLOCKING_UNKNOWN escape hatch still
    admits; real progress still resets the discipline."""

    def test_reads_below_the_threshold_still_execute(self):
        with tempfile.TemporaryDirectory() as tmp:
            # 9 reads then a finish: never reaches the hard gate
            actor = RepeatingActor(
                [*[read("README.md") for _ in range(9)], ActorDecision(kind="propose_finish", criterion_evidence_refs={"C1": ["file:README.md"]}, rationale="done")],
                tail=ActorDecision(kind="propose_finish", criterion_evidence_refs={"C1": ["file:README.md"]}, rationale="done"),
            )
            result, events = run_fixture(tmp, actor)
        self.assertEqual(result.metrics["actionability"]["gated_reads_denied"], 0)
        self.assertEqual(denied_observations(events), [])
        self.assertNotEqual(result.summary, "repeated failure without new evidence")

    def test_blocking_unknown_is_still_admitted_past_the_gate(self):
        with tempfile.TemporaryDirectory() as tmp:
            declared = ActorDecision(
                kind="tool_call",
                name="read_file",
                args={"path": "package.py"},
                rationale="BLOCKING_UNKNOWN: whether package.py defines the symbol the anchor requires",
            )
            actor = RepeatingActor(
                [*[read("README.md") for _ in range(10)], declared],
                tail=declared,
            )
            result, events = run_fixture(tmp, actor)
        # the declared read executed (it is an explicit attempt to ground an
        # unknown), so the gate never denied it and the breaker never fired
        self.assertEqual(result.metrics["actionability"]["gated_reads_denied"], 0)
        self.assertEqual(denied_observations(events), [])
        self.assertNotEqual(result.summary, "repeated failure without new evidence")

    def test_the_denial_still_carries_the_full_repair_guidance(self):
        """§8: PC-03 must not solve the loop by deleting the explanation."""
        with tempfile.TemporaryDirectory() as tmp:
            actor = RepeatingActor([read("README.md") for _ in range(10)], tail=read("README.md"))
            _, events = run_fixture(tmp, actor)
        message = denied_observations(events)[0]["data"]["message"]
        for fragment in (
            "READ_ONLY_GATE",
            "This read was NOT executed",
            "apply_patch",
            "run_tests",
            "BLOCKING_UNKNOWN:",
            "REQUEST_INPUT",
        ):
            with self.subTest(fragment=fragment):
                self.assertIn(fragment, message)

    def test_a_real_edit_still_resets_the_discipline(self):
        """§13: a denial does not poison the run. The agent is told to act, acts,
        and the run still reaches the verifier and DONE."""
        with tempfile.TemporaryDirectory() as tmp:
            edit = ActorDecision(
                kind="tool_call",
                name="apply_patch",
                args={"changes": [{"op": "create", "path": "acted.py", "content": "def acted():\n    return True\n"}]},
            )
            finish = ActorDecision(
                kind="propose_finish",
                criterion_evidence_refs={"C1": ["file:acted.py"]},
                rationale="created the module",
            )
            actor = RepeatingActor(
                # 10 reads execute, the 11th is denied, the 12th decision is the
                # edit the denial asked for -- and it works
                [*[read("README.md") for _ in range(11)], edit, finish],
                tail=finish,
            )
            result, events = run_fixture(tmp, actor)
        self.assertEqual(result.metrics["actionability"]["gated_reads_denied"], 1)
        self.assertEqual(result.metrics["actionability"]["last_progress_kind"], "edit")
        # the denial did NOT block the run, and the verifier was reached
        self.assertEqual(result.terminal_status, "DONE", result.summary)
        self.assertEqual(
            sum(1 for event in events if event["event_type"] == "VERIFICATION"),
            1,
        )
        self.assertEqual(result.unresolved_items, [])


if __name__ == "__main__":
    unittest.main()
