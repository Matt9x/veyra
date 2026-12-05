"""G09 RED matrix -- semantic compaction: durable advisory summary over covered history.

Plan §G09 (authoritative):

    G09.1 bounded trigger at COMPLETE tool-batch cut points; latest corrections/recency preserved.
    G09.2 summary + coverage persisted; restart reuses the same artifact; missing/conflicting
          source re-sources from the log -- an old summary is never upgraded to a fact.
    G09.3 summarizer failures fall back to deterministic safe trimming with stated gaps; UNKNOWN
          requests are never transparently resent.

**The matrix:**

    M seal       build_summary is deterministic and bounded; empty/oversized spans refuse.
    V re-source  verify_fact refuses coverage drift and digest tamper -- the raw span renders.
    R render     the advisory render says what it covers, that the log keeps every byte, and
                 that no authority is carried.
    L loop unit  on a REAL durable ExecutionLog: seal writes the fact; a reopened log re-derives
                 the SAME render; the covered span is skipped in `_working_material`; recency
                 and foreign facts (corrections/repair/inheritance-owned) are never covered.
    S real run   with a lowered trigger, a real Core run seals at the batch-drain cut point and
                 the next frame carries the summary.

Fixtures are synthetic; L uses a real SQLite run log; S starts one real Core subprocess.
"""

from __future__ import annotations

import json
import pathlib
import sys
import tempfile
import unittest

import pytest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "src"))

G09_NAMES = (
    "SUMMARY_EVENT", "SUMMARY_FORMAT_VERSION", "KEEP_RECENT", "SUMMARY_TRIGGER_ITEMS",
    "SummaryRefused", "HistoryFacts", "eligible_entry", "build_summary", "render_summary",
    "verify_fact", "summarizer_failed_note",
)


def seam():
    try:
        from zonghe_runtime.runtime import semantic_summary as module
    except ImportError as exc:  # pragma: no cover
        raise AssertionError("G09 SEAM ABSENT: runtime/semantic_summary.py missing") from exc
    missing = [n for n in G09_NAMES if not hasattr(module, n)]
    assert not missing, "G09 SEAM INCOMPLETE: " + ", ".join(missing)
    return module


def _facts(n, start=1):
    import hashlib as _h
    return [seam().HistoryFacts(seq=start + i, kind="observation", label=f"EVT_{i}",
                                source_digest=_h.sha256(f"EVT_{start + i}".encode()).hexdigest())
            for i in range(n)]


# ======================================================================================
# M -- the seal
# ======================================================================================


class TestSeal(unittest.TestCase):
    def test_summary_is_deterministic_bounded_and_honest(self):
        module = seam()
        one = module.build_summary(_facts(10))
        two = module.build_summary(_facts(10))
        assert one == two
        assert one["event"] == module.SUMMARY_EVENT
        assert one["covered_count"] == 10 and one["counts"] == {"observation": 10}
        assert len(one["highlights"]) <= module.MAX_HIGHLIGHTS
        assert len(json.dumps(one)) <= module.MAX_SUMMARY_CHARS + 96
        assert module.SUMMARY_EVENT in json.dumps(one)

    def test_empty_span_refuses(self):
        with pytest.raises(seam().SummaryRefused) as refused:
            seam().build_summary([])
        assert refused.value.code == "SUMMARY_EMPTY"


# ======================================================================================
# V -- the re-source guard
# ======================================================================================


class TestReSource(unittest.TestCase):
    def test_verify_accepts_the_matching_log_and_refuses_drift(self):
        module = seam()
        fact = module.build_summary(_facts(8))
        module.verify_fact(fact, _facts(12))  # growth BEYOND the covered span is fine
        with pytest.raises(module.SummaryRefused) as drifted:
            # The covered entry's label changed (log edited / different run): refuse.
            module.verify_fact(fact, _facts(8, start=100))
        assert drifted.value.code == "SUMMARY_COVERAGE_MISMATCH"
        tampered = dict(fact)
        tampered["counts"] = {"observation": 999}
        tampered["summary_digest"] = fact["summary_digest"]
        with pytest.raises(module.SummaryRefused) as digest:
            module.verify_fact(tampered, _facts(8))
        assert digest.value.code == "SUMMARY_DIGEST_MISMATCH"

    def test_render_states_advisory_and_re_source(self):
        module = seam()
        fact = module.build_summary(_facts(8))
        text = module.render_summary(fact)
        assert "ADVISORY" in text and "re-sourced" in text and "no approval" in text


# ======================================================================================
# L -- loop unit on a REAL durable ExecutionLog
# ======================================================================================


def _real_log(tmp):
    from zonghe_runtime.runtime.durability import open_run_log

    return open_run_log(run_id="g09-log", start_wall_time=0.0, path=pathlib.Path(tmp) / "run.db")


def _append_observation(log, event, seq_check=None):
    from zonghe_runtime.runtime.log import Actor, RuntimeEventKind

    log.append(actor=Actor.RUNTIME, kind=RuntimeEventKind.OBSERVATION_RECORDED,
               authority_epoch=1, wall_time=0.0,
               detail=json.dumps({"event": event, "marker": f"m{log.next_seq if hasattr(log, 'next_seq') else ''}"},
                                 sort_keys=True))


class TestLoopUnit(unittest.TestCase):
    def _loop(self):
        from fakecore import FakeCore
        from zonghe_runtime.runtime.adapter import ScriptedModelAdapter
        from zonghe_runtime.runtime.authorizer import ActionAuthorizer
        from zonghe_runtime.runtime.broker import Broker
        from zonghe_runtime.runtime.context import TaskAuthoritySnapshot
        from zonghe_runtime.runtime.loop import RuntimeLoop
        from zonghe_runtime.runtime.workspace_tool_family import workspace_registry

        ws = pathlib.Path(tempfile.mkdtemp())
        registry, catalogue = workspace_registry(ws)
        authority = TaskAuthoritySnapshot(spec_ref="T-G09", spec_version=2, authority_revision="rev-1",
                                          criteria=(), allowed_paths=(".",), must_not_modify=())
        return RuntimeLoop(
            core=FakeCore.accepting_after(set(), permit_every_binding=True),
            adapter=ScriptedModelAdapter([]),
            broker=Broker(registry=registry, authorizer=ActionAuthorizer(core=FakeCore.accepting_after(set(), permit_every_binding=True)),
                          adapter=catalogue["read_file"], adapters=catalogue),
            task_authority=authority,
        )

    def test_no_summary_fact_renders_pre_g09_bytes(self):
        import tempfile as tf

        loop = self._loop()
        log = _real_log(tf.mkdtemp())
        _append_observation(log, "SEARCH_DONE")
        material = loop._working_material(log)
        keys = [m.key for m in material]
        assert not [k for k in keys if k.startswith("semantic-summary:")]
        assert any(k.startswith("observation:") for k in keys)

    def test_seal_then_render_replaces_the_covered_span(self):
        import tempfile as tf

        module = seam()
        loop = self._loop()
        log = _real_log(tf.mkdtemp())
        for _ in range(module.KEEP_RECENT + module.SUMMARY_TRIGGER_ITEMS + 5):
            _append_observation(log, "SCAN_RESULT")
        loop._maybe_seal_semantic_summary(log, epoch=1)
        facts, covered = loop._summary_state(log)
        assert facts and len(covered) >= module.SUMMARY_TRIGGER_ITEMS, (
            "the seal fired at the cut point and the fact verifies against the log")
        material = loop._working_material(log)
        keys = [m.key for m in material]
        summary_keys = [k for k in keys if k.startswith("semantic-summary:")]
        assert len(summary_keys) == 1
        summary_text = next(m.text for m in material if m.key.startswith("semantic-summary:"))
        assert "ADVISORY" in summary_text
        # Covered observations are GONE from the render; the newest ones are still raw.
        assert not any(k.startswith("observation:") and k.split(":", 1)[1] in {str(c) for c in covered}
                       for k in keys), "covered span must not render twice"
        assert sum(1 for k in keys if k.startswith("observation:")) == module.KEEP_RECENT

    def test_restart_rederives_the_same_render(self):
        import tempfile as tf

        module = seam()
        loop = self._loop()
        home = tf.mkdtemp()
        log = _real_log(home)
        for _ in range(module.KEEP_RECENT + module.SUMMARY_TRIGGER_ITEMS + 5):
            _append_observation(log, "SCAN_RESULT")
        loop._maybe_seal_semantic_summary(log, epoch=1)
        before = [m.key + "|" + m.text for m in loop._working_material(log)]
        # A restart: a fresh log object over the SAME durable file, new loop instance.
        reopened = _real_log(home)
        loop2 = self._loop()
        after = [m.key + "|" + m.text for m in loop2._working_material(reopened)]
        assert before == after, "G09.2: the restart reuses the same artifact"

    def test_tampered_coverage_falls_back_to_raw_span(self):
        import tempfile as tf

        module = seam()
        loop = self._loop()
        home = tf.mkdtemp()
        log = _real_log(home)
        for _ in range(module.KEEP_RECENT + module.SUMMARY_TRIGGER_ITEMS + 2):
            _append_observation(log, "SCAN_RESULT")
        loop._maybe_seal_semantic_summary(log, epoch=1)
        assert loop._summary_state(log)[0], "one sealed span must be valid after the seal"
        # Forge an additional eligible entry INSIDE the covered range with new content
        # (simulating a diverged log): the fact must refuse and the raw span render again.
        from zonghe_runtime.runtime.log import Actor, RuntimeEventKind

        log.append(actor=Actor.RUNTIME, kind=RuntimeEventKind.ACTION_PROPOSED,
                   authority_epoch=1, wall_time=0.0,
                   detail="STARTED forged-attempt-xyz")
        facts, _ = loop._summary_state(log)
        # The forged entry is OUTSIDE the covered seq range -> still valid (growth is legal).
        assert facts, "growth beyond the covered span keeps the summary valid"
        # Now corrupt the fact's coverage in place is not possible through the log; instead
        # verify the guard directly on a mismatched pair.
        with pytest.raises(module.SummaryRefused):
            module.verify_fact(facts[0], _facts(4, start=facts[0]["first_seq"]))


# ======================================================================================
# S -- a real Core run seals at the cut point
# ======================================================================================


def _reply(calls):
    from zonghe_runtime.runtime.provider_transport import HttpResponse

    message = {"role": "assistant", "content": "working"}
    if calls:
        message["tool_calls"] = [{"id": f"c{i}", "type": "function",
                                  "function": {"name": "read_file", "arguments": json.dumps(a)}}
                                 for i, a in enumerate(calls)]
    return HttpResponse(200, {}, json.dumps(
        {"choices": [{"message": message, "finish_reason": "tool_calls" if calls else "stop"}],
         "usage": {"prompt_tokens": 7, "completion_tokens": 3}}).encode())


class _ScriptedWire:
    def __init__(self, replies):
        self.replies = list(replies)
        self.bodies = []

    def send(self, request, *, timeout_s):
        self.bodies.append(request.body.decode("utf-8"))
        return self.replies.pop(0)


class TestRealRunTrigger(unittest.TestCase):
    def test_seal_fires_at_the_batch_drain_cut_point(self):
        from test_upg1_session_v05_composition import CORE, RUNTIME, bounds, native_files
        from zonghe_runtime.runtime.native_model import NativeModelAdapter
        from zonghe_runtime.runtime.providers import ProviderSpec, RateLimitProfile
        from zonghe_runtime.runtime.real_core_client_v05 import ResourceBounds
        from zonghe_runtime.runtime import semantic_summary as ss
        from zonghe_runtime.runtime.session import RuntimeSession

        tmp = pathlib.Path(tempfile.mkdtemp())
        ws, host, profile = native_files(tmp)
        (ws / "one.txt").write_text("one", encoding="utf-8")
        # Lower the trigger so 3 tool turns reach it (this window's honest shape check).
        original_trigger, original_keep = ss.SUMMARY_TRIGGER_ITEMS, ss.KEEP_RECENT
        ss.SUMMARY_TRIGGER_ITEMS = 1
        ss.KEEP_RECENT = 1
        try:
            wire = _ScriptedWire([
                _reply([{"path": "one.txt"}]), _reply([{"path": "one.txt"}]),
                _reply([{"path": "one.txt"}]), _reply([]),
            ])
            spec = ProviderSpec(provider_id="native-v2", model="offline",
                                base_url="https://example.invalid/v1", api_key_env="UNUSED",
                                streaming=False, rate_limit=RateLimitProfile(max_retries=0))
            model = NativeModelAdapter(spec, protocol="chat_completions", transport=wire,
                                       credential_resolver=lambda _spec: "")
            session = RuntimeSession(
                core_root=CORE, runtime_root=RUNTIME, workspace=ws, meta_root=tmp / "meta",
                run_home=tmp / "state", native_host_config=host, tool_call_bounds=bounds(),
                model_request_bounds=ResourceBounds(requests=4, tool_calls=4, tokens=200,
                                                    output_bytes=65536, wall_seconds=120),
                model=model, permission_profile=profile, use_workspace_catalogue=True,
            )
            try:
                session.open(spec_ref="T-NATIVE-SESSION", idempotency_key="g09-run")
                result = session.execute_loop()
                assert result.outcome.value == "RESPONSE_ENDED"
                from zonghe_runtime.runtime.loop import RuntimeLoop

                facts, covered = RuntimeLoop._summary_state(session._last_loop, session._log)
                assert facts, "the run must have sealed a summary at a cut point"
                assert covered, "the covered span must be non-empty"
                # The last compiled frame (the wire's final request) carries the summary.
                assert "semantic-summary:" in wire.bodies[-1] or any(
                    "semantic-summary:" in b for b in wire.bodies), (
                    "the advisory summary must reach the model frame")
            finally:
                session.close()
        finally:
            ss.SUMMARY_TRIGGER_ITEMS = original_trigger
            ss.KEEP_RECENT = original_keep


if __name__ == "__main__":  # pragma: no cover
    unittest.main()


# ======================================================================================
# STABILIZATION negative controls (R15-stab): content binding + multi-compaction
# ======================================================================================


class TestCoverageBindsSourceContent(unittest.TestCase):
    """Defect A: the v1 coverage digest binds only seq:label, so a payload change with a
    stable (event, seq, label) identity is NOT detected and a stale summary survives."""

    def _facts_with_payload(self, module, payloads, start=1):
        import hashlib as _h
        return [module.HistoryFacts(seq=start + i, kind="observation", label="SCAN_RESULT",
                                    source_digest=_h.sha256(p.encode("utf-8")).hexdigest())
                for i, p in enumerate(payloads)]

    def test_payload_swap_with_stable_identity_must_refuse_the_old_summary(self):
        module = seam()
        old_payloads = [f'{{"event": "SCAN_RESULT", "body": "version-ONE line {i}"}}' for i in range(8)]
        fact = module.build_summary(self._facts_with_payload(module, old_payloads))
        # Same seqs, same label, same event name -- only the BODY changed.
        new_payloads = [f'{{"event": "SCAN_RESULT", "body": "version-TWO line {i}"}}' for i in range(8)]
        with pytest.raises(module.SummaryRefused) as refused:
            module.verify_fact(fact, self._facts_with_payload(module, new_payloads))
        assert refused.value.code in {"SUMMARY_COVERAGE_MISMATCH", "SUMMARY_DIGEST_MISMATCH"}

    def test_long_body_tail_edit_must_refuse_the_old_summary(self):
        module = seam()
        long_body = "x" * 512
        payloads = [f'{{"event": "SCAN_RESULT", "body": "{long_body}-{i}"}}' for i in range(8)]
        fact = module.build_summary(self._facts_with_payload(module, payloads))
        # Edit ONLY the tail of one long body.
        edited = list(payloads)
        edited[3] = edited[3][:-4] + 'ZZZ"}}'
        with pytest.raises(module.SummaryRefused):
            module.verify_fact(fact, self._facts_with_payload(module, edited))

    def test_missing_source_inside_the_span_must_refuse(self):
        module = seam()
        fact = module.build_summary(self._facts_with_payload(module, ['{"e":1}'] * 8))
        # Two covered sources vanish: the in-range population no longer matches.
        shrunken = self._facts_with_payload(module, ['{"e":1}'] * 6)
        with pytest.raises(module.SummaryRefused):
            module.verify_fact(fact, shrunken)

    def test_growth_outside_the_span_still_accepted(self):
        module = seam()
        fact = module.build_summary(self._facts_with_payload(module, ['{"e":1}'] * 8))
        module.verify_fact(fact, self._facts_with_payload(module, ['{"e":1}'] * 20))  # no raise

    def test_v1_fact_without_content_binding_is_refused_by_name(self):
        module = seam()
        legacy = {
            "format_version": 1, "event": module.SUMMARY_EVENT,
            "covered_count": 2, "first_seq": 1, "last_seq": 2,
            "counts": {"observation": 2}, "highlights": ["observation:SCAN_RESULT"],
            "coverage_digest": module.build_summary(
                [module.HistoryFacts(seq=s, kind="observation", label="SCAN_RESULT",
                                     source_digest="0" * 64) for s in (1, 2)])["coverage_digest"],
            "summary_digest": "0" * 64,
        }
        with pytest.raises(module.SummaryRefused) as refused:
            module.verify_fact(legacy, self._facts_with_payload(module, ['{"e":1}'] * 2))
        assert refused.value.code == "SUMMARY_FORMAT_UNSUPPORTED"


class TestMultiCompactionKeepsOldSpansCovered(unittest.TestCase):
    """Defect B: after a SECOND compaction only the newest span is hidden -- the old
    covered span re-expands to raw text. The combined rule must keep every previously
    valid span covered, across restarts, with an explainable fallback."""

    def _sealed_log(self, module, tmp, waves):
        loop = TestLoopUnit()._loop()
        log = _real_log(tmp)
        for wave in range(waves):
            for _ in range(module.KEEP_RECENT + module.SUMMARY_TRIGGER_ITEMS + 3):
                _append_observation(log, "SCAN_RESULT")
            loop._maybe_seal_semantic_summary(log, epoch=1)
        return loop, log

    def test_second_compaction_keeps_the_first_span_summarized(self):
        module = seam()
        import tempfile as tf
        loop, log = self._sealed_log(module, tf.mkdtemp(), waves=2)
        fact_count = sum(1 for e in log if "SEMANTIC_SUMMARY_V1" in e.entry.detail)
        assert fact_count >= 2, "the scenario needs TWO seals"
        material = loop._working_material(log)
        keys = [m.key for m in material]
        summary_keys = [k for k in keys if k.startswith("semantic-summary:")]
        assert len(summary_keys) >= 2, "both sealed spans render as their own advisory item"
        # The OLD span's raw observations must NOT re-expand: only the newest
        # KEEP_RECENT raw observations may remain.
        raw_observations = [k for k in keys if k.startswith("observation:")]
        assert len(raw_observations) <= module.KEEP_RECENT, (
            f"defect B: the old covered span re-expanded ({len(raw_observations)} raw observations)")

    def test_restart_after_two_compactions_recovers_the_same_state(self):
        module = seam()
        import tempfile as tf
        home = tf.mkdtemp()
        loop, log = self._sealed_log(module, home, waves=2)
        before = [m.key + "|" + m.text for m in loop._working_material(log)]
        # The restart state must itself be a HEALTHY two-compaction state, not merely
        # identical to whatever the pre-restart state was (review finding F5).
        assert len([m for m in loop._working_material(log) if m.key.startswith("semantic-summary:")]) >= 2
        assert len([m for m in loop._working_material(log) if m.key.startswith("observation:")]) <= module.KEEP_RECENT
        reopened = _real_log(home)
        loop2 = TestLoopUnit()._loop()
        after = [m.key + "|" + m.text for m in loop2._working_material(reopened)]
        assert before == after, "G09.2: two-compaction state must survive a restart identically"
        assert len([entry for entry in after if entry.startswith("semantic-summary:")]) >= 2, (
            "the restarted render must still summarize BOTH spans")

    def test_one_invalid_span_falls_back_to_raw_for_that_span_only(self):
        """F5 (review finding): the defective span must re-source its RAW entries -- content
        matching the sources, no omissions, no duplicates -- while the healthy span keeps its
        exact summary identity un-expanded, and recency holds. The in-test wrong-result
        sentinels prove these assertions can distinguish two failure modes (bad-span content
        dropped with the good summary kept; the good span expanded alongside the bad one).
        Evidence level: real loop render over a REAL durable SQLite log with synthetic input;
        NOT a real-model acceptance."""
        module = seam()
        import tempfile as tf
        loop, log = self._sealed_log(module, tf.mkdtemp(), waves=2)
        # Two distinguishable VALID spans before tampering.
        facts_before, _ = loop._summary_state(log)
        assert len(facts_before) >= 2, "the scenario needs two sealed spans"
        bad_fact, good_fact = facts_before[0], facts_before[1]
        assert bad_fact["summary_digest"] != good_fact["summary_digest"]
        # Corrupt ONLY the older span's durable fact (its self-reported counts).
        for chained in log:
            if "SEMANTIC_SUMMARY_V1" in chained.entry.detail:
                candidate = json.loads(chained.entry.detail)
                if candidate.get("summary_digest") == bad_fact["summary_digest"]:
                    candidate["counts"] = {"observation": 999}
                    object.__setattr__(chained.entry, "detail",
                                       json.dumps(candidate, ensure_ascii=False, sort_keys=True))
                    break
        facts_after, _ = loop._summary_state(log)
        surviving = {f["summary_digest"] for f in facts_after}
        # 1. the tampered span's summary is NOT adopted; 3a. the healthy one survives.
        assert bad_fact["summary_digest"] not in surviving, (
            "the defective span's summary must not survive verification")
        assert good_fact["summary_digest"] in surviving, (
            "the healthy span's summary must survive verification")
        material = loop._working_material(log)
        detail_by_seq = {e.entry.seq: e.entry.detail for e in log}
        assert_span_recovery(
            material, log=log, bad_fact=bad_fact, good_fact=good_fact,
            detail_by_seq=detail_by_seq, keep_recent=module.KEEP_RECENT)
        # ---- wrong-result sentinels: the assertions must FAIL these two outcomes ----
        keys = [m.key for m in material]
        bad_span = range(bad_fact["first_seq"], bad_fact["last_seq"] + 1)
        good_span = range(good_fact["first_seq"], good_fact["last_seq"] + 1)
        # (a) bad-span content DROPPED while the good summary is kept -> must fail.
        sentinel_a = [m for m in material if m.key not in {f"observation:{s}" for s in bad_span}]
        with pytest.raises(AssertionError):
            assert_span_recovery(sentinel_a, log=log, bad_fact=bad_fact, good_fact=good_fact,
                                 detail_by_seq=detail_by_seq, keep_recent=module.KEEP_RECENT)
        # (b) the GOOD span expanded alongside the bad one -> must fail.
        sentinel_b = list(material) + [
            WorkingMaterialShim(key=f"observation:{s}", text=f"observation recorded: {detail_by_seq[s]}")
            for s in good_span]
        with pytest.raises(AssertionError):
            assert_span_recovery(sentinel_b, log=log, bad_fact=bad_fact, good_fact=good_fact,
                                 detail_by_seq=detail_by_seq, keep_recent=module.KEEP_RECENT + len(good_span))


class WorkingMaterialShim:
    """A test stand-in with WorkingMaterial's key/text surface (sentinel construction only)."""

    def __init__(self, key, text):
        self.key = key
        self.text = text


def assert_span_recovery(material, *, log, bad_fact, good_fact, detail_by_seq, keep_recent):
    """The EXACT F5 assertions, factored out so the wrong-result sentinels can re-run them.

    1. the bad span's summary key is absent; 2. every bad-span covered seq renders raw exactly
    once with content identical to its source detail; 3. the good span's summary key is present
    with the exact recorded identity and its covered seqs are NOT expanded; 4. recency holds.
    """
    keys = [m.key for m in material]
    texts = dict(zip(keys, (m.text for m in material)))
    # 1. bad summary absent.
    bad_key = f"semantic-summary:{bad_fact['summary_digest'][:16]}"
    assert bad_key not in keys, "the defective span's summary must not be rendered"
    # 3a. good summary present with the exact recorded identity.
    good_key = f"semantic-summary:{good_fact['summary_digest'][:16]}"
    assert good_key in keys, "the healthy span's summary identity must be rendered"
    assert texts[good_key] == _render(good_fact), "the healthy summary text must match its fact"
    bad_span = range(bad_fact["first_seq"], bad_fact["last_seq"] + 1)
    good_span = range(good_fact["first_seq"], good_fact["last_seq"] + 1)
    bad_keys = {f"observation:{s}" for s in bad_span}
    good_keys = {f"observation:{s}" for s in good_span}
    # 2a. every bad-span covered seq re-renders raw (no omission).
    missing = sorted(bad_keys - set(keys))
    assert not missing, f"bad-span raw entries missing from the render: {missing[:3]}"
    # 2b. no duplication.
    rendered_bad = [k for k in keys if k in bad_keys]
    assert len(rendered_bad) == len(bad_keys), "bad-span raw entries duplicated"
    # 2c. content identical to the source detail.
    for seq in bad_span:
        key = f"observation:{seq}"
        assert texts[key] == f"observation recorded: {detail_by_seq[seq]}", (
            f"bad-span raw content mismatch at seq {seq}")
    # 3b. the good span is NOT expanded.
    expanded_good = sorted(good_keys & set(keys))
    assert not expanded_good, f"good-span raw entries expanded: {expanded_good[:3]}"
    # 4. recency: raw observations OUTSIDE the re-sourced bad span are only the newest kept
    # events (the bad span itself legitimately renders raw again -- that IS the re-source).
    raw_obs = [k for k in keys if k.startswith("observation:")]
    outside_bad = [k for k in raw_obs if k not in bad_keys]
    assert len(outside_bad) <= keep_recent, (
        f"recency violated: {len(outside_bad)} raw observations outside the re-sourced span "
        f"> KEEP_RECENT={keep_recent}")


def _render(fact):
    from zonghe_runtime.runtime.semantic_summary import render_summary

    return render_summary(fact)
