"""G10-B1 bounded splice mechanism; synthetic/local, no provider calls."""
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from zonghe_runtime.runtime import native_paths
from zonghe_runtime.runtime.native_edit_journal import NativeEditJournal
from zonghe_runtime.runtime.tools import ToolInvocation
from zonghe_runtime.runtime.workspace_tool_family import ApplyPatchAdapter


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def source_id(relative, state, raw):
    identity = tuple(str(getattr(state, key)) for key in
                     ("st_dev", "st_ino", "st_size", "st_mtime_ns"))
    return "native-source-v1:" + sha(json.dumps((relative, identity, sha(raw)),
                                                separators=(",", ":")).encode())


def adapters(root, **limits):
    policy = native_paths.NativePathPolicy(root, (".",), (".",), **limits)
    reader = native_paths.NativeReadFileAdapter(workspace_root=root, policy=policy)
    writer = native_paths.NativeWriteAdapter(workspace_root=root, policy=policy,
                                             wrapped=ApplyPatchAdapter(workspace_root=root))
    return reader, writer


def invoke(writer, args):
    return writer.invoke(ToolInvocation("splice-local", "apply_patch", "synthetic", args))


def args_from_disk(root, *, relative="answer.txt", **changes):
    target = root / relative
    raw = target.read_bytes()
    args = dict(op="splice", path=relative, expected_sha256=sha(raw),
                expected_source_id=source_id(relative, target.stat(), raw),
                start_byte=0, delete_bytes=0, content="new")
    args.update(changes)
    return args


def journal_writer(tmp_path, *, run_id):
    """A writer wired to a real host-private edit journal with a captured preimage."""
    policy = native_paths.NativePathPolicy(tmp_path, (".",), (".",))
    journal = NativeEditJournal(str(tmp_path / "journal" / "edits.json"),
                                policy=lambda: policy, task_id="g10-b2", run_id=run_id)
    journal.capture_before(tmp_path, ["answer.txt"], "apply_patch")
    writer = native_paths.NativeWriteAdapter(workspace_root=tmp_path, policy=policy,
                                             wrapped=ApplyPatchAdapter(workspace_root=tmp_path),
                                             journal=journal)
    return journal, writer


def inject_at_publication(monkeypatch, target, mutate):
    """Run mutate() inside the final-check-to-publish gap, just before the real replace."""
    real = native_paths.os.replace
    def injected(src, dst, **kwargs):
        if Path(dst) == target:mutate()
        return real(src, dst, **kwargs)
    monkeypatch.setattr(native_paths.os, "replace", injected)


def test_actual_page_identity_drives_middle_splice_with_literal_unrelated_bytes(tmp_path):
    before = b"\xef\xbb\xbf" + b"x" * 80000 + "bad中🙂\r\n".encode() + b"\0tail\nend"
    target = tmp_path / "answer.txt"; target.write_bytes(before)
    reader, writer = adapters(tmp_path)
    page = reader.invoke(ToolInvocation("read-page", "read_file", "synthetic",
        dict(path="answer.txt", mode="page_v1", offset=80003, limit_bytes=32)))
    assert not page.failed, page.payload
    data = json.loads(page.payload)
    assert data["source_id"] == source_id("answer.txt", target.stat(), before)
    args = dict(op="splice", path="answer.txt", expected_sha256=data["source_sha256"],
                expected_source_id=data["source_id"], start_byte=data["byte_start"],
                delete_bytes=3, content="good")
    result = invoke(writer, args)
    assert not result.failed, result.payload
    expected = before[:80003] + b"good" + before[80006:]
    assert target.read_bytes() == expected
    assert target.read_bytes()[:80003] == before[:80003]
    assert target.read_bytes()[80007:] == before[80006:]
    assert json.loads(result.payload) == dict(path="answer.txt", op="splice",
        before_sha256=sha(before), after_sha256=sha(expected))
    assert result.affected_paths == ("answer.txt",)


def test_four_mib_splice_preserves_other_bytes_and_journal_reopens(tmp_path):
    size = 4 * 1024 * 1024
    middle = size // 2
    before = b"x" * middle + b"old" + b"z" * (middle - 3)
    target = tmp_path / "answer.txt"
    target.write_bytes(before)
    reader, writer = adapters(tmp_path, max_file_bytes=size, max_input_bytes=2 * (size + 1))
    policy = reader.policy
    journal_path = tmp_path / "private" / "journal.json"
    journal = NativeEditJournal(journal_path, policy=lambda: policy, task_id="large", run_id="run")
    writer.journal = journal
    journal.capture_before(tmp_path, ["answer.txt"], "apply_patch")
    page = reader.invoke(ToolInvocation("read-middle", "read_file", "synthetic",
        dict(path="answer.txt", mode="page_v1", offset=middle, limit_bytes=3)))
    assert not page.failed, page.payload
    data = json.loads(page.payload)
    result = invoke(writer, dict(op="splice", path="answer.txt", start_byte=middle, delete_bytes=3,
        content="new", expected_sha256=data["source_sha256"], expected_source_id=data["source_id"]))
    assert not result.failed, result.payload
    assert target.read_bytes() == before[:middle] + b"new" + before[middle + 3:]
    journal.mark_applied(tmp_path, ["answer.txt"])
    restored = NativeEditJournal(journal_path, policy=lambda: policy, task_id="large", run_id="run")
    plan = restored.rollback_preview()
    assert plan["state"] == "READY"
    assert restored.rollback_operations(plan["planId"], plan["digest"])[0][1] == before


@pytest.mark.parametrize("start,deleted,content,expected", [
    (0, 0, "x", b"xabc"), (1, 1, "", b"ac"), (1, 1, "中", "a中c".encode()),
    (0, 3, "", b""), (3, 0, "\r\n\0", b"abc\r\n\0"), (1, 1, "b", b"abc")])
def test_insert_delete_replace_and_known_noop_preserve_byte_semantics(tmp_path, start, deleted, content, expected):
    target = tmp_path / "answer.txt"; target.write_bytes(b"abc")
    _, writer = adapters(tmp_path)
    result = invoke(writer, args_from_disk(tmp_path, start_byte=start, delete_bytes=deleted, content=content))
    assert not result.failed, result.payload
    assert target.read_bytes() == expected
    assert json.loads(result.payload)["after_sha256"] == sha(expected)


@pytest.mark.parametrize("change", [
    dict(start_byte=True), dict(start_byte=-1), dict(start_byte=1.0), dict(start_byte="1"),
    dict(delete_bytes=True), dict(delete_bytes=-1), dict(delete_bytes=1.0),
    dict(start_byte=99), dict(start_byte=2, delete_bytes=99),
    dict(expected_sha256="f" * 64), dict(expected_sha256="a" * 32),
    dict(expected_source_id="native-source-v1:" + "f" * 64), dict(expected_source_id="f" * 64),
    dict(content="\ud800"), dict(content=3), dict(content=None), dict(content="", delete_bytes=0),
    dict(extra="permission"), dict(start_byte=2), dict(start_byte=1, delete_bytes=1)])
def test_invalid_preconditions_refuse_before_any_temp_or_target_mutation(tmp_path, monkeypatch, change):
    target = tmp_path / "answer.txt"; before = "a🙂z".encode(); target.write_bytes(before)
    _, writer = adapters(tmp_path)
    def forbidden(*args, **kwargs):
        raise AssertionError("invalid splice reached temp creation")
    monkeypatch.setattr(native_paths.tempfile, "mkstemp", forbidden)
    result = invoke(writer, args_from_disk(tmp_path, **change))
    assert result.failed and not result.outcome_unknown
    assert target.read_bytes() == before


@pytest.mark.parametrize("missing", ["expected_sha256", "expected_source_id", "start_byte", "delete_bytes", "content"])
def test_all_splice_preconditions_are_required(tmp_path, monkeypatch, missing):
    target = tmp_path / "answer.txt"; target.write_bytes(b"abc")
    _, writer = adapters(tmp_path)
    args = args_from_disk(tmp_path); args.pop(missing)
    result = invoke(writer, args)
    assert result.failed and target.read_bytes() == b"abc"


@pytest.mark.parametrize("relative", ["/answer.txt", r"\answer.txt", r"\\server\share\answer.txt",
    r"C:answer.txt", r"C:\answer.txt", "answer.txt:stream", "../answer.txt", "a/../answer.txt"])
def test_splice_explicitly_refuses_nonrelative_unc_ads_and_parent_paths(tmp_path, relative):
    target = tmp_path / "answer.txt"; target.write_bytes(b"abc")
    _, writer = adapters(tmp_path)
    result = invoke(writer, args_from_disk(tmp_path, path=relative))
    assert result.failed and target.read_bytes() == b"abc"


def test_absolute_existing_target_is_refused_even_inside_write_scope(tmp_path):
    target = tmp_path / "answer.txt"; target.write_bytes(b"abc")
    _, writer = adapters(tmp_path)
    result = invoke(writer, args_from_disk(tmp_path, path=str(target)))
    assert result.failed and target.read_bytes() == b"abc"


def test_stale_bytes_and_same_bytes_replaced_identity_refuse(tmp_path):
    target = tmp_path / "answer.txt"; target.write_bytes(b"aaa")
    _, writer = adapters(tmp_path)
    args = args_from_disk(tmp_path)
    target.write_bytes(b"bbb")
    assert invoke(writer, args).failed and target.read_bytes() == b"bbb"
    args = args_from_disk(tmp_path)
    replacement = tmp_path / "replacement.txt"; replacement.write_bytes(b"bbb")
    os.replace(replacement, target)
    assert args["expected_source_id"] != source_id("answer.txt", target.stat(), b"bbb")
    assert invoke(writer, args).failed and target.read_bytes() == b"bbb"


def test_complete_source_must_be_valid_utf8_and_regular_before_body_read(tmp_path, monkeypatch):
    target = tmp_path / "answer.txt"; target.write_bytes(b"valid\n\xfftail")
    _, writer = adapters(tmp_path)
    result = invoke(writer, args_from_disk(tmp_path))
    assert result.failed and not result.outcome_unknown and target.read_bytes() == b"valid\n\xfftail"
    target.unlink(); target.mkdir()
    def forbidden(*args, **kwargs):
        raise AssertionError("nonregular file body was opened")
    monkeypatch.setattr(native_paths, "verified_read", forbidden)
    args = dict(op="splice", path="answer.txt", expected_sha256="a" * 64,
        expected_source_id="native-source-v1:" + "a" * 64, start_byte=0, delete_bytes=0, content="x")
    assert invoke(writer, args).failed and target.is_dir()


def test_two_own_source_reads_include_eof_sentinel_in_input_plan(tmp_path, monkeypatch):
    target = tmp_path / "answer.txt"; raw = b"abc"; target.write_bytes(raw)
    args = args_from_disk(tmp_path, start_byte=1, delete_bytes=1, content="x")
    original = native_paths.verified_read; reads = []
    @contextmanager
    def counting(*args, **kwargs):
        assert kwargs.get("buffering") == 0, "own input bound must reach unbuffered IO"
        with original(*args, **kwargs) as stream:
            class Counted:
                def read(self, size):
                    value = stream.read(size); reads.append((size, len(value))); return value
                def __getattr__(self, name):
                    return getattr(stream, name)
            yield Counted()
    monkeypatch.setattr(native_paths, "verified_read", counting)
    _, writer = adapters(tmp_path, max_input_bytes=2 * (len(raw) + 1) - 1)
    refused = invoke(writer, args)
    assert refused.failed and not refused.outcome_unknown and reads == []
    assert target.read_bytes() == raw
    _, writer = adapters(tmp_path, max_input_bytes=2 * (len(raw) + 1))
    result = invoke(writer, args)
    assert not result.failed, result.payload
    assert reads == [(len(raw) + 1, len(raw)), (len(raw) + 1, len(raw))]
    assert target.read_bytes() == b"axc"


def test_source_and_result_file_limits_do_not_increase(tmp_path):
    target = tmp_path / "answer.txt"; target.write_bytes(b"abcd")
    args = args_from_disk(tmp_path, content="x")
    _, writer = adapters(tmp_path, max_file_bytes=3)
    assert invoke(writer, args).failed and target.read_bytes() == b"abcd"
    _, writer = adapters(tmp_path, max_file_bytes=4)
    assert invoke(writer, args).failed and target.read_bytes() == b"abcd"


def test_protected_private_and_hardlinked_sources_remain_denied(tmp_path):
    target = tmp_path / "answer.txt"; target.write_bytes(b"abc")
    args = args_from_disk(tmp_path)
    for options in (dict(must_not_modify=("answer.txt",)), dict(host_private_paths=("answer.txt",))):
        _, writer = adapters(tmp_path, **options)
        assert invoke(writer, args).failed and target.read_bytes() == b"abc"
    os.link(target, tmp_path / "same.txt")
    assert target.stat().st_nlink > 1
    _, writer = adapters(tmp_path)
    assert invoke(writer, args).failed and target.read_bytes() == b"abc"


def test_final_observed_conflict_retains_unknown_after_temp_started(tmp_path, monkeypatch):
    target = tmp_path / "answer.txt"; target.write_bytes(b"aaa")
    _, writer = adapters(tmp_path); args = args_from_disk(tmp_path)
    original = native_paths.tempfile.mkstemp
    def external_write(*a, **kw):
        answer = original(*a, **kw); target.write_bytes(b"external"); return answer
    monkeypatch.setattr(native_paths.tempfile, "mkstemp", external_write)
    result = invoke(writer, args)
    assert result.failed and result.outcome_unknown
    assert target.read_bytes() == b"external" and result.affected_paths == ("answer.txt",)


def test_splice_fsync_failure_is_unknown_and_does_not_replace_target(tmp_path, monkeypatch):
    target = tmp_path / "answer.txt"; target.write_bytes(b"abc")
    _, writer = adapters(tmp_path)
    def fail(*args):
        raise OSError("synthetic fsync failure")
    monkeypatch.setattr(native_paths.os, "fsync", fail)
    result = invoke(writer, args_from_disk(tmp_path))
    assert result.failed and result.outcome_unknown and target.read_bytes() == b"abc"


def test_publication_window_external_write_is_caught_not_settled_applied(tmp_path, monkeypatch):
    """G10-B2: the write happens one step later than the B1 injection — at publication itself,
    inside the recheck->replace gap — so only a publish-time observation can catch it."""
    target = tmp_path / "answer.txt"; target.write_bytes(b"aaa")
    args = args_from_disk(tmp_path)
    journal, writer = journal_writer(tmp_path, run_id="publication-window")
    inject_at_publication(monkeypatch, target, lambda: target.write_bytes(b"external"))
    result = invoke(writer, args)
    assert result.failed and result.outcome_unknown
    assert "NATIVE_PATCH_PREIMAGE_RACED" in result.payload
    assert result.affected_paths == ("answer.txt",)
    assert result.effect_receipt.startswith("native_patch_uncertain:")
    item, = journal.change_view()["items"]
    assert item["state"] != "APPLIED"


def test_replace_op_publication_window_race_is_caught(tmp_path, monkeypatch):
    target = tmp_path / "answer.txt"; target.write_bytes(b"abc")
    _, writer = adapters(tmp_path)
    inject_at_publication(monkeypatch, target, lambda: target.write_bytes(b"external"))
    result = invoke(writer, dict(op="replace", path="answer.txt", content="new"))
    assert result.failed and result.outcome_unknown
    assert "NATIVE_PATCH_PREIMAGE_RACED" in result.payload
    assert result.affected_paths == ("answer.txt",)


def test_delete_op_publication_window_race_is_caught(tmp_path, monkeypatch):
    target = tmp_path / "answer.txt"; target.write_bytes(b"abc")
    _, writer = adapters(tmp_path)
    real = native_paths.os.unlink
    def external_at_deletion(path, **kwargs):
        if Path(path) == target:target.write_bytes(b"external")
        return real(path, **kwargs)
    monkeypatch.setattr(native_paths.os, "unlink", external_at_deletion)
    result = invoke(writer, dict(op="delete", path="answer.txt"))
    assert result.failed and result.outcome_unknown
    assert "NATIVE_PATCH_PREIMAGE_RACED" in result.payload


def test_post_replace_witness_mismatch_reports_race_and_journal_stays_unknown(tmp_path, monkeypatch):
    target = tmp_path / "answer.txt"; target.write_bytes(b"aaa")
    args = args_from_disk(tmp_path)
    journal, writer = journal_writer(tmp_path, run_id="witness-mismatch")
    def append_external():
        with target.open("ab") as stream:stream.write(b"EXTERNAL")
    inject_at_publication(monkeypatch, target, append_external)
    result = invoke(writer, args)
    assert result.failed and result.outcome_unknown
    assert "NATIVE_PATCH_PREIMAGE_RACED" in result.payload
    item, = journal.change_view()["items"]
    assert item["state"] == "UNKNOWN" and item["beforeSha"] == sha(b"aaa")
    leftovers = [p.name for p in target.parent.iterdir()
                 if p.name.startswith((".zonghe-witness-", ".zonghe-patch-"))]
    assert leftovers == []  # witness/temp cleanup covers failure paths, not just clean runs


def test_target_swapped_after_witness_link_refuses_without_publishing(tmp_path, monkeypatch):
    target = tmp_path / "answer.txt"; target.write_bytes(b"aaa")
    intruder = tmp_path / "intruder.txt"; intruder.write_bytes(b"external")
    _, writer = adapters(tmp_path)
    real_link = native_paths.os.link
    def swap_after_witness(src, dst, **kwargs):
        real_link(src, dst, **kwargs)
        if Path(src) == target:os.replace(intruder, target)
    monkeypatch.setattr(native_paths.os, "link", swap_after_witness)
    result = invoke(writer, args_from_disk(tmp_path))
    assert result.failed and result.outcome_unknown
    assert "WRITE_PREIMAGE_CHANGED" in result.payload
    assert target.read_bytes() == b"external"


def test_clean_splice_still_applies_and_leaves_no_witness_temp_behind(tmp_path):
    target = tmp_path / "answer.txt"; target.write_bytes(b"abc")
    _, writer = adapters(tmp_path)
    result = invoke(writer, args_from_disk(tmp_path))
    assert not result.failed, result.payload
    assert json.loads(result.payload) == dict(path="answer.txt", op="splice",
        before_sha256=sha(b"abc"), after_sha256=sha(b"newabc"))
    assert target.read_bytes() == b"newabc"
    assert target.stat().st_nlink == 1
    assert [entry.name for entry in tmp_path.iterdir()] == ["answer.txt"]


def test_clean_splice_with_journal_still_applies(tmp_path):
    target = tmp_path / "answer.txt"; target.write_bytes(b"abc")
    _, writer = journal_writer(tmp_path, run_id="clean-run")
    result = invoke(writer, args_from_disk(tmp_path))
    assert not result.failed, result.payload
    assert target.read_bytes() == b"newabc"


def test_source_identity_helper_preserves_existing_page_algorithm_golden_vectors(tmp_path):
    helper = getattr(native_paths, "_native_source_id_v1", None)
    assert callable(helper), "G10-B1 must reuse the actual page_v1 source identity helper"
    state = SimpleNamespace(st_dev=2**63 + 1, st_ino=2**63 + 7, st_size=123, st_mtime_ns=2**64 + 19)
    raw = "中\r\n".encode()
    assert helper("src/中.py", state, sha(raw)) == source_id("src/中.py", state, raw)
    assert helper("src/A.py", state, sha(raw)) != helper("src/a.py", state, sha(raw))


def test_catalog_exposes_bounded_splice_preconditions_without_making_them_global_required():
    from zonghe_runtime.runtime.tool_catalog import build_catalog
    descriptor = build_catalog().get("apply_patch")
    args = {item.name: item for item in descriptor.arguments}
    assert {"expected_sha256", "expected_source_id", "start_byte", "delete_bytes"} <= args.keys()
    assert all(not args[name].required for name in ("expected_sha256", "expected_source_id", "start_byte", "delete_bytes"))
    assert "splice" in args["op"].description


def actual_core_consumer(tmp_path, monkeypatch, mode):
    """Real Core/Broker/journal with a fixture that requires actual wire observations."""
    import sqlite3
    from test_upg1_session_v05_composition import native_files, CORE, RUNTIME
    from test_upg2_native_model_v2 import reply
    from zonghe_runtime.runtime.native_model import NativeModelAdapter
    from zonghe_runtime.runtime.provider_transport import HttpResponse
    from zonghe_runtime.runtime.providers import ProviderSpec, RateLimitProfile
    from zonghe_runtime.runtime.real_core_client_v05 import ResourceBounds
    from zonghe_runtime.runtime.session import RuntimeSession
    monkeypatch.delenv("ZONGHE_RUN_HOME", raising=False)
    workspace, host_path, profile = native_files(tmp_path)
    target = workspace / "src/answer.py"; target.parent.mkdir()
    before = b"\xef\xbb\xbf" + b"x" * 80000 + "bad中🙂\r\n".encode() + b"y" * 16000 + b"\0tail"
    target.write_bytes(before)
    checker = workspace / "checks.py"; checker.write_bytes(b"protected checker\r\n")
    checker_sha = sha(checker.read_bytes())
    config = json.loads(host_path.read_text(encoding="utf-8"))
    config["draft"] = dict(draft_id="g10-splice-" + mode, schema_version=3,
        user_intent="Edit one bounded byte range", repo_root=str(workspace),
        request=dict(value="Edit one bounded byte range", origin="user", source_text="synthetic local consumer"),
        success_conditions=[dict(value=dict(criterion_id="review", description="Owner reviews output",
            evidence_method="human_review", evidence_paths=["checks.py"]), origin="trusted_template",
            source_text="explicit owner review; not automatic acceptance")],
        allowed_paths=[dict(value="src/answer.py", origin="trusted_template", source_text="only synthetic editable file")],
        verification_plan=[], supersedes_revision=None)
    config["capabilities"] = ["read", "write"]
    config["tool_effects"] = dict(read_file="PURE_READ", apply_patch="RECONCILABLE_WRITE")
    artifacts = tmp_path / "state/artifacts"; artifacts.mkdir(parents=True)
    config["artifact_root"] = str(artifacts)
    host_path.write_text(json.dumps(config), encoding="utf-8")
    profile.write_text(json.dumps(dict(policy_version="v2", rules=[dict(capabilities=["read", "write"],
        authorization="allow")])), encoding="utf-8")
    read_path = "checks.py" if mode == "protected" else "src/answer.py"
    offset = 0 if mode == "protected" else 80003
    external = before[:offset] + b"USER" + before[offset+3:]
    class ObservingTransport:
        def __init__(self):
            self.requests = []; self.page = None; self.receipt = None; self.tool_messages = []
            self.identity_after_replace = None
        def send(self, request, *, timeout_s):
            self.requests.append(request)
            messages = json.loads(request.body)["messages"]
            tools = [item for item in messages if item.get("role") == "tool"]
            if len(self.requests) == 1:
                assert not tools
                response = reply("chat_completions", calls=(("read_file",
                    dict(path=read_path, mode="page_v1", offset=offset, limit_bytes=128)),))
            elif self.page is None:
                assert len(tools) == 1, "splice proposal requires the actual read tool result"
                self.tool_messages.append(tools[-1]); self.page = json.loads(tools[-1]["content"])
                expected = checker.read_bytes() if mode == "protected" else before
                assert self.page["source_sha256"] == sha(expected)
                assert self.page["text"].encode() == expected[offset:self.page["byte_end"]]
                assert self.page["text"].startswith("protected" if mode == "protected" else "bad中🙂\r\n")
                args = dict(op="splice", path=read_path, expected_sha256=self.page["source_sha256"],
                    expected_source_id=self.page["source_id"], start_byte=self.page["byte_start"],
                    delete_bytes=3, content="good")
                if mode == "pre_core_stale":target.write_bytes(external)
                elif mode == "same_bytes_identity":
                    replacement = tmp_path / "same-bytes-identity.txt"; replacement.write_bytes(before)
                    os.replace(replacement, target)
                    self.identity_after_replace = source_id("src/answer.py", target.stat(), target.read_bytes())
                    assert target.read_bytes() == before
                    assert self.identity_after_replace != self.page["source_id"], "fixture must really change file identity"
                response = reply("chat_completions", calls=(("apply_patch", args),))
            else:
                assert len(tools) == 1, "final turn requires the real splice result/refusal"
                self.tool_messages.append(tools[-1]); self.receipt = tools[-1]["content"]
                if mode == "positive":
                    receipt = json.loads(self.receipt)
                    assert receipt == dict(path="src/answer.py", op="splice", before_sha256=sha(before),
                        after_sha256=sha(before[:offset] + b"good" + before[offset+3:]))
                else:
                    assert "REFUSED" in self.receipt or "REFUSAL" in self.receipt or "refused" in self.receipt
                response = reply("chat_completions", text="synthetic consumer observed result")
            return HttpResponse(200, {}, json.dumps(response).encode())
    transport = ObservingTransport()
    model = NativeModelAdapter(ProviderSpec(provider_id="g10-splice-local", model="synthetic",
        base_url="https://example.invalid/v1", api_key_env="UNUSED",
        rate_limit=RateLimitProfile(max_retries=0)), transport=transport, credential_resolver=lambda _: "")
    session = RuntimeSession(core_root=CORE, runtime_root=RUNTIME, workspace=workspace,
        meta_root=tmp_path/"meta", run_home=tmp_path/"state", native_host_config=host_path,
        model=model, model_request_bounds=ResourceBounds(requests=1, tool_calls=0, tokens=50,
            output_bytes=8192, wall_seconds=30), tool_call_bounds=ResourceBounds(requests=0,
            tool_calls=1, tokens=0, output_bytes=2048, wall_seconds=30), permission_profile=profile,
        use_workspace_catalogue=True, enable_edit_journal=True)
    report = dict(mode=mode, provider="SYNTHETIC_NO_NETWORK", actual_core=True,
        fixture_root=str(tmp_path), before_sha256=sha(before), parent_gap_status="OPEN")
    try:
        session.open(spec_ref="T-NATIVE-SESSION", idempotency_key="g10-splice-" + mode)
        writer = session.broker.adapters["apply_patch"]
        if mode == "post_core_stale":
            original = writer._splice
            def change_after_outer_journal_guard(invocation, policy, selected):
                target.write_bytes(external)
                return original(invocation, policy, selected)
            monkeypatch.setattr(writer, "_splice", change_after_outer_journal_guard)
        result = session.execute_loop()
        report.update(outcome=result.outcome.value, termination_reason=result.termination_reason,
            core_decision=result.core_decision is not None,
            run_id=session.run_id, patch_adapter_calls=len(writer.invocations),
            identity_after_replace=transport.identity_after_replace,
            model_fixture_requests=len(transport.requests), tool_messages=transport.tool_messages,
            budget=session.core.budget_view(), journal=session.edit_journal.change_view(),
            target_after_sha256=sha(target.read_bytes()), checker_unchanged=sha(checker.read_bytes()) == checker_sha,
            prefix_unchanged=target.read_bytes()[:offset] == before[:offset],
            suffix_unchanged=target.read_bytes()[offset+4:] == before[offset+3:])
        facts = [linked.entry.attempt.core_settlement for linked in session.log.entries
            if linked.entry.attempt is not None and linked.entry.attempt.core_settlement is not None
            and linked.entry.attempt.core_settlement.tool_id == "apply_patch"]
        report["patch_settlement_facts"] = [fact.to_payload() for fact in facts]
        database, = (tmp_path / "meta").rglob("authority-v05.sqlite3")
        with sqlite3.connect(database) as db:
            db.row_factory = sqlite3.Row
            report["authority_schema"] = json.loads(db.execute("SELECT authority FROM tasks").fetchone()[0])["schema_version"]
            report["core_effects"] = [dict(row) for row in db.execute("SELECT * FROM effect_bindings")]
            report["core_reservations"] = [dict(row) for row in db.execute("SELECT * FROM reservations")]
        return report, target.read_bytes(), before, external
    except Exception as exc:
        report.update(fixture_failure=type(exc).__name__, failure=str(exc))
        raise
    finally:
        session.close()
        output = os.environ.get("G10_B1_EVIDENCE_DIR")
        if output:
            destination = Path(output); destination.mkdir(parents=True, exist_ok=True)
            (destination / (mode + ".json")).write_text(json.dumps(report, ensure_ascii=True, indent=2), encoding="utf-8")


@pytest.mark.parametrize("mode", ["positive", "pre_core_stale", "post_core_stale", "protected", "same_bytes_identity"])
def test_real_schema3_core_broker_and_journal_consume_splice_or_refuse_precisely(tmp_path, monkeypatch, mode):
    report, actual, before, external = actual_core_consumer(tmp_path, monkeypatch, mode)
    core_refused = mode in {"pre_core_stale", "protected", "same_bytes_identity"}
    assert report["outcome"] == ("STOPPED_FOR_SAFETY" if core_refused else "RESPONSE_ENDED")
    assert report["core_decision"] is False and report["authority_schema"] == 3
    assert report["model_fixture_requests"] == (2 if core_refused else 3)
    assert report["checker_unchanged"]
    assert all(json.loads(row["settlement"])["outcome_certainty"] == "known"
               for row in report["core_reservations"])
    if mode == "positive":
        assert actual == before[:80003] + b"good" + before[80006:]
        assert report["prefix_unchanged"] and report["suffix_unchanged"]
        assert report["patch_adapter_calls"] == 1
        item, = report["journal"]["items"]
        assert item["state"] == "APPLIED" and item["beforeSha"] == sha(before)
        assert item["afterSha"] == item["currentSha"] == sha(actual)
        fact, = report["patch_settlement_facts"]
        assert fact["core_settlement_state"] == "SETTLED" and fact["core_outcome"] == "applied"
        assert fact["usage_outcome_certainty"] == "known"
        assert report["budget"]["occupied"]["tool_calls"] == 2
    elif mode == "post_core_stale":
        assert actual == external and report["patch_adapter_calls"] == 1
        fact, = report["patch_settlement_facts"]
        assert fact["core_settlement_state"] == "SETTLED" and fact["core_outcome"] == "not_applied"
        assert fact["usage_outcome_certainty"] == "known"
        assert report["budget"]["occupied"]["tool_calls"] == 2
        assert report["journal"]["items"][0]["state"] == "UNKNOWN"
    else:
        assert actual == (external if mode == "pre_core_stale" else before)
        assert report["patch_adapter_calls"] == 0 and report["budget"]["occupied"]["tool_calls"] == 1
        assert report["journal"]["items"] == []
        reason = {"pre_core_stale": "SOURCE_SHA256_MISMATCH", "same_bytes_identity": "SOURCE_ID_MISMATCH",
                  "protected": "RESOURCE_SCOPE_REFUSED"}[mode]
        assert report["termination_reason"].startswith("ACTION_REFUSED:")
        released = [(row, json.loads(row["settlement"])) for row in report["core_reservations"]
                    if json.loads(row["settlement"])["released"]]
        (row, settlement), = released
        assert row["started"] == 0 and settlement["reason"] == reason
        assert settlement["actual"] == dict(requests=0, tool_calls=0, tokens=0, output_bytes=0, wall_seconds=0)
        if mode == "same_bytes_identity":
            original_page = json.loads(report["tool_messages"][0]["content"])
            assert original_page["source_sha256"] == report["target_after_sha256"]
            assert report["identity_after_replace"] != original_page["source_id"]
