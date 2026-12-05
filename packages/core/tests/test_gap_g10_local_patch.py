"""G10-B1 Core independently validates public source preconditions."""
import hashlib
import json
import os
from types import SimpleNamespace

import pytest

from veritas.contracts import TaskSpec
from veritas import resource_admission


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def source_id(relative, state, raw):
    identity = tuple(str(getattr(state, key)) for key in
                     ("st_dev", "st_ino", "st_size", "st_mtime_ns"))
    return "native-source-v1:" + sha(json.dumps((relative, identity, sha(raw)),
                                                separators=(",", ":")).encode())


def admission(root, **options):
    spec = TaskSpec(task_id="g10-core", repo_root=str(root), request="bounded local edit",
        allowed_paths=["answer.txt"], success_conditions=[dict(criterion_id="review",
        description="owner reviews", evidence_method="human_review", evidence_paths=["checks.py"])])
    return resource_admission.CoreResourceAdmission(spec, **options)


def arguments(root, **changes):
    target = root / "answer.txt"; raw = target.read_bytes()
    args = dict(op="splice", path="answer.txt", expected_sha256=sha(raw),
                expected_source_id=source_id("answer.txt", target.stat(), raw),
                start_byte=0, delete_bytes=0, content="new")
    args.update(changes)
    return args


def derive(core, args):
    return core.derive("apply_patch", args, dict(effect_class="RECONCILABLE_WRITE"))


def test_valid_splice_uses_actual_current_resource_facts_without_writing(tmp_path):
    before = "\ufeffa中🙂\r\n\0tail".encode(); target = tmp_path / "answer.txt"; target.write_bytes(before)
    args = arguments(tmp_path, start_byte=4, delete_bytes=3, content="文")
    result = derive(admission(tmp_path), args)
    fact, = result["resources"]
    assert fact["sha256"] == sha(before) and fact["file_id"] == str(target.stat().st_ino)
    assert fact["path"] == "answer.txt" and fact["mode"] == "write"
    assert result["requires_exact_approval"] is False
    assert target.read_bytes() == before


@pytest.mark.parametrize("change", [
    dict(start_byte=True), dict(start_byte=-1), dict(start_byte=1.0), dict(start_byte="1"),
    dict(delete_bytes=True), dict(delete_bytes=-1), dict(delete_bytes=1.0),
    dict(start_byte=99), dict(start_byte=2, delete_bytes=99),
    dict(expected_sha256="f" * 64), dict(expected_sha256="a" * 32),
    dict(expected_source_id="native-source-v1:" + "f" * 64), dict(expected_source_id="f" * 64),
    dict(content="\ud800"), dict(content=3), dict(content=None), dict(content="", delete_bytes=0),
    dict(extra="permission"), dict(start_byte=2), dict(start_byte=1, delete_bytes=1)])
def test_core_refuses_wrong_source_range_types_and_schema_without_writing(tmp_path, change):
    before = "a🙂z".encode(); target = tmp_path / "answer.txt"; target.write_bytes(before)
    with pytest.raises(resource_admission.ScopeRefused):
        derive(admission(tmp_path), arguments(tmp_path, **change))
    assert target.read_bytes() == before


@pytest.mark.parametrize("missing", ["expected_sha256", "expected_source_id", "start_byte", "delete_bytes", "content"])
def test_core_requires_all_seven_fields(tmp_path, missing):
    target = tmp_path / "answer.txt"; target.write_bytes(b"abc")
    args = arguments(tmp_path); args.pop(missing)
    with pytest.raises(resource_admission.ScopeRefused):derive(admission(tmp_path), args)
    assert target.read_bytes() == b"abc"


@pytest.mark.parametrize("path", ["/answer.txt", r"\answer.txt", r"\\server\share\answer.txt",
    r"C:answer.txt", r"C:\answer.txt", "answer.txt:stream", "../answer.txt", "a/../answer.txt"])
def test_core_refuses_nonrelative_unc_ads_and_parent_paths(tmp_path, path):
    target = tmp_path / "answer.txt"; target.write_bytes(b"abc")
    with pytest.raises(resource_admission.ScopeRefused):derive(admission(tmp_path), arguments(tmp_path, path=path))
    assert target.read_bytes() == b"abc"


def test_core_refuses_absolute_existing_target(tmp_path):
    target = tmp_path / "answer.txt"; target.write_bytes(b"abc")
    with pytest.raises(resource_admission.ScopeRefused):
        derive(admission(tmp_path), arguments(tmp_path, path=str(target)))


def test_core_refuses_stale_hash_and_same_bytes_new_file_identity(tmp_path):
    target = tmp_path / "answer.txt"; target.write_bytes(b"aaa"); core = admission(tmp_path)
    args = arguments(tmp_path)
    target.write_bytes(b"bbb")
    with pytest.raises(resource_admission.ScopeRefused):derive(core, args)
    args = arguments(tmp_path)
    replacement = tmp_path / "replacement.txt"; replacement.write_bytes(b"bbb"); os.replace(replacement, target)
    assert source_id("answer.txt", target.stat(), b"bbb") != args["expected_source_id"]
    with pytest.raises(resource_admission.ScopeRefused):derive(core, args)
    assert target.read_bytes() == b"bbb"


def test_core_refuses_invalid_utf8_source_and_nonregular_source(tmp_path):
    target = tmp_path / "answer.txt"; target.write_bytes(b"valid\n\xfftail")
    with pytest.raises(resource_admission.ScopeRefused):derive(admission(tmp_path), arguments(tmp_path))
    target.unlink(); target.mkdir()
    args = dict(op="splice", path="answer.txt", expected_sha256="a" * 64,
        expected_source_id="native-source-v1:" + "a" * 64, start_byte=0, delete_bytes=0, content="x")
    with pytest.raises(resource_admission.ScopeRefused):derive(admission(tmp_path), args)


def test_core_source_precondition_does_not_grant_protected_or_private_path(tmp_path):
    target = tmp_path / "answer.txt"; target.write_bytes(b"abc")
    args = arguments(tmp_path)
    with pytest.raises(resource_admission.ScopeRefused):derive(admission(tmp_path, private_roots=[str(target)]), args)
    protected = tmp_path / "checks.py"; protected.write_bytes(b"protected")
    args.update(path="checks.py", expected_sha256=sha(b"protected"),
                expected_source_id=source_id("checks.py", protected.stat(), b"protected"))
    with pytest.raises(resource_admission.ScopeRefused):derive(admission(tmp_path), args)
    assert protected.read_bytes() == b"protected"


def test_core_source_identity_mirror_has_exact_unicode_and_large_integer_encoding():
    helper = getattr(resource_admission, "_native_source_id_v1", None)
    assert callable(helper), "Core must independently derive actual-source identity"
    state = SimpleNamespace(st_dev=2**63 + 1, st_ino=2**63 + 7, st_size=123, st_mtime_ns=2**64 + 19)
    raw = "中\r\n".encode()
    assert helper("src/中.py", state, sha(raw)) == source_id("src/中.py", state, raw)
    assert helper("src/A.py", state, sha(raw)) != helper("src/a.py", state, sha(raw))


def test_case_alias_uses_reader_lexical_path_identity_not_core_resolved_case(tmp_path):
    target = tmp_path / "answer.txt"; target.write_bytes(b"abc")
    if os.name != "nt":pytest.skip("Windows case alias control")
    args = arguments(tmp_path, path="ANSWER.txt",
        expected_source_id=source_id("ANSWER.txt", target.stat(), b"abc"))
    result = derive(admission(tmp_path), args)
    assert result["resources"][0]["sha256"] == sha(b"abc")


def test_core_source_snapshot_uses_bounded_unbuffered_read(tmp_path, monkeypatch):
    from pathlib import Path
    target = tmp_path / "answer.txt"; target.write_bytes(b"abc")
    args = arguments(tmp_path); original = Path.open
    def checked(self, mode="r", *a, **kwargs):
        if self == target and mode == "rb":
            assert kwargs.get("buffering") == 0, "bounded snapshot must use raw IO"
        return original(self, mode, *a, **kwargs)
    monkeypatch.setattr(Path, "open", checked)
    assert derive(admission(tmp_path), args)["resources"][0]["sha256"] == sha(b"abc")


@pytest.mark.parametrize("kind", ["source", "replacement", "result"])
def test_core_preserves_its_original_eight_mebibyte_snapshot_cap(tmp_path, monkeypatch, kind):
    from pathlib import Path
    cap = 8 * 1024 * 1024
    before = b"a" * (cap + 1 if kind == "source" else cap if kind == "result" else 3)
    target = tmp_path / "answer.txt"; target.write_bytes(before)
    args = arguments(tmp_path, content="x" * (cap + 1) if kind == "replacement" else "xx")
    if kind in {"source", "replacement"}:
        original = Path.open
        def forbidden(self, mode="r", *a, **kw):
            if self == target and mode == "rb":raise AssertionError("cap must refuse before reading source body")
            return original(self, mode, *a, **kw)
        monkeypatch.setattr(Path, "open", forbidden)
    with pytest.raises(resource_admission.ScopeRefused, match="RESOURCE_SNAPSHOT_LIMIT"):
        derive(admission(tmp_path), args)


def test_core_splice_does_not_read_a_hardlinked_source(tmp_path, monkeypatch):
    from pathlib import Path
    target = tmp_path / "answer.txt"; target.write_bytes(b"abc")
    args = arguments(tmp_path); os.link(target, tmp_path / "same.txt")
    original = Path.open
    def forbidden(self, mode="r", *a, **kw):
        if self == target and mode == "rb":raise AssertionError("hardlink must refuse before source body")
        return original(self, mode, *a, **kw)
    monkeypatch.setattr(Path, "open", forbidden)
    with pytest.raises(resource_admission.ScopeRefused):derive(admission(tmp_path), args)
