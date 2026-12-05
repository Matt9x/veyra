from __future__ import annotations

import os
from pathlib import Path

import pytest

from veritas.tools import ToolRuntime


def directory_link(link: Path, target: Path, fixture_root: Path) -> None:
    assert link.parent.resolve().is_relative_to(fixture_root.resolve())
    assert target.resolve().is_relative_to(fixture_root.resolve())
    try:
        link.symlink_to(target, target_is_directory=True)
    except OSError:
        if os.name != "nt":
            raise
        import _winapi
        _winapi.CreateJunction(str(target), str(link))


def test_single_file_search_keeps_match_and_hash(tmp_path):
    target = tmp_path / "target.py"
    target.write_text("unique marker\n", encoding="utf-8")
    result = ToolRuntime(tmp_path).call("search", {"path": "target.py", "query": "unique"})
    assert result.status.value == "SUCCEEDED"
    assert [(m["path"], m["line"]) for m in result.data["matches"]] == [("target.py", 1)]
    assert result.data["search_stats"]["files_scanned"] == 1


def test_external_directory_link_is_never_read(tmp_path):
    repo = tmp_path / "repo"
    outside = tmp_path / "outside"
    repo.mkdir()
    outside.mkdir()
    (repo / "local.txt").write_text("marker\n", encoding="utf-8")
    (outside / "external.txt").write_text("marker\n", encoding="utf-8")
    directory_link(repo / "alias", outside, tmp_path)
    runtime = ToolRuntime(repo)
    reads = []
    original = runtime._read_text

    def tracked(path):
        reads.append(path.resolve())
        return original(path)

    runtime._read_text = tracked
    result = runtime.call("search", {"path": ".", "query": "marker"})
    assert [m["path"] for m in result.data["matches"]] == ["local.txt"]
    assert all(p.is_relative_to(repo.resolve()) for p in reads)
    assert result.data["search_stats"].get("skipped_unsafe", 0) == 1


def test_internal_directory_alias_is_not_traversed_twice(tmp_path):
    (tmp_path / "real").mkdir()
    (tmp_path / "real" / "item.txt").write_text("marker\n", encoding="utf-8")
    directory_link(tmp_path / "alias", tmp_path / "real", tmp_path)
    result = ToolRuntime(tmp_path).call("search", {"query": "marker"})
    assert [m["path"] for m in result.data["matches"]] == ["real/item.txt"]


def test_cycle_link_cannot_duplicate_results(tmp_path):
    (tmp_path / "item.txt").write_text("marker\n", encoding="utf-8")
    directory_link(tmp_path / "cycle", tmp_path, tmp_path)
    result = ToolRuntime(tmp_path).call("search", {"query": "marker", "max_matches": 5})
    assert [m["path"] for m in result.data["matches"]] == ["item.txt"]
    assert not result.truncated


def test_reader_rechecks_a_linked_path_even_if_walker_supplies_it(tmp_path):
    repo = tmp_path / "repo"
    outside = tmp_path / "outside"
    repo.mkdir()
    outside.mkdir()
    (outside / "external.txt").write_text("marker\n", encoding="utf-8")
    directory_link(repo / "alias", outside, tmp_path)
    runtime = ToolRuntime(repo)
    runtime._iter_search_files = lambda root, stats: iter([repo / "alias" / "external.txt"])
    result = runtime.call("search", {"query": "marker"})
    assert result.data["matches"] == []
    assert result.data["search_stats"]["bytes_read"] == 0


def test_empty_directory_work_is_bounded(tmp_path):
    deep = tmp_path
    for n in range(6):
        deep = deep / f"d{n}"
        deep.mkdir()
    (deep / "item.txt").write_text("marker\n", encoding="utf-8")
    runtime = ToolRuntime(tmp_path)
    runtime.MAX_SEARCH_SCAN_DIRS = 2
    result = runtime.call("search", {"query": "marker"})
    assert result.data["matches"] == []
    assert result.data["search_stats"].get("dirs_scanned", 0) <= 2
    assert result.data["search_stats"]["scan_truncated"] == 1
    assert result.truncated


def test_directory_entry_work_is_bounded_and_reported(tmp_path):
    for n in range(12):
        (tmp_path / f"item{n:02d}.txt").write_text("marker\n", encoding="utf-8")
    runtime = ToolRuntime(tmp_path)
    runtime.MAX_SEARCH_SCAN_ENTRIES = 5
    result = runtime.call("search", {"query": "marker"})
    assert result.data["search_stats"].get("entries_scanned", 0) <= 5
    assert result.data["search_stats"]["scan_truncated"] == 1
    assert result.truncated


def test_depth_limit_skips_deep_branch_but_keeps_shallow_siblings(tmp_path):
    (tmp_path / "a" / "deep" / "deeper").mkdir(parents=True)
    (tmp_path / "z").mkdir()
    (tmp_path / "z" / "target.txt").write_text("marker\n", encoding="utf-8")
    runtime = ToolRuntime(tmp_path)
    runtime.MAX_SEARCH_DEPTH = 1
    result = runtime.call("search", {"query": "marker"})
    assert [m["path"] for m in result.data["matches"]] == ["z/target.txt"]
    assert result.data["search_stats"]["scan_truncated"] == 1
    assert result.truncated

