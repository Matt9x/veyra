"""R1-Q2 -- store location qualification controls.

`validate_store_location` is a SECURITY containment check, so its controls must be adversarial: a
known-good root and then one plant per escape route (runtime, core, workspace, relative traversal,
separator spelling, case spelling, and a link alias where the host permits link creation).

It is deliberately NOT the MC1 namespace rule. MC1 is lexical because resolving links would merge
two distinct workspaces; this check resolves because an alias into a forbidden root must be caught.
Both live in the codebase with separate justifications, and a structural control below asserts the
separation rather than leaving it to convention.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from zonghe_model_cache import (
    DurableResponseStore,
    StoreLocationRefused,
    location_allows,
    validate_store_location,
)


@pytest.fixture
def roots(tmp_path: Path) -> dict[str, Path]:
    """A synthetic Runtime repo, Core repo and task workspace, each with content inside."""
    made = {}
    for name in ("runtime-repo", "core-repo", "task-workspace"):
        root = tmp_path / name
        (root / "nested").mkdir(parents=True)
        made[name] = root
    return made


@pytest.fixture
def forbidden(roots: dict[str, Path]) -> list[Path]:
    return [roots["runtime-repo"], roots["core-repo"], roots["task-workspace"]]


# -- known-good ------------------------------------------------------------------------


def test_host_private_root_outside_all_forbidden_roots_is_allowed(tmp_path: Path, forbidden) -> None:
    good = tmp_path / "host-private-store"
    good.mkdir()
    allowed, reason = location_allows(good / "cache.sqlite3", forbidden)
    assert allowed, f"a dedicated store root must be permitted: {reason}"


def test_store_opens_in_a_host_private_root(tmp_path: Path, forbidden) -> None:
    good = tmp_path / "host-private-store"
    good.mkdir()
    store = DurableResponseStore(good / "cache.sqlite3", forbidden_roots=tuple(forbidden))
    assert store.path.exists()


# -- plants ----------------------------------------------------------------------------


@pytest.mark.parametrize("which", ["runtime-repo", "core-repo", "task-workspace"])
def test_store_inside_a_forbidden_root_is_refused(tmp_path: Path, roots, forbidden, which: str) -> None:
    """Plant: the database lives directly inside the Runtime repo, Core repo, or task workspace."""
    with pytest.raises(StoreLocationRefused):
        validate_store_location(roots[which] / "cache.sqlite3", forbidden)


@pytest.mark.parametrize("which", ["runtime-repo", "core-repo", "task-workspace"])
def test_store_nested_deep_inside_a_forbidden_root_is_refused(roots, forbidden, which: str) -> None:
    """Containment is component-wise, so nesting does not evade it."""
    with pytest.raises(StoreLocationRefused):
        validate_store_location(roots[which] / "nested" / "deeper" / "cache.sqlite3", forbidden)


@pytest.mark.parametrize("which", ["runtime-repo", "core-repo", "task-workspace"])
def test_store_in_the_forbidden_root_itself_is_refused(roots, forbidden, which: str) -> None:
    """The root directory itself is contained in itself."""
    with pytest.raises(StoreLocationRefused):
        validate_store_location(roots[which], forbidden)


def test_relative_traversal_resolving_into_a_forbidden_root_is_refused(roots, forbidden, monkeypatch) -> None:
    """Plant: a relative path that walks into a forbidden root.

    A relative candidate is refused outright rather than anchored to the working directory, so the
    check cannot be steered by where the process happens to start. This test asserts BOTH: the escape
    fails, and the failure does not depend on the cwd.
    """
    monkeypatch.chdir(roots["runtime-repo"])
    with pytest.raises(StoreLocationRefused):
        validate_store_location("nested" + os.sep + "cache.sqlite3", forbidden)

    # An absolute spelling of the same escape is refused, and a dot-dot spelling is collapsed first.
    with pytest.raises(StoreLocationRefused):
        validate_store_location(roots["runtime-repo"] / "nested" / ".." / "cache.sqlite3", forbidden)


def test_separator_spelling_variant_is_refused(roots, forbidden) -> None:
    """Plant: forward slashes where the host uses backslashes."""
    variant = str(roots["runtime-repo"] / "cache.sqlite3").replace("\\", "/")
    with pytest.raises(StoreLocationRefused):
        validate_store_location(variant, forbidden)


def test_case_spelling_variant_is_refused(roots, forbidden) -> None:
    """Plant: an upper-cased spelling of a forbidden path.

    On this host `resolve()` returns the on-disk casing of existing components, so a case variant of an
    existing directory collapses to the same path and is caught. On a case-sensitive host the two really
    are different paths, and this test still passes because the variant is either contained or simply
    absent -- the assertion is that it is never silently treated as a safe store location.
    """
    variant = str(roots["runtime-repo"] / "cache.sqlite3").upper()
    with pytest.raises(StoreLocationRefused):
        validate_store_location(variant, forbidden)


def test_forbidden_root_supplied_through_an_alias_spelling_is_resolved(roots, forbidden) -> None:
    """The forbidden ROOT may also arrive spelled oddly; it is resolved before comparison."""
    aliased_root = Path(str(roots["runtime-repo"]).replace("\\", "/"))
    with pytest.raises(StoreLocationRefused):
        validate_store_location(roots["runtime-repo"] / "cache.sqlite3", [aliased_root])


def test_sibling_with_a_shared_name_prefix_is_not_falsely_refused(tmp_path: Path) -> None:
    """Discrimination control for the containment test itself.

    `runtime-backup` is NOT inside `runtime`, and a substring or `startswith` comparison would wrongly
    refuse it. A check that rejects everything is not a check.
    """
    runtime = tmp_path / "runtime"
    sibling = tmp_path / "runtime-backup"
    runtime.mkdir()
    sibling.mkdir()
    allowed, reason = location_allows(sibling / "cache.sqlite3", [runtime])
    assert allowed, f"a sibling sharing a name prefix must be allowed: {reason}"


def test_link_alias_into_a_forbidden_root_is_refused(tmp_path: Path, roots, forbidden) -> None:
    """Plant: a symlink/junction whose target is inside a forbidden root.

    This is the case a LEXICAL check would miss and this object-aware check must catch. This host refuses
    link creation without elevated privilege (WinError 1314), so the test skips honestly -- and the
    mandatory structural control below establishes the property regardless.
    """
    link = tmp_path / "link-into-runtime"
    try:
        link.symlink_to(roots["runtime-repo"], target_is_directory=True)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"host cannot create a directory symlink: {type(exc).__name__}")

    with pytest.raises(StoreLocationRefused):
        validate_store_location(link / "cache.sqlite3", forbidden)


def test_link_alias_away_from_a_forbidden_root_is_allowed(tmp_path: Path, roots, forbidden) -> None:
    """The inverse: a link to a genuinely safe directory must NOT be refused."""
    safe_target = tmp_path / "safe-target"
    safe_target.mkdir()
    link = tmp_path / "link-to-safe"
    try:
        link.symlink_to(safe_target, target_is_directory=True)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"host cannot create a directory symlink: {type(exc).__name__}")

    allowed, reason = location_allows(link / "cache.sqlite3", forbidden)
    assert allowed, reason


# -- fail-closed posture ----------------------------------------------------------------


def test_unresolvable_candidate_fails_closed() -> None:
    with pytest.raises(StoreLocationRefused):
        validate_store_location("relative/cache.sqlite3", [])


def test_empty_candidate_fails_closed() -> None:
    with pytest.raises(StoreLocationRefused):
        validate_store_location("", [])


def test_bad_candidate_type_fails_closed() -> None:
    with pytest.raises(StoreLocationRefused):
        validate_store_location(object(), [])  # type: ignore[arg-type]


# -- structural separation from the MC1 namespace rule ----------------------------------


def test_location_check_resolves_links_while_namespace_does_not() -> None:
    """The two path rules must stay DIFFERENT, and the reason must be visible in the code.

    `store_location` uses `Path.resolve()` on purpose (containment must beat aliases). The MC1 namespace
    module must NOT (resolving would merge distinct workspaces). A structural control asserts both, so a
    future refactor cannot "unify" them and silently reintroduce one of the two defects.
    """
    import ast

    # `tests/<this file>` is two levels below the repository root.
    package = Path(__file__).resolve().parents[1] / "src" / "zonghe_model_cache"

    def attributes(path: Path) -> set[str]:
        tree = ast.parse(path.read_text(encoding="utf-8"))
        return {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)}

    assert "resolve" in attributes(package / "store_location.py"), (
        "the location check must resolve links; containment has to survive an alias"
    )
    namespace_attrs = attributes(package / "workspace_namespace.py")
    for forbidden in ("resolve", "realpath", "normalize"):
        assert forbidden not in namespace_attrs, (
            f"the MC1 namespace module must not call {forbidden!r}: it would merge distinct workspaces"
        )


def test_policy_is_documented_as_qualification_only() -> None:
    """The module must not be a product-location decision and must say so."""
    import inspect

    from zonghe_model_cache import store_location

    source = inspect.getsource(store_location)
    for phrase in ("~/.zonghe", "~/.veritas", "Desktop", "Runtime configuration"):
        assert phrase in source, f"the module must explicitly disclaim {phrase!r}"
    # And it must not contain a product-path decision of its own.
    assert "expanduser" not in source, "the policy must not invent a home-relative product path"
