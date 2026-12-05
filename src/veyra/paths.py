"""Wheel-safe and monorepo-safe path resolution for Veyra packages."""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path


def _is_repo_root(path: Path) -> bool:
    return (
        (path / "pyproject.toml").is_file()
        and (path / "packages" / "core" / "src" / "veritas" / "zr_abi_v05.py").is_file()
        and (path / "packages" / "runtime" / "src" / "zonghe_runtime" / "__init__.py").is_file()
    )


def find_repo_root(start: Path | None = None) -> Path | None:
    """Return the monorepo root when running from a source checkout, else None."""
    anchor = (start or Path(__file__)).resolve()
    for candidate in (anchor, *anchor.parents):
        if _is_repo_root(candidate):
            return candidate
    return None


def _is_valid_core_root(path: Path) -> bool:
    return (path / "src" / "veritas" / "zr_abi_v05.py").is_file() or (
        path / "veritas" / "zr_abi_v05.py"
    ).is_file()


def resolve_core_root() -> Path:
    """Resolve the Core root directory cleanly for both editable and wheel installs."""
    override = os.environ.get("VEYRA_CORE_ROOT")
    if override:
        candidate = Path(override).expanduser().resolve()
        if _is_valid_core_root(candidate):
            return candidate
        raise FileNotFoundError(f"VEYRA_CORE_ROOT does not contain veritas.zr_abi_v05: {candidate}")

    repo = find_repo_root()
    if repo is not None:
        core_pkg = (repo / "packages" / "core").resolve()
        if _is_valid_core_root(core_pkg):
            return core_pkg

    spec = importlib.util.find_spec("veritas")
    if spec is not None and spec.origin:
        pkg_parent = Path(spec.origin).resolve().parents[1]
        if pkg_parent.name == "src" and _is_valid_core_root(pkg_parent.parent):
            return pkg_parent.parent
        if _is_valid_core_root(pkg_parent):
            return pkg_parent

    raise FileNotFoundError("Could not resolve Veyra Core root (veritas.zr_abi_v05 not found)")


def _is_valid_runtime_root(path: Path) -> bool:
    return (path / "src" / "zonghe_runtime" / "__init__.py").is_file() or (
        path / "zonghe_runtime" / "__init__.py"
    ).is_file()


def resolve_runtime_root() -> Path:
    """Resolve the Runtime root directory cleanly for both editable and wheel installs."""
    override = os.environ.get("VEYRA_RUNTIME_ROOT")
    if override:
        candidate = Path(override).expanduser().resolve()
        if _is_valid_runtime_root(candidate):
            return candidate
        raise FileNotFoundError(f"VEYRA_RUNTIME_ROOT does not contain zonghe_runtime: {candidate}")

    repo = find_repo_root()
    if repo is not None:
        rt_pkg = (repo / "packages" / "runtime").resolve()
        if _is_valid_runtime_root(rt_pkg):
            return rt_pkg

    spec = importlib.util.find_spec("zonghe_runtime")
    if spec is not None and spec.origin:
        pkg_parent = Path(spec.origin).resolve().parents[1]
        if pkg_parent.name == "src" and _is_valid_runtime_root(pkg_parent.parent):
            return pkg_parent.parent
        if _is_valid_runtime_root(pkg_parent):
            return pkg_parent

    raise FileNotFoundError("Could not resolve Veyra Runtime root (zonghe_runtime not found)")


def resolve_benchmark_root() -> Path | None:
    """Resolve the benchmark package directory containing file fixtures if present."""
    override = os.environ.get("VEYRA_BENCHMARK_ROOT")
    if override:
        candidate = Path(override).expanduser().resolve()
        return candidate if candidate.is_dir() else None

    repo = find_repo_root()
    if repo is not None:
        bench_pkg = (repo / "packages" / "benchmark").resolve()
        if (bench_pkg / "benchmarks").is_dir():
            return bench_pkg

    spec = importlib.util.find_spec("veritasbench")
    if spec is not None and spec.origin:
        pkg_parent = Path(spec.origin).resolve().parents[1]
        candidate = pkg_parent.parent if pkg_parent.name == "src" else pkg_parent
        if (candidate / "benchmarks").is_dir():
            return candidate
    return None
