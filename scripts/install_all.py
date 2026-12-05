"""Install all Veyra research packages and the root veyra-harness distribution."""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

PACKAGES_IN_ORDER = (
    "packages/memory-graph",
    "packages/retrieval-policy",
    "packages/skillforge",
    "packages/toolbridge",
    "packages/model-cache",
    "packages/benchmark",
    "packages/core",
    "packages/runtime",
    ".",
)


def repo_root() -> Path:
    return Path(__file__).resolve().parents[1]


def install_all(*, wheel: bool = False, quiet: bool = False) -> None:
    root = repo_root()
    if not wheel:
        for rel in PACKAGES_IN_ORDER:
            pkg_dir = (root / rel).resolve()
            if not (pkg_dir / "pyproject.toml").is_file():
                continue
            cmd = [
                sys.executable,
                "-m",
                "pip",
                "install",
                "--no-build-isolation",
                "--no-deps",
                "-e",
                str(pkg_dir),
            ]
            if quiet:
                cmd.insert(4, "-q")
            print(f"[install-editable] {rel}", flush=True)
            subprocess.run(cmd, check=True)
        return

    with tempfile.TemporaryDirectory(prefix="veyra-wheels-") as tmp:
        wheel_dir = Path(tmp)
        for rel in PACKAGES_IN_ORDER:
            pkg_dir = (root / rel).resolve()
            if not (pkg_dir / "pyproject.toml").is_file():
                continue
            print(f"[build-wheel] {rel}", flush=True)
            cmd = [
                sys.executable,
                "-m",
                "pip",
                "wheel",
                "--no-build-isolation",
                "--no-deps",
                "--wheel-dir",
                str(wheel_dir),
                str(pkg_dir),
            ]
            if quiet:
                cmd.insert(4, "-q")
            subprocess.run(cmd, check=True)

        wheels = sorted(str(p) for p in wheel_dir.glob("*.whl"))
        if not wheels:
            raise RuntimeError("No wheels were built")
        print(f"[install-wheels] {len(wheels)} wheel(s)", flush=True)
        cmd = [
            sys.executable,
            "-m",
            "pip",
            "install",
            "--no-deps",
            "--force-reinstall",
            *wheels,
        ]
        if quiet:
            cmd.insert(4, "-q")
        subprocess.run(cmd, check=True)

    # Clean up setuptools build/ artifacts left inside editable source trees
    for rel in PACKAGES_IN_ORDER:
        pkg_dir = (root / rel).resolve()
        build_dir = pkg_dir / "build"
        if build_dir.is_dir():
            shutil.rmtree(build_dir, ignore_errors=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Install all Veyra monorepo packages.")
    parser.add_argument(
        "--wheel",
        action="store_true",
        help="Build and install non-editable wheels instead of editable installs.",
    )
    parser.add_argument("--quiet", "-q", action="store_true", help="Suppress pip output.")
    args = parser.parse_args(argv)
    install_all(wheel=args.wheel, quiet=args.quiet)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
