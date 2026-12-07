"""Install all Veyra research packages and the root veyra-harness distribution."""

from __future__ import annotations

import argparse
import subprocess
import sys
import tempfile
from importlib.util import find_spec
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
# External requirements shared by the checkout's current package metadata.
BOOTSTRAP_REQUIREMENTS = ("setuptools>=77", "wheel", "pydantic>=2.0,<3.0", "jsonschema>=4.20")
LOCAL_ONLY = ("--no-index", "--no-deps", "--no-build-isolation")


def repo_root() -> Path:
    return Path(__file__).resolve().parents[1]


def _pip(command: str, *args: str, quiet: bool = False) -> None:
    invocation = [sys.executable, "-m", "pip", command]
    if quiet:
        invocation.append("-q")
    subprocess.run([*invocation, *args], check=True)


def install_all(*, wheel: bool = False, quiet: bool = False, bootstrap: bool = False) -> None:
    if sys.version_info < (3, 12):  # noqa: UP036 - Report unsupported interpreters explicitly.
        raise RuntimeError("Veyra requires Python 3.12 or newer")
    if bootstrap and sys.prefix == sys.base_prefix:
        raise RuntimeError(
            "--bootstrap requires a virtual environment. Run python -m venv .venv "
            "and use its Python interpreter."
        )

    root = repo_root()
    missing = [
        (Path(rel) / "pyproject.toml").as_posix()
        for rel in PACKAGES_IN_ORDER
        if not (root / rel / "pyproject.toml").is_file()
    ]
    if missing:
        raise RuntimeError(f"Missing required local project files: {', '.join(missing)}")

    if bootstrap:
        print("[bootstrap] Installing build and runtime dependencies", flush=True)
        if find_spec("pip") is None:
            subprocess.run([sys.executable, "-m", "ensurepip"], check=True)
        _pip("install", *BOOTSTRAP_REQUIREMENTS, quiet=quiet)

    if not wheel:
        for rel in PACKAGES_IN_ORDER:
            print(f"[install-editable] {rel}", flush=True)
            _pip("install", *LOCAL_ONLY, "-e", str(root / rel), quiet=quiet)
        return

    with tempfile.TemporaryDirectory(prefix="veyra-wheels-") as tmp:
        wheel_dir = Path(tmp)
        for rel in PACKAGES_IN_ORDER:
            print(f"[build-wheel] {rel}", flush=True)
            _pip("wheel", *LOCAL_ONLY, "--wheel-dir", str(wheel_dir), str(root / rel), quiet=quiet)

        wheels = sorted(str(p) for p in wheel_dir.glob("*.whl"))
        if len(wheels) != len(PACKAGES_IN_ORDER):
            raise RuntimeError(f"Expected {len(PACKAGES_IN_ORDER)} wheels, built {len(wheels)}")
        print(f"[install-wheels] {len(wheels)} wheel(s)", flush=True)
        _pip("install", "--no-index", "--no-deps", "--force-reinstall", *wheels, quiet=quiet)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Install all Veyra monorepo packages.")
    parser.add_argument(
        "--bootstrap",
        action="store_true",
        help="Check the virtual environment and install build and runtime dependencies.",
    )
    parser.add_argument(
        "--smoke",
        action="store_true",
        help="Check dependencies, installed CLI, Core/Runtime ABI and the offline demo.",
    )
    parser.add_argument(
        "--wheel",
        action="store_true",
        help="Build and install non-editable wheels instead of editable installs.",
    )
    parser.add_argument("--quiet", "-q", action="store_true", help="Suppress pip output.")
    args = parser.parse_args(argv)
    try:
        install_all(wheel=args.wheel, quiet=args.quiet, bootstrap=args.bootstrap)
        if args.smoke:
            installation = "wheel" if args.wheel else "editable"
            verify = repo_root() / "scripts" / "verify_install.py"
            subprocess.run([sys.executable, verify, installation, "--smoke"], check=True)
    except (OSError, RuntimeError, subprocess.CalledProcessError) as exc:
        print(f"Veyra installation failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
