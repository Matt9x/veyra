"""Build the MC4 frozen-input manifest.

SHA-256 baseline over every accepted MC0/MC1/MC2/MC2-R1/MC3 artifact MC4 treats as immutable upstream
input. MC4 is an OBSERVABILITY layer: it may read these outcomes, and must never change what they mean.

MC0-MC3 are ACCEPTED. MC4 exit requires UPSTREAM_SEMANTIC_DRIFT == 0.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
RUNTIME_ROOT = Path(r"<ARCHIVE_PROJECTS_DIR>/project-0017-zonghe-runtime")

#: MC4-authored paths: regenerable output, never frozen input.
MC4_PREFIXES = (
    "docs/MC4-",
    "outputs/MC4-",
    "tools/mc4_",
    "work/mc4",
    "src/zonghe_model_cache/telemetry",
    "tests/test_mc4",
    "tests/structural/test_mc4",
)

#: Integration surfaces MC4 is authorized to extend, named explicitly so the exception is auditable.
#: Telemetry consumes the accepted layers; it must be exported and reachable from tests. Nothing here
#: changes an MC0-MC3 SEMANTIC outcome.
MC4_EDITABLE_SURFACES = (
    "src/zonghe_model_cache/__init__.py",
    "tests/conftest.py",
)

#: Accepted MC0-MC3 semantic modules MC4 must not alter.
FROZEN_MODULES = (
    "src/zonghe_model_cache/canonical_json.py",
    "src/zonghe_model_cache/contracts.py",
    "src/zonghe_model_cache/errors.py",
    "src/zonghe_model_cache/request_identity.py",
    "src/zonghe_model_cache/runtime_bridge.py",
    "src/zonghe_model_cache/workspace_namespace.py",
    "src/zonghe_model_cache/store.py",
    "src/zonghe_model_cache/store_entry.py",
    "src/zonghe_model_cache/store_errors.py",
    "src/zonghe_model_cache/store_location.py",
    "src/zonghe_model_cache/flight.py",
    "src/zonghe_model_cache/flight_identity.py",
    "src/zonghe_model_cache/flight_errors.py",
)

FROZEN_CONTRACTS = ("contracts/",)
FROZEN_DOC_PREFIXES = ("docs/MC0-", "docs/MC1-", "docs/MC2-", "docs/MC3-")


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _is_mc4_authored(relative: str) -> bool:
    return any(relative.startswith(prefix) for prefix in MC4_PREFIXES)


def _collect() -> list[str]:
    found: set[str] = set()
    for path in REPO_ROOT.rglob("*"):
        if not path.is_file():
            continue
        relative = path.relative_to(REPO_ROOT).as_posix()
        if "__pycache__" in relative or relative.endswith(".pyc"):
            continue
        if _is_mc4_authored(relative) or relative in MC4_EDITABLE_SURFACES:
            continue
        if relative.startswith(FROZEN_CONTRACTS + FROZEN_DOC_PREFIXES) or relative in FROZEN_MODULES:
            found.add(relative)
    return sorted(found)


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", *args], capture_output=True, text=True, cwd=str(repo), check=True).stdout.strip()


def main() -> int:
    artifacts = [{"path": rel, "sha256": _sha256(REPO_ROOT / rel)} for rel in _collect()]
    report = {
        "artifact": "MC4-FROZEN-INPUT-MANIFEST",
        "phase": "MC4",
        "purpose": (
            "SHA-256 baseline for every accepted MC0/MC1/MC2/MC2-R1/MC3 artifact MC4 treats as immutable "
            "upstream input. MC4 is observability only: it reads these outcomes and never changes them. "
            "MC4 exit requires UPSTREAM_SEMANTIC_DRIFT == 0."
        ),
        "entry_points": {
            "model_cache_head": _git(REPO_ROOT, "rev-parse", "HEAD"),
            "runtime_head": _git(RUNTIME_ROOT, "rev-parse", "HEAD"),
            "runtime_tracked_clean": _git(RUNTIME_ROOT, "status", "--porcelain") == "",
            "runtime_staged_empty": _git(RUNTIME_ROOT, "diff", "--cached", "--name-only") == "",
        },
        "counts": {
            "artifacts": len(artifacts),
            "frozen_modules": len(FROZEN_MODULES),
            "frozen_contracts": sum(1 for a in artifacts if a["path"].startswith("contracts/")),
        },
        "editable_integration_surfaces": list(MC4_EDITABLE_SURFACES),
        "editable_rationale": (
            "src/zonghe_model_cache/__init__.py must export the telemetry surface; tests/conftest.py must "
            "provide MC4 fixtures. Neither changes an MC0-MC3 semantic outcome."
        ),
        "artifacts": artifacts,
    }
    out = REPO_ROOT / "outputs" / "MC4-FROZEN-INPUT-MANIFEST.json"
    out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print("wrote", out)
    print("  frozen artifacts:", len(artifacts))
    print("  editable surfaces:", len(MC4_EDITABLE_SURFACES))
    print("  runtime head:", report["entry_points"]["runtime_head"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
