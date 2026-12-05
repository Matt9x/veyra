"""Build the MC2 frozen input manifest.

Hashes every MC0/MC1 artifact MC2 treats as immutable upstream input, BEFORE MC2 writes any code.
MC2 is not authorized to repair MC0 or MC1; this manifest is what makes that checkable.

Covers: all MC0 frozen contract artifacts, accepted MC1 production source, MC1 golden identity
vectors, MC1 gate verdicts, the R2 workspace-namespace contract, and the MC1-R1 gate verdict.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
RUNTIME_ROOT = Path(r"<ARCHIVE_PROJECTS_DIR>/project-0017-zonghe-runtime")

#: Frozen MC0 contract artifacts (all of contracts/, plus the MC0 record docs).
MC0_PREFIXES = ("contracts/", "docs/MC0-")
MC0_OUTPUT_PREFIXES = (
    "outputs/MC0-F-ADVERSARIAL-REVIEW.md",
    "outputs/MC0-F-GATE-VERDICT.json",
    "outputs/MC0-F-HISTORY.md",
    "outputs/MC0-F-R1-ADVERSARIAL-REVIEW.md",
    "outputs/MC0-F-R1-GATE-VERDICT.json",
    "outputs/MC0-R-",
    "outputs/mc0f-",
    "outputs/mc0r-",
    "outputs/2026-",
)

#: Accepted MC1 production source: the identity modules whose SEMANTICS MC2 must not alter.
#:
#: Deliberately NOT the whole of `src/zonghe_model_cache/`, `tests/` or `tools/`. An earlier version
#: froze those trees wholesale and then reported three legitimate MC2 integration edits as "upstream
#: drift" -- `__init__.py` (which must export the new store symbols), `tests/conftest.py` (which must
#: provide MC2 fixtures) and the MC1 structural fence (whose scope legitimately narrows once MC2 is
#: authorized to build the store that fence used to forbid).
#:
#: The distinction that matters: MC2 must not change what MC1 *means*, but it must be able to add to
#: the package surface and to the test scaffolding. Freezing the whole tree conflated the two and
#: would have forced either a false PASS or a false BLOCKED. So the manifest freezes the identity
#: MODULES -- the semantics -- and leaves the integration surfaces editable, with the three editable
#: files named explicitly below so the exception is visible rather than accidental.
MC1_SEMANTIC_MODULES = (
    "src/zonghe_model_cache/canonical_json.py",
    "src/zonghe_model_cache/contracts.py",
    "src/zonghe_model_cache/errors.py",
    "src/zonghe_model_cache/request_identity.py",
    "src/zonghe_model_cache/runtime_bridge.py",
    "src/zonghe_model_cache/workspace_namespace.py",
)

#: Accepted MC1 test suites and tools whose assertions MC2 must not weaken.
MC1_TEST_SOURCES = (
    "tests/test_canonical_json.py",
    "tests/test_determinism.py",
    "tests/test_entry_point_enforcement.py",
    "tests/test_negative_controls.py",
    "tests/test_reference_verification.py",
    "tests/test_request_identity.py",
    "tests/test_round_trip.py",
    "tests/test_runtime_compatibility.py",
    "tests/test_schema_contract.py",
    "tests/test_workspace_namespace.py",
    "tests/reference/verifier.py",
    "tests/structural/test_namespace_no_target_resolution.py",
)

#: MC2-editable integration surfaces. Named explicitly so the exception is auditable.
MC2_EDITABLE_SURFACES = (
    "src/zonghe_model_cache/__init__.py",
    "tests/conftest.py",
    "tests/structural/test_no_store_or_lookup.py",
)
MC1_FILES = (
    "docs/MC1-EXACT-REQUEST-IDENTITY.md",
    "docs/MC1-R1-WORKSPACE-NAMESPACE-REPAIR.md",
    "outputs/MC1-IDENTITY-VECTORS.json",
    "outputs/MC1-R1-GATE-VERDICT.json",
    "outputs/MC1-GATE-VERDICT.json",
    "outputs/MC1-FROZEN-INPUT-MANIFEST.json",
    "outputs/MC0-F-R2-HISTORY.md",
    "outputs/MC0-F-R2-AMENDMENTS.json",
    "pyproject.toml",
)

#: MC2-authored outputs: evidence produced BY this phase, never frozen input.
MC2_PREFIXES = ("docs/MC2-", "outputs/MC2-", "work/mc2", "tools/mc2")


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _is_mc2_authored(relative: str) -> bool:
    return any(relative.startswith(p) for p in MC2_PREFIXES)


def _collect() -> list[str]:
    found: set[str] = set()
    for path in REPO_ROOT.rglob("*"):
        if not path.is_file():
            continue
        relative = path.relative_to(REPO_ROOT).as_posix()
        if "__pycache__" in relative or relative.endswith(".pyc"):
            continue
        if _is_mc2_authored(relative):
            continue
        if relative in MC2_EDITABLE_SURFACES:
            continue
        if relative.startswith(MC0_PREFIXES + MC0_OUTPUT_PREFIXES):
            found.add(relative)
        elif relative in MC1_SEMANTIC_MODULES or relative in MC1_TEST_SOURCES or relative in MC1_FILES:
            found.add(relative)
    return sorted(found)


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", *args], capture_output=True, text=True, cwd=str(repo), check=True
    ).stdout.strip()


def main() -> int:
    paths = _collect()
    artifacts = [
        {
            "path": relative,
            "sha256": _sha256(REPO_ROOT / relative),
            "bytes": (REPO_ROOT / relative).stat().st_size,
        }
        for relative in paths
    ]

    report = {
        "artifact": "MC2-FROZEN-INPUT-MANIFEST",
        "phase": "MC2",
        "purpose": (
            "SHA-256 baseline for every MC0/MC1 artifact MC2 treats as immutable upstream input.",
            "MC2 exit requires upstream drift == 0. MC2 is not authorized to repair MC0 or MC1."
        ),
        "entry_points": {
            "model_cache_head": _git(REPO_ROOT, "rev-parse", "HEAD"),
            "runtime_head": _git(RUNTIME_ROOT, "rev-parse", "HEAD"),
            "runtime_tracked_clean": _git(RUNTIME_ROOT, "status", "--porcelain") == "",
            "runtime_staged_empty": _git(RUNTIME_ROOT, "diff", "--cached", "--name-only") == "",
        },
        "counts": {
            "artifacts": len(artifacts),
            "mc0_contract": sum(1 for a in artifacts if a["path"].startswith("contracts/")),
            "mc1_source": sum(1 for a in artifacts if a["path"].startswith("src/")),
            "mc1_tests": sum(1 for a in artifacts if a["path"].startswith("tests/")),
        },
        "artifacts": artifacts,
    }

    out = REPO_ROOT / "outputs" / "MC2-FROZEN-INPUT-MANIFEST.json"
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {out}")
    print(f"  artifacts: {len(artifacts)}")
    print(f"  MC0 contracts: {report['counts']['mc0_contract']}")
    print(f"  MC1 source files: {report['counts']['mc1_source']}")
    print(f"  MC1 test files: {report['counts']['mc1_tests']}")
    print(f"  runtime head: {report['entry_points']['runtime_head']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
