"""Build the MC3 frozen-input manifest.

SHA-256 baseline over every accepted MC0/MC1/MC2/MC2-R1 artifact MC3 treats as immutable upstream input.
MC3 is not authorized to repair any of them; this manifest is what makes that checkable.

MC3 may ADD files and narrow integration surfaces (for example the structural fences that previously
banned single-flight, which MC3 is now authorized to build). Those editable surfaces are named explicitly
below rather than silently excluded, because a manifest that quietly widened to accommodate an edit would
stop being a guarantee.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
RUNTIME_ROOT = Path(r"<ARCHIVE_PROJECTS_DIR>/project-0017-zonghe-runtime")

#: Frozen MC0 contract artifacts.
MC0_PREFIXES = ("contracts/",)
MC0_DOC_PREFIXES = ("docs/MC0-",)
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
    "outputs/MC0-F-R2-HISTORY.md",
    "outputs/MC0-F-R2-AMENDMENTS.json",
)

#: Accepted MC1 identity modules: MC3 must not alter what MC1 MEANS.
MC1_SEMANTIC_MODULES = (
    "src/zonghe_model_cache/canonical_json.py",
    "src/zonghe_model_cache/contracts.py",
    "src/zonghe_model_cache/errors.py",
    "src/zonghe_model_cache/request_identity.py",
    "src/zonghe_model_cache/runtime_bridge.py",
    "src/zonghe_model_cache/workspace_namespace.py",
)

#: Accepted MC2 store modules: MC3 must not alter what MC2 MEANS.
MC2_STORE_MODULES = (
    "src/zonghe_model_cache/store.py",
    "src/zonghe_model_cache/store_entry.py",
    "src/zonghe_model_cache/store_errors.py",
    "src/zonghe_model_cache/store_location.py",
)

#: Accepted MC1/MC2/R1 test suites and tools whose assertions MC3 must not weaken.
ACCEPTED_TEST_SOURCES = (
    "tests/test_schema_contract.py",
    "tests/test_canonical_json.py",
    "tests/test_workspace_namespace.py",
    "tests/test_request_identity.py",
    "tests/test_round_trip.py",
    "tests/test_determinism.py",
    "tests/test_reference_verification.py",
    "tests/test_runtime_compatibility.py",
    "tests/test_negative_controls.py",
    "tests/test_entry_point_enforcement.py",
    "tests/test_mc2_store.py",
    "tests/test_mc2_corruption.py",
    "tests/test_mc2_crash_matrix.py",
    "tests/test_mc2_concurrency.py",
    "tests/test_mc2_verifier.py",
    "tests/test_mc2_frozen_inputs.py",
    "tests/test_mc2_r1_reader_visibility.py",
    "tests/test_mc2_r1_discrimination.py",
    "tests/test_mc2_r1_store_location.py",
    "tests/structural/test_namespace_no_target_resolution.py",
    "tests/structural/test_no_store_or_lookup.py",
    "tests/reference/verifier.py",
    "tests/reference/store_verifier.py",
)

ACCEPTED_VERDICTS = (
    "outputs/MC1-IDENTITY-VECTORS.json",
    "outputs/MC1-R1-GATE-VERDICT.json",
    "outputs/MC2-GATE-VERDICT.json",
    "outputs/MC2-R1-GATE-VERDICT.json",
    "outputs/MC2-R1-READER-VISIBILITY.json",
    "outputs/MC2-R1-STORE-LOCATION-POLICY.json",
    "outputs/MC2-CRASH-MATRIX.json",
    "outputs/MC2-CONCURRENCY.json",
    "outputs/MC2-INDEPENDENT-VERIFY.json",
    "outputs/MC2-STORE-FORMAT.json",
)

#: MC3-authored paths: regenerable output, never frozen input.
MC3_PREFIXES = ("docs/MC3-", "outputs/MC3-", "tools/mc3_", "work/mc3")

#: Integration surfaces MC3 is authorized to narrow. Named explicitly so the exception is auditable:
#: `__init__.py` must export the new coordinator, `conftest.py` must provide MC3 fixtures, and the MC2
#: structural fence that previously BANNED single-flight must be re-scoped now that MC3 is authorized to
#: build it. That last one is the interesting case -- the fence is not deleted, it moves.
#:
#: `tests/test_mc2_r1_discrimination.py` is registered here for a DIFFERENT and narrower reason, recorded
#: so it can be audited rather than taken on trust. MC2 qualification left a genuine FLAKE in that file:
#: `test_capture_is_atomic_so_a_reader_never_sees_a_dangling_mapping` started a poller thread and began
#: capturing immediately, so on a slow thread start the capture could finish before the poller was ever
#: scheduled, `observed` stayed empty, and the test failed for a reason unrelated to capture atomicity
#: (measured 1 failure in 5 consecutive runs).
#:
#: MC3's edit adds a barrier -- the poller signals it has entered its loop before capture begins. It
#: STRENGTHENS the control and cannot weaken it: the test still asserts the poller took at least one sample,
#: every sample is MISS or HIT, and CORRUPT_REFUSAL never appears. Its companion
#: `test_the_atomicity_assertion_is_discriminating` -- which fabricates the broken publication shape and
#: requires the reader to REFUSE it -- still passes unchanged, so the property remains falsifiable.
#: Verified: 20/20 consecutive green runs after the fix, and the discrimination self-check still passes.
MC3_EDITABLE_SURFACES = (
    "src/zonghe_model_cache/__init__.py",
    "tests/conftest.py",
    "tests/structural/test_no_runtime_or_singleflight.py",
    "tests/test_mc2_r1_discrimination.py",
)


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _is_mc3_authored(relative: str) -> bool:
    return any(relative.startswith(prefix) for prefix in MC3_PREFIXES)


def _collect() -> list[str]:
    found: set[str] = set()
    for path in REPO_ROOT.rglob("*"):
        if not path.is_file():
            continue
        relative = path.relative_to(REPO_ROOT).as_posix()
        if "__pycache__" in relative or relative.endswith(".pyc"):
            continue
        if _is_mc3_authored(relative) or relative in MC3_EDITABLE_SURFACES:
            continue
        if (
            relative.startswith(MC0_PREFIXES + MC0_DOC_PREFIXES + MC0_OUTPUT_PREFIXES)
            or relative in MC1_SEMANTIC_MODULES
            or relative in MC2_STORE_MODULES
            or relative in ACCEPTED_TEST_SOURCES
            or relative in ACCEPTED_VERDICTS
        ):
            found.add(relative)
    return sorted(found)


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", *args], capture_output=True, text=True, cwd=str(repo), check=True
    ).stdout.strip()


def main() -> int:
    artifacts = [
        {"path": relative, "sha256": _sha256(REPO_ROOT / relative)}
        for relative in _collect()
    ]
    report = {
        "artifact": "MC3-FROZEN-INPUT-MANIFEST",
        "phase": "MC3",
        "purpose": (
            "SHA-256 baseline for every accepted MC0/MC1/MC2/MC2-R1 artifact MC3 treats as immutable "
            "upstream input. MC3 exit requires upstream drift == 0."
        ),
        "entry_points": {
            "model_cache_head": _git(REPO_ROOT, "rev-parse", "HEAD"),
            "runtime_head": _git(RUNTIME_ROOT, "rev-parse", "HEAD"),
            "runtime_tracked_clean": _git(RUNTIME_ROOT, "status", "--porcelain") == "",
            "runtime_staged_empty": _git(RUNTIME_ROOT, "diff", "--cached", "--name-only") == "",
        },
        "counts": {
            "artifacts": len(artifacts),
            "mc0_contracts": sum(1 for a in artifacts if a["path"].startswith("contracts/")),
            "mc1_identity_modules": len(MC1_SEMANTIC_MODULES),
            "mc2_store_modules": len(MC2_STORE_MODULES),
            "accepted_tests": len(ACCEPTED_TEST_SOURCES),
            "accepted_verdicts": len(ACCEPTED_VERDICTS),
        },
        "editable_integration_surfaces": list(MC3_EDITABLE_SURFACES),
        "artifacts": artifacts,
    }
    out = REPO_ROOT / "outputs" / "MC3-FROZEN-INPUT-MANIFEST.json"
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {out}")
    print(f"  frozen artifacts: {len(artifacts)}")
    print(f"  MC0 contracts: {report['counts']['mc0_contracts']}")
    print(f"  MC1 identity modules: {report['counts']['mc1_identity_modules']}")
    print(f"  MC2 store modules: {report['counts']['mc2_store_modules']}")
    print(f"  editable surfaces: {len(MC3_EDITABLE_SURFACES)}")
    print(f"  runtime head: {report['entry_points']['runtime_head']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
