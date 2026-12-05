"""Build the MC1 frozen input manifest.

Hashes every MC0 artifact that MC1 treats as immutable input, before and after implementation.
This artifact is the drift baseline: `MC0_FROZEN_ARTIFACT_DRIFT` must be 0 at MC1 exit.

The artifact list is the union of:

* every file referenced by `docs/MC0-MODEL-CACHE-CONTRACT.md`;
* every file referenced by `outputs/MC0-F-R1-GATE-VERDICT.json`;
* every file under `contracts/`, `docs/`, and `outputs/` that existed before MC1 wrote anything.

MC1-authored outputs are explicitly EXCLUDED, since they are not frozen inputs.
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]

#: This-repair-authored documentation, source, tooling, and evidence: NOT frozen MC0 input.
#:
#: Two generations of this list were learned the hard way. Version 1 enumerated evidence files by
#: name, so a newly added artifact was frozen into the manifest and reported as drift the moment it
#: was regenerated. Version 2 used `outputs/MC1-*` prefixes, which then missed
#: `outputs/MC0-F-R2-AMENDMENTS.json` -- an R2-authored evidence file whose NAME begins with `MC0-`
#: because it records an MC0-level repair.
#:
#: So the rule is now: exclude the MC0 **baseline census/freeze outputs that existed before any
#: repair** by an explicit allowlist of what IS frozen, rather than trying to name everything that is
#: not. `FROZEN_BASELINE` below is the authority; everything else in those trees is generated
#: evidence.
#: The frozen MC0 baseline: artifacts that existed and were frozen BEFORE any repair phase, plus the
#: repair-phase verdicts/history that RECORD the repairs. Everything here must stay byte-stable, so
#: `contracts/` is frozen in full (it holds the machine contracts) and the MC0 record documents are
#: named individually.
#:
#: `contracts/` is listed as a bare prefix deliberately: the R2 repair AMENDED two contract files, and
#: an amended file must still be tracked so the change is visible as recorded drift rather than
#: vanishing from the manifest. Excluding amended contracts would hide the very drift N27 exists to
#: surface.
FROZEN_BASELINE = (
    "contracts/",
    "docs/MC0-",
    "outputs/MC0-F-ADVERSARIAL-REVIEW.md",
    "outputs/MC0-F-GATE-VERDICT.json",
    "outputs/MC0-F-HISTORY.md",
    "outputs/MC0-F-R1-ADVERSARIAL-REVIEW.md",
    "outputs/MC0-F-R1-GATE-VERDICT.json",
    # NOTE: `outputs/MC0-F-R2-HISTORY.md` and `outputs/MC0-F-R2-AMENDMENTS.json` are deliberately
    # ABSENT: they are produced BY the R2 repair and regenerated on every run, so freezing them would
    # report the repair as drift against itself. They are named `MC0-F-R2-*` because they RECORD an
    # MC0-level repair, not because they are MC0 baseline input.
    "outputs/MC0-R-",
    "outputs/mc0f-",
    "outputs/mc0r-",
    "outputs/2026-",
)

#: Authored by a repair phase (MC1 or MC0-F-R2). Regenerable evidence, never frozen input.
REPAIR_PREFIXES = (
    "docs/MC1-",
    "outputs/MC1-",
    "outputs/MC0-F-R2-",
    "src/",
    "tests/",
    "tools/",
    "work/",
    "pyproject.toml",
)


def is_mc1_authored(relative: str) -> bool:
    """True for anything a repair phase produced -- regenerable evidence, never frozen input.

    A path is frozen only if it matches `FROZEN_BASELINE` AND matches no repair prefix. The second
    clause is what keeps `outputs/MC0-F-R2-AMENDMENTS.json` out: it is named `MC0-F-R2-*` because it
    records an MC0-level repair, but it is produced BY the repair and regenerated on every run.
    """
    if any(relative.startswith(prefix) for prefix in REPAIR_PREFIXES):
        return True
    return not any(relative.startswith(prefix) for prefix in FROZEN_BASELINE)


def sha256_of(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def referenced_artifacts() -> set[str]:
    """Every artifact path named in the two frozen authority documents."""
    found: set[str] = set()
    pattern = re.compile(r"`([A-Za-z0-9_./\-]+\.(?:json|md|py))`")
    for relative in (
        "docs/MC0-MODEL-CACHE-CONTRACT.md",
        "outputs/MC0-F-R1-GATE-VERDICT.json",
    ):
        text = (REPO_ROOT / relative).read_text(encoding="utf-8")
        for match in pattern.finditer(text):
            candidate = match.group(1)
            for prefix in ("contracts/", "docs/", "outputs/"):
                resolved = f"{prefix}{candidate}"
                path = REPO_ROOT / prefix / candidate
                if not path.is_file():
                    continue
                # A frozen document may REFERENCE a repair-phase artifact -- for example the R2
                # namespace contract deliberately points at `outputs/MC0-F-R2-HISTORY.md`, which
                # preserves the rejected R1 text. Being mentioned is not the same as being frozen
                # input, so the same exclusion used everywhere else applies here too. Without this,
                # the reference itself pulled a regenerated repair record back into the baseline.
                if is_mc1_authored(resolved):
                    continue
                found.add(resolved)
                break
            else:
                if (REPO_ROOT / candidate).is_file() and not is_mc1_authored(candidate):
                    found.add(candidate)
    return found


def all_pre_mc1_artifacts() -> set[str]:
    """Every file under the MC0 artifact directories that MC1 did not author."""
    found: set[str] = set()
    for directory in ("contracts", "docs", "outputs"):
        for path in (REPO_ROOT / directory).rglob("*"):
            if not path.is_file():
                continue
            if "__pycache__" in path.parts:
                continue
            relative = path.relative_to(REPO_ROOT).as_posix()
            if is_mc1_authored(relative):
                continue
            found.add(relative)
    return found


def git(*args: str) -> str:
    return subprocess.run(
        ["git", *args], capture_output=True, text=True, cwd=str(REPO_ROOT), check=True
    ).stdout.strip()


def runtime_state() -> dict:
    runtime = Path(r"<ARCHIVE_PROJECTS_DIR>/project-0017-zonghe-runtime")
    if not runtime.is_dir():
        return {"present": False}

    def rt(*args: str) -> str:
        return subprocess.run(
            ["git", *args], capture_output=True, text=True, cwd=str(runtime), check=True
        ).stdout.strip()

    return {
        "present": True,
        "path": str(runtime),
        "head": rt("rev-parse", "HEAD"),
        "tracked_clean": rt("status", "--porcelain") == "",
        "staged_empty": rt("diff", "--cached", "--name-only") == "",
    }


def build() -> dict:
    referenced = referenced_artifacts()
    everything = all_pre_mc1_artifacts()
    paths = sorted(referenced | everything)

    artifacts = []
    for relative in paths:
        path = REPO_ROOT / relative
        artifacts.append(
            {
                "path": relative,
                "sha256": sha256_of(path),
                "bytes": path.stat().st_size,
                "referenced_by_frozen_docs": relative in referenced,
            }
        )

    runtime = runtime_state()
    return {
        "artifact": "MC1-FROZEN-INPUT-MANIFEST",
        "phase": "MC1",
        "purpose": (
            "Hash baseline for every frozen MC0 artifact MC1 treats as immutable input. MC1 exit",
            "requires MC0_FROZEN_ARTIFACT_DRIFT == 0 against this manifest."
        ),
        "entry_points": {
            "model_cache_head": git("rev-parse", "HEAD"),
            "runtime": runtime,
        },
        "counts": {
            "artifacts": len(artifacts),
            "referenced_by_frozen_docs": sum(1 for a in artifacts if a["referenced_by_frozen_docs"]),
        },
        "artifacts": artifacts,
    }


def main() -> int:
    manifest = build()
    out = REPO_ROOT / "outputs" / "MC1-FROZEN-INPUT-MANIFEST.json"
    out.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {out}")
    print(f"  artifacts: {manifest['counts']['artifacts']}")
    print(f"  referenced by frozen docs: {manifest['counts']['referenced_by_frozen_docs']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
