"""Classify every changed/untracked path in the Model Cache repository (MC1 §AQ).

MC0 artifacts are still uncommitted, so the repository is not expected to be clean. Instead every
dirty path is classified, and `UNKNOWN` must be 0 at MC1 exit.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]

#: Paths that were already present and dirty before MC1 began.
PREEXISTING_PREFIXES = ("contracts/", "docs/MC0-", "outputs/MC0-", "outputs/2026-", "outputs/mc0")
FROZEN_MC0_PREFIXES = ("contracts/", "docs/MC0-", "outputs/MC0-", "outputs/2026-", "outputs/mc0")
MC1_PRODUCT_PREFIXES = ("src/",)
MC1_TEST_PREFIXES = ("tests/",)
MC1_DOC_PREFIXES = ("docs/MC1-",)
MC1_EVIDENCE_PREFIXES = ("outputs/MC1-",)
MC1_TOOL_PREFIXES = ("tools/", "work/")


def _git(*args: str) -> str:
    return subprocess.run(
        ["git", *args], capture_output=True, text=True, cwd=str(REPO_ROOT), check=True
    ).stdout


def classify(relative: str) -> str:
    if relative in {"pyproject.toml"}:
        return "MC1_PRODUCT"
    if relative.startswith(MC1_EVIDENCE_PREFIXES):
        return "FROZEN_MC0_ARTIFACT" if relative.startswith("outputs/MC0") else "MC1_EVIDENCE"
    if relative.startswith(MC1_DOC_PREFIXES):
        return "MC1_DOC"
    if relative.startswith(MC1_PRODUCT_PREFIXES):
        return "MC1_PRODUCT"
    if relative.startswith(MC1_TEST_PREFIXES):
        return "MC1_TEST"
    if relative.startswith(MC1_TOOL_PREFIXES):
        return "MC1_TOOL"
    if relative.startswith(FROZEN_MC0_PREFIXES):
        return "FROZEN_MC0_ARTIFACT"
    return "UNKNOWN"


def main() -> int:
    porcelain = _git("status", "--porcelain")
    entries = []
    seen: set[str] = set()

    for line in porcelain.splitlines():
        if not line.strip():
            continue
        status = line[:2]
        path = line[3:].strip().strip('"')
        if path.endswith("/"):
            root = REPO_ROOT / path
            files = [p for p in root.rglob("*") if p.is_file() and "__pycache__" not in p.parts]
        else:
            files = [REPO_ROOT / path]
        for file_path in files:
            relative = file_path.relative_to(REPO_ROOT).as_posix()
            if "__pycache__" in relative or relative.endswith(".pyc"):
                continue
            if relative in seen:
                continue
            seen.add(relative)
            entries.append(
                {
                    "path": relative,
                    "git_status": status.strip(),
                    "classification": classify(relative),
                    "bytes": file_path.stat().st_size if file_path.is_file() else None,
                }
            )

    # MC0 artifact drift: re-hash against the entry manifest.
    manifest_path = REPO_ROOT / "outputs" / "MC1-FROZEN-INPUT-MANIFEST.json"
    drifted: list[str] = []
    frozen_count = 0
    if manifest_path.exists():
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        for artifact in manifest["artifacts"]:
            path = REPO_ROOT / artifact["path"]
            frozen_count += 1
            if not path.is_file():
                drifted.append(f"{artifact['path']} (missing)")
                continue
            actual = hashlib.sha256(path.read_bytes()).hexdigest()
            if actual != artifact["sha256"]:
                drifted.append(artifact["path"])

    counts: dict[str, int] = {}
    for entry in entries:
        counts[entry["classification"]] = counts.get(entry["classification"], 0) + 1

    report = {
        "artifact": "MC1-TREE-CLASSIFICATION",
        "phase": "MC1",
        "note": (
            "MC0 artifacts are uncommitted by owner policy, so the repository is not expected to",
            "be clean. Every dirty path is classified; UNKNOWN must be 0."
        ),
        "model_cache_head": _git("rev-parse", "HEAD").strip(),
        "staged_empty": _git("diff", "--cached", "--name-only").strip() == "",
        "counts_by_classification": counts,
        "unknown_paths": [e["path"] for e in entries if e["classification"] == "UNKNOWN"],
        "unknown_exit_paths": sum(1 for e in entries if e["classification"] == "UNKNOWN"),
        "frozen_artifacts_checked": frozen_count,
        "mc0_frozen_hash_drift": drifted,
        "mc0_frozen_hash_drift_count": len(drifted),
        "entries": sorted(entries, key=lambda e: e["path"]),
    }

    out = REPO_ROOT / "outputs" / "MC1-TREE-CLASSIFICATION.json"
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    print(f"wrote {out}")
    print(f"  model cache head: {report['model_cache_head']}")
    print(f"  staged empty: {report['staged_empty']}")
    for name, count in sorted(counts.items()):
        print(f"  {name}: {count}")
    print(f"  UNKNOWN: {report['unknown_exit_paths']}")
    print(f"  frozen artifacts checked: {frozen_count}")
    print(f"  MC0 frozen hash drift: {len(drifted)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
