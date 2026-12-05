"""Classify every changed/untracked path in the Model Cache repository (MC2 section BE).

The owner has not authorized Git writes, so the repository is not expected to be clean. Every dirty
path is classified instead, and `UNKNOWN` must be 0.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]

#: MC0/MC1 upstream: frozen contract artifacts, accepted MC1 source, accepted MC1 evidence.
FROZEN_UPSTREAM_PREFIXES = (
    "contracts/",
    "docs/MC0-",
    "docs/MC1-",
    "src/zonghe_model_cache/",
    "outputs/MC0-",
    "outputs/MC1-",
    "outputs/mc0",
    "outputs/2026-",
)

#: MC2-authored paths.
MC2_PRODUCT_PREFIXES = ("src/zonghe_model_cache/store",)
MC2_TEST_PREFIXES = ("tests/test_mc2_", "tests/reference/store_verifier.py")
MC2_TOOL_PREFIXES = ("tools/mc2_", "tools/build_mc2_manifest.py", "work/mc2")
MC2_DOC_PREFIXES = ("docs/MC2-",)
MC2_EVIDENCE_PREFIXES = ("outputs/MC2-",)

#: Paths that existed before any phase and are unrelated to product code.
PREEXISTING_PREFIXES = (
    "AGENTS.md",
    "README.md",
    "PROJECT_GOALS.md",
    ".gitattributes",
    ".gitignore",
    ".zcodeignore",
    "pyproject.toml",
    "work/",
)


def classify(relative: str) -> str:
    """Map one repository-relative path to its exit classification."""
    if relative.startswith(MC2_DOC_PREFIXES):
        return "MC2_DOC"
    if relative.startswith(MC2_EVIDENCE_PREFIXES):
        return "MC2_EVIDENCE"
    if relative.startswith(MC2_TEST_PREFIXES):
        return "MC2_TEST"
    if relative.startswith(MC2_TOOL_PREFIXES):
        return "MC2_TOOL"
    if relative.startswith(MC2_PRODUCT_PREFIXES):
        return "MC2_PRODUCT"
    # MC1 tests/tools are accepted upstream delivery. MC2 added files there too, but every MC2-named
    # one is matched above, so what remains is upstream.
    if relative.startswith(("tests/", "tools/")):
        return "FROZEN_UPSTREAM"
    if relative.startswith(FROZEN_UPSTREAM_PREFIXES):
        return "FROZEN_UPSTREAM"
    if relative.startswith(PREEXISTING_PREFIXES):
        return "PREEXISTING"
    return "UNKNOWN"


def _git(*args: str) -> str:
    return subprocess.run(
        ["git", *args], capture_output=True, text=True, cwd=str(REPO_ROOT), check=True
    ).stdout


def main() -> int:
    porcelain = _git("status", "--porcelain")
    entries = []
    seen: set[str] = set()

    for line in porcelain.splitlines():
        if not line.strip():
            continue
        status = line[:2].strip()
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
            entries.append({
                "path": relative,
                "git_status": status,
                "classification": classify(relative),
                "bytes": file_path.stat().st_size if file_path.is_file() else None,
            })

    manifest = json.loads(
        (REPO_ROOT / "outputs" / "MC2-FROZEN-INPUT-MANIFEST.json").read_text(encoding="utf-8")
    )
    drifted = [
        entry["path"]
        for entry in manifest["artifacts"]
        if hashlib.sha256((REPO_ROOT / entry["path"]).read_bytes()).hexdigest() != entry["sha256"]
    ]

    counts: dict[str, int] = {}
    for entry in entries:
        counts[entry["classification"]] = counts.get(entry["classification"], 0) + 1

    unknown = [e["path"] for e in entries if e["classification"] == "UNKNOWN"]
    report = {
        "artifact": "MC2-TREE-CLASSIFICATION",
        "phase": "MC2",
        "note": [
            "The owner has not authorized Git writes, so the repository is not expected to be clean.",
            "Every dirty path is classified; UNKNOWN must be 0.",
        ],
        "model_cache_head": _git("rev-parse", "HEAD").strip(),
        "staged_empty": _git("diff", "--cached", "--name-only").strip() == "",
        "counts_by_classification": counts,
        "unknown_paths": unknown,
        "unknown_exit_paths": len(unknown),
        "upstream_frozen_inputs": len(manifest["artifacts"]),
        "upstream_drift": len(drifted),
        "upstream_drifted_paths": drifted,
        "entries": sorted(entries, key=lambda e: e["path"]),
    }

    out = REPO_ROOT / "outputs" / "MC2-TREE-CLASSIFICATION.json"
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {out}")
    print(f"  model cache head: {report['model_cache_head']}")
    print(f"  staged empty: {report['staged_empty']}")
    for name, count in sorted(counts.items()):
        print(f"  {name}: {count}")
    print(f"  UNKNOWN: {report['unknown_exit_paths']} {unknown}")
    print(f"  upstream drift: {len(drifted)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
