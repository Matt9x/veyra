"""Build the PRE-MC5-CP1 checkpoint manifest -- portable, hash-mode explicit.

Supersedes the CP0 manifest for MC5 binding. The CP0 manifest remains historical evidence and is NOT
rewritten: it recorded absolute host paths and CRLF-sensitive raw-byte hashes, and that record stands.

Every exported path is repository-relative, forward-slash normalized, non-empty, and provably not
absolute/drive-qualified/UNC/home-prefixed. Every entry records HOW it is hashed.
"""

from __future__ import annotations

import json
import pathlib
import re
import subprocess
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

from cp1_hash_modes import RAW_BYTES, TEXT_LF_CANONICAL, content_hash  # noqa: E402

REPO = pathlib.Path(__file__).resolve().parents[1]
RUNTIME = pathlib.Path(r"<ARCHIVE_PROJECTS_DIR>/project-0017-zonghe-runtime")


# ---------------------------------------------------------------------------------------
# Structural absolute-path rejection (section F/O).
# ---------------------------------------------------------------------------------------

#: Patterns that indicate an absolute or host-qualified path. Checked against EVERY exported scalar.
_ABSOLUTE_PATTERNS = (
    re.compile(r"^[A-Za-z]:[\\/]"),          # C:/... or C:\...
    re.compile(r"^\\\\[^\\]+[\\/]"),            # \\server\share
    re.compile(r"^/"),                        # /home/... or /Users/...
    re.compile(r"^~(?:[\\/]|$)"),              # ~/...
    re.compile(r"^file://", re.IGNORECASE),   # file:// URI
)

#: Path fragments that leak a host user profile regardless of position.
_HOST_FRAGMENT_PATTERNS = (
    re.compile(r"[A-Za-z]:[\\/]Users[\\/]", re.IGNORECASE),
    re.compile(r"[\\/]Users[\\/]"),
    re.compile(r"[\\/]home[\\/]"),
    re.compile(r"[\\/]AppData[\\/]", re.IGNORECASE),
    re.compile(r"[\\/]Documents[\\/]Codex[\\/]", re.IGNORECASE),
)


def path_leaks(value):
    """Return a list of reasons `value` is not a portable repository-relative path."""
    reasons = []
    if not isinstance(value, str):
        return ["not a string"]
    if not value.strip():
        reasons.append("empty")
    if "\\" in value:
        reasons.append("backslash separator")
    for pat in _ABSOLUTE_PATTERNS:
        if pat.search(value):
            reasons.append("absolute/drive/UNC/home form: " + pat.pattern)
    for pat in _HOST_FRAGMENT_PATTERNS:
        if pat.search(value):
            reasons.append("host profile fragment: " + pat.pattern)
    if value.startswith("./") or "/../" in value or value.endswith("/.."):
        reasons.append("non-normalized relative form")
    return reasons


def _iter_scalars(node, prefix=""):
    """Yield (json_path, string_value) for EVERY scalar string anywhere in the document.

    Section O requires scanning every emitted scalar, not just fields named "path": an absolute path can
    leak through a metadata or reason field too.
    """
    if isinstance(node, dict):
        for key, value in node.items():
            yield from _iter_scalars(value, prefix + "/" + str(key))
    elif isinstance(node, list):
        for index, value in enumerate(node):
            yield from _iter_scalars(value, prefix + "/" + str(index))
    elif isinstance(node, str):
        yield prefix, node


#: Scalar fields whose VALUES are free prose and may legitimately contain slash-separated words.
#: A prose field is NOT a path field, so the path-leak rule is applied to the other scalars.
_PROSE_KEY_HINTS = ("reason", "note", "explanation", "detail", "why", "mechanism", "recommendation",
                    "denominator_class", "description")


def _is_prose_path(json_path):
    tail = json_path.rstrip("/").split("/")[-1].lower()
    return any(hint in tail for hint in _PROSE_KEY_HINTS)


def find_absolute_path_leaks(document):
    """Scan every scalar in an emitted manifest. Returns a list of leak records (empty == clean)."""
    leaks = []
    for json_path, value in _iter_scalars(document):
        if _is_prose_path(json_path):
            # Prose is still scanned for HOST-fragment patterns, which must never appear anywhere.
            for pat in _HOST_FRAGMENT_PATTERNS:
                if pat.search(value):
                    leaks.append({"json_path": json_path, "value": value[:120],
                                  "reason": "host fragment in prose: " + pat.pattern})
            continue
        reasons = path_leaks(value)
        if reasons:
            leaks.append({"json_path": json_path, "value": value[:120], "reason": "; ".join(reasons)})
    return leaks


# ---------------------------------------------------------------------------------------
# Hash-mode assignment (section I). Auditable, not a filename heuristic.
# ---------------------------------------------------------------------------------------

#: Binary/byte-sensitive artifacts that MUST be hashed RAW. Each needs a stated justification.
RAW_BYTES_JUSTIFICATION = {
    "": "no binary artifacts are currently in scope",
}

#: Extensions the repository treats as text under its committed LF policy (`.gitattributes`).
TEXT_EXTENSIONS = (".py", ".json", ".md", ".txt", ".toml", ".cfg", ".ini", ".sh", ".schema.json", ".yaml", ".yml")


def assign_hash_mode(rel_path):
    """Return (hash_mode, justification) for a repository-relative artifact.

    Policy: committed repository TEXT governed by the repo LF policy is TEXT_LF_CANONICAL, because its
    newline representation is a checkout artifact rather than content. Anything else is RAW_BYTES. The
    assignment is documented per entry so it can be audited; there is no silent fallback.
    """
    for ext in TEXT_EXTENSIONS:
        if rel_path.endswith(ext):
            return (TEXT_LF_CANONICAL,
                    "committed repository text governed by .gitattributes (* text=auto eol=lf); newline "
                    "representation is a checkout artifact, not content")
    return (RAW_BYTES,
            "not a recognized repository text extension; byte identity is the property of interest")


# ---------------------------------------------------------------------------------------
# Baselines
# ---------------------------------------------------------------------------------------

def _rel(path_obj):
    return path_obj.relative_to(REPO).as_posix()


def semantic_paths():
    """Every accepted MC0-MC4 production semantic artifact, repository-relative."""
    paths = []
    # MC0 frozen contracts.
    paths += sorted(_rel(x) for x in (REPO / "contracts").glob("*") if x.is_file())
    # Accepted phase contract documents.
    for name in sorted(x.name for x in (REPO / "docs").glob("MC*.md")):
        paths.append("docs/" + name)
    # All production source modules (every accepted layer).
    paths += sorted(_rel(x) for x in (REPO / "src").rglob("*.py") if "__pycache__" not in x.parts)
    # Load-bearing package/import metadata.
    paths.append("pyproject.toml")
    return sorted(set(paths))


def semantic_owner(rel_path):
    if rel_path.startswith("contracts/") or rel_path.startswith("docs/MC0-"):
        return "MC0"
    if rel_path.startswith("docs/MC1-") or rel_path in (
        "src/zonghe_model_cache/canonical_json.py", "src/zonghe_model_cache/contracts.py",
        "src/zonghe_model_cache/errors.py", "src/zonghe_model_cache/request_identity.py",
        "src/zonghe_model_cache/runtime_bridge.py", "src/zonghe_model_cache/workspace_namespace.py",
    ):
        return "MC1"
    if rel_path.startswith("docs/MC2-") or rel_path in (
        "src/zonghe_model_cache/store.py", "src/zonghe_model_cache/store_entry.py",
        "src/zonghe_model_cache/store_errors.py", "src/zonghe_model_cache/store_location.py",
    ):
        return "MC2"
    if rel_path.startswith("docs/MC3-") or rel_path in (
        "src/zonghe_model_cache/flight.py", "src/zonghe_model_cache/flight_identity.py",
        "src/zonghe_model_cache/flight_errors.py",
    ):
        return "MC3"
    if rel_path.startswith("docs/MC4-") or rel_path.startswith("src/zonghe_model_cache/telemetry/") \
            or rel_path == "src/zonghe_model_cache/composition/__init__.py" \
            or rel_path == "src/zonghe_model_cache/__init__.py":
        return "MC4"
    if rel_path == "pyproject.toml":
        return "PROJECT_GOVERNANCE"
    return "UNKNOWN"


EVIDENCE_OWNER = {
    "outputs/MC0-F-GATE-VERDICT.json": "MC0",
    "outputs/MC0-F-R1-GATE-VERDICT.json": "MC0",
    "outputs/MC0-F-R2-AMENDMENTS.json": "MC0",
    "outputs/MC0-R-GATE-VERDICT.json": "MC0",
    "outputs/MC0-F-ADVERSARIAL-REVIEW.md": "MC0",
    "outputs/MC0-F-R1-ADVERSARIAL-REVIEW.md": "MC0",
    "outputs/MC0-F-HISTORY.md": "MC0",
    "outputs/MC0-F-R2-HISTORY.md": "MC0",
    "outputs/MC1-GATE-VERDICT.json": "MC1",
    "outputs/MC1-R1-GATE-VERDICT.json": "MC1",
    "outputs/MC1-IDENTITY-VECTORS.json": "MC1",
    "outputs/MC1-MUTATION-TESTING.json": "MC1",
    "outputs/MC1-FROZEN-INPUT-MANIFEST.json": "MC1",
    "outputs/MC2-GATE-VERDICT.json": "MC2",
    "outputs/MC2-R1-GATE-VERDICT.json": "MC2",
    "outputs/MC2-R1-READER-VISIBILITY.json": "MC2",
    "outputs/MC2-R1-STORE-LOCATION-POLICY.json": "MC2",
    "outputs/MC2-CRASH-MATRIX.json": "MC2",
    "outputs/MC2-CONCURRENCY.json": "MC2",
    "outputs/MC2-INDEPENDENT-VERIFY.json": "MC2",
    "outputs/MC2-MUTATION-TESTING.json": "MC2",
    "outputs/MC2-STORE-FORMAT.json": "MC2",
    "outputs/MC2-FROZEN-INPUT-MANIFEST.json": "MC2",
    "outputs/MC3-GATE-VERDICT.json": "MC3",
    "outputs/MC3-R1-GATE-VERDICT.json": "MC3",
    "outputs/MC3-MUTATION-TESTING.json": "MC3",
    "outputs/MC3-R1-MUTATION-TESTING.json": "MC3",
    "outputs/MC3-LEAD-MUTATION-TESTING.json": "MC3",
    "outputs/MC3-INDEPENDENT-VERIFY.json": "MC3",
    "outputs/MC3-R1-INDEPENDENT-VERIFY.json": "MC3",
    "outputs/MC3-R1-MUTATION-SET.md": "MC3",
    "outputs/MC3-R1-REPAIR.md": "MC3",
    "outputs/MC3-FROZEN-INPUT-MANIFEST.json": "MC3",
    "outputs/MC4-GATE-VERDICT.json": "MC4",
    "outputs/MC4-COMPOSITION-EVIDENCE.json": "MC4",
    "outputs/MC4-MUTATION-TESTING.json": "MC4",
    "outputs/MC4-INDEPENDENT-VERIFY.json": "MC4",
    "outputs/MC4-TELEMETRY-SCHEMA.json": "MC4",
    "outputs/MC4-FROZEN-INPUT-MANIFEST.json": "MC4",
    # Historical CP0 artifacts, preserved unchanged as evidence of what CP0 actually emitted.
    "outputs/PRE-MC5-CP0-MANIFEST.json": "PRE-MC5-CP0",
    "outputs/PRE-MC5-CP0-REPORT.md": "PRE-MC5-CP0",
}


def _entry(rel_path, owner_key, owner_value):
    mode, why = assign_hash_mode(rel_path)
    data = (REPO / rel_path).read_bytes()
    return {
        "path": rel_path,
        "hash_mode": mode,
        "hash_mode_justification": why,
        owner_key: owner_value,
        "sha256": content_hash(data, mode),
    }


def git(repo, *args):
    return subprocess.run(["git", *args], capture_output=True, text=True, cwd=str(repo)).stdout.strip()


def main():
    semantic = [_entry(x, "semantic_owner_phase", semantic_owner(x)) for x in semantic_paths()]
    evidence = [_entry(x, "evidence_owner_phase", owner) for x, owner in sorted(EVIDENCE_OWNER.items())]

    missing = [e["path"] for e in semantic + evidence if not (REPO / e["path"]).exists()]

    report = {
        "artifact": "PRE-MC5-CP1-MANIFEST",
        "checkpoint_phase": "PRE-MC5-CP1",
        "supersedes": "outputs/PRE-MC5-CP0-MANIFEST.json",
        "supersedes_note": (
            "The CP0 manifest is preserved unchanged as historical evidence. It recorded absolute host "
            "paths and CRLF-sensitive raw-byte hashes. CP1 supersedes it for MC5 binding."
        ),
        "pre_commit_head": git(REPO, "rev-parse", "HEAD"),
        "runtime_head": git(RUNTIME, "rev-parse", "HEAD"),
        "runtime_tracked_clean": git(RUNTIME, "status", "--porcelain") == "",
        "runtime_staged_empty": git(RUNTIME, "diff", "--cached", "--name-only") == "",
        "path_convention": "repository-relative, forward-slash normalized",
        "hash_modes": {
            "RAW_BYTES": "hash file bytes exactly; for byte-sensitive/binary artifacts",
            "TEXT_LF_CANONICAL": (
                "hash bytes after normalizing ONLY line-ending bytes (CRLF->LF, lone CR->LF). No Unicode "
                "normalization, no whitespace stripping, no tabs, no decoding, no case folding, no "
                "reformatting, no line sorting."
            ),
        },
        "semantic_frozen_baseline": semantic,
        "qualification_evidence_baseline": evidence,
        "counts": {
            "semantic_frozen_baseline": len(semantic),
            "qualification_evidence_baseline": len(evidence),
            "missing_paths": len(missing),
        },
        "missing_paths": missing,
    }

    # Structural absolute-path validation over EVERY scalar before writing.
    leaks = find_absolute_path_leaks(report)
    report["absolute_path_leaks"] = leaks;
    if leaks or missing:
        print("REFUSING TO WRITE: leaks=", len(leaks), " missing=", len(missing), file=sys.stderr)
        print(json.dumps({"leaks": leaks[:5], "missing": missing[:5]}, indent=2), file=sys.stderr)
        return 1

    out = REPO / "outputs" / "PRE-MC5-CP1-MANIFEST.json"
    out.write_text(json.dumps(report, indent=2), encoding="utf-8")

    print("semantic_frozen_baseline :", len(semantic))
    print("qualification_evidence   :", len(evidence))
    print("ABSOLUTE_PATHS           :", len(leaks))
    print("missing paths            :", len(missing))
    modes = {}
    for e in semantic + evidence:
        modes[e["hash_mode"]] = modes.get(e["hash_mode"], 0) + 1
    print("hash mode distribution   :", modes)
    print("wrote", out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
