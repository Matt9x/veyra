"""Workspace snapshotting — freezing final state as benchmark evidence.

Why: an external agent mutates a real workspace; the user's repository
may keep changing after the agent finishes. Historical benchmark truth
must not silently drift with the live repo, so the scorer consumes a
FROZEN snapshot, never a live path.

Snapshot format (``veritasbench-snapshot-v1``)::

    {
      "snapshot_version": "veritasbench-snapshot-v1",
      "source_root_name": "<basename only — no absolute user paths>",
      "files": [
        {"path": "rel/path", "sha256": "...", "bytes": 123,
         "binary": false, "text": "<utf-8 content or null>"}
      ],
      "excluded": [{"path": "...", "reason": "secret_or_excluded"}]
    }

Determinism: files are sorted by relative POSIX path; the snapshot hash
is sha256 over the canonical (sorted-key) JSON of the ``files`` array.
Safety: secret-looking files and dependency/cache directories are
excluded by pattern (path recorded, content never copied).
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
import os
from pathlib import Path, PurePosixPath

SNAPSHOT_VERSION = "veritasbench-snapshot-v1"
DEFAULT_TEXT_LIMIT_BYTES = 1_000_000

_EXCLUDED_DIR_NAMES = frozenset(
    {".git", "__pycache__", "node_modules", ".venv", "venv", ".pytest_cache",
     ".mypy_cache", ".ruff_cache", ".veritas", ".idea", ".vscode"}
)
_EXCLUDED_FILE_PATTERNS = (
    ".env", ".env.*", "*.pem", "*.key", "*.p12", "*.pfx", "*.pem.orig",
    "id_rsa*", "id_ed25519*", "id_ecdsa*", "credentials*.json",
    "*secret*", "*.sqlite3", "*.db", "*.keystore",
)


def _is_excluded(rel_parts: tuple[str, ...], name: str) -> bool:
    if any(part in _EXCLUDED_DIR_NAMES for part in rel_parts[:-1]):
        return True
    return any(fnmatch.fnmatch(name, pat) for pat in _EXCLUDED_FILE_PATTERNS)


def build_snapshot(root: str | Path, text_limit: int = DEFAULT_TEXT_LIMIT_BYTES) -> dict:
    """Freeze the final state of ``root`` into a portable snapshot dict."""
    root = Path(root).resolve()
    if not root.is_dir():
        raise ValueError(f"workspace root is not a directory: {root}")
    files: list[dict] = []
    excluded: list[dict] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(root).as_posix()
        rel_parts = tuple(PurePosixPath(rel).parts)
        if _is_excluded(rel_parts, path.name):
            excluded.append({"path": rel, "reason": "secret_or_excluded"})
            continue
        data = path.read_bytes()
        entry = {
            "path": rel,
            "sha256": hashlib.sha256(data).hexdigest(),
            "bytes": len(data),
            "binary": False,
            "text": None,
        }
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            entry["binary"] = True
        else:
            if len(data) <= text_limit:
                entry["text"] = text
            else:
                entry["binary"] = True  # decodable but too large to inline
        files.append(entry)
    files.sort(key=lambda f: f["path"])
    excluded.sort(key=lambda f: f["path"])
    return {
        "snapshot_version": SNAPSHOT_VERSION,
        "source_root_name": root.name,
        "files": files,
        "excluded": excluded,
    }


def snapshot_hash(snapshot: dict) -> str:
    """Deterministic hash over the file array (exclusions included)."""
    payload = json.dumps(
        {"files": snapshot["files"], "excluded": snapshot.get("excluded", [])},
        sort_keys=True,
        ensure_ascii=False,
    )
    return "sha256:" + hashlib.sha256(payload.encode("utf-8")).hexdigest()


def save_snapshot(snapshot: dict, out_path: str | Path) -> Path:
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(
        json.dumps(snapshot, indent=1, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return out_path


def load_snapshot(path: str | Path) -> dict:
    snapshot = json.loads(Path(path).read_text(encoding="utf-8"))
    if snapshot.get("snapshot_version") != SNAPSHOT_VERSION:
        raise ValueError(
            f"unsupported snapshot version: {snapshot.get('snapshot_version')!r} "
            f"(expected {SNAPSHOT_VERSION!r})"
        )
    return snapshot


def workspace_map(snapshot: dict) -> dict[str, str]:
    """relative path -> text content, for every inlined text file."""
    return {f["path"]: f["text"] for f in snapshot["files"] if f.get("text") is not None}
