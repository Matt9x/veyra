"""P4 Context Engine v1: bounded repo orientation for the agent context.

Candidate order from the development plan (§14 P4): repo tree, git info, then
lightweight AST symbols. Tree-sitter / LSP / vector RAG stay deferred until the
cheap layers stop paying for themselves.

The digest is orientation data only. It never widens permissions: the agent
still reaches files through the eight-tool boundary, and excluded directories
(sensitive paths, runtime artifacts, dependency caches) are never listed.
"""

from __future__ import annotations

import ast
import hashlib
import re
import subprocess
from pathlib import Path

from .subprocess_util import run_bounded

# WP20 (OPT21): the explicit-mention extractor. A path-like token in the task
# text (a slash-containing word, or a word with a known source suffix) is an
# EXPLICIT mention: the digest ranks those files/symbols first, deterministically.
_MENTION_TOKEN = re.compile(r"[A-Za-z0-9_./\\-]+")
_MENTION_SUFFIXES = (
    ".py", ".js", ".ts", ".tsx", ".jsx", ".json", ".md", ".txt", ".toml",
    ".yaml", ".yml", ".cfg", ".ini", ".sh", ".bat", ".ps1", ".rs", ".go",
)


def explicit_mentions(text: str | None) -> tuple[str, ...]:
    """Deterministic explicit path/symbol mentions from task text.

    A token counts when it contains a path separator or ends in a known source
    suffix. Order is first-occurrence; duplicates removed; lowercase-normalized
    for matching against the tree's relative paths.
    """
    if not text:
        return ()
    mentions: list[str] = []
    for token in _MENTION_TOKEN.findall(text):
        candidate = token.strip("./")
        if not candidate or candidate in ("..", "."):
            continue
        lowered = candidate.lower()
        if "/" in lowered or lowered.endswith(_MENTION_SUFFIXES):
            if lowered not in mentions:
                mentions.append(lowered)
    return tuple(mentions)

# Directories that carry no orientation value or must never be surfaced
# (runtime artifacts, dependency caches, VCS internals, project-private state).
EXCLUDED_DIRS = {
    ".git",
    ".hg",
    ".svn",
    ".workbuddy",
    ".venv",
    "venv",
    "__pycache__",
    "node_modules",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "dist",
    "build",
    "runtime",
    "traces",
    ".idea",
    ".vscode",
}

# Sensitive file basenames that must not appear in the digest, mirroring the
# redaction policy used elsewhere in the harness.
SENSITIVE_SUFFIXES = (".env", ".pem", ".key", ".secret")
SENSITIVE_NAME_PARTS = ("secret", "credential", "password", "token")


class RepoMap:
    """Builds a bounded, cached digest of a repository workspace."""

    def __init__(
        self,
        repo_root: Path,
        *,
        max_entries: int = 200,
        max_depth: int = 6,
        max_chars: int = 4_000,
        max_symbol_files: int = 20,
        max_symbol_lines: int = 800,
    ):
        if max_entries <= 0 or max_depth <= 0 or max_chars <= 0:
            raise ValueError("repo map limits must be positive")
        self.repo_root = repo_root.resolve()
        self.max_entries = max_entries
        self.max_depth = max_depth
        self.max_chars = max_chars
        self.max_symbol_files = max_symbol_files
        self.max_symbol_lines = max_symbol_lines
        self._cached: dict | None = None
        self._cached_fingerprint: str | None = None

    def digest(self, *, refresh: bool = False, mention_paths: tuple[str, ...] | None = None) -> dict:
        """The bounded digest, WP20 semantics:

        - **Change fingerprint**: the cache is valid only while the tree
          identity (paths + sizes + mtimes of the bounded walk) is unchanged;
          a created/deleted/renamed/EDITED file invalidates it. ``refresh``
          still forces a rebuild.
        - **Deterministic relevance**: ``mention_paths`` (explicit mentions
          extracted from the task text) rank their files/symbols FIRST;
          everything else keeps the traversal order. Same inputs -> same
          digest, always.
        - **STRICT char budget**: the result is guaranteed to render within
          ``max_chars``. The declared shrink order (drop symbols, then halve
          the tree) runs first; a final hard cut guarantees the ceiling even
          for pathological entries (a very long single file name can no
          longer exceed the budget).
        """
        entries, truncated, fingerprint = self._tree_entries()
        if (
            not refresh
            and self._cached is not None
            and self._cached_fingerprint == fingerprint
            and mention_paths is None
        ):
            return self._cached
        mentions = tuple(m.lower() for m in (mention_paths or ()))
        ordered = self._order_entries(entries, mentions)
        payload = {
            "git": self._git_info(),
            "tree": "\n".join(display for display, _ in ordered),
            "tree_truncated": truncated,
            "symbols": self._python_symbols(entries, mentions=mentions),
        }
        rendered = repr(payload)
        if len(rendered) > self.max_chars:
            # Declared shrink order: drop symbols, then halve the tree detail.
            payload["symbols"] = []
            rendered = repr(payload)
            if len(rendered) > self.max_chars:
                kept = max(10, len(entries) // 2)
                payload["tree"] = "\n".join(display for display, _ in self._order_entries(entries[:kept], mentions))
                payload["tree_truncated"] = True
                rendered = repr(payload)
            # STRICT guarantee: a final hard cut. Better an honest truncation
            # marker than a silently oversized digest.
            while len(rendered) > self.max_chars and "\n" in payload["tree"]:
                lines = payload["tree"].split("\n")
                payload["tree"] = "\n".join(lines[: len(lines) // 2])
                payload["tree_truncated"] = True
                rendered = repr(payload)
            if len(rendered) > self.max_chars:
                overflow = len(rendered) - self.max_chars
                payload["tree"] = payload["tree"][: max(0, len(payload["tree"]) - overflow)]
                payload["tree_truncated"] = True
        self._cached = payload
        self._cached_fingerprint = fingerprint
        return payload

    @staticmethod
    def _order_entries(entries: list[tuple[str, str]], mentions: tuple[str, ...]) -> list[tuple[str, str]]:
        """Deterministic mention-first ordering (stable traversal order within
        the two groups). A mention matches on normalized relative-path
        containment -- the exact file, or a file whose path contains the
        mentioned path fragment."""
        if not mentions:
            return entries

        def rank(entry: tuple[str, str]) -> int:
            relpath = entry[1].lower()
            return 0 if any(mention in relpath for mention in mentions) else 1

        return sorted(entries, key=rank)

    # -- internals ---------------------------------------------------------

    def _is_sensitive(self, name: str) -> bool:
        lowered = name.lower()
        if lowered.endswith(SENSITIVE_SUFFIXES):
            return True
        return any(part in lowered for part in SENSITIVE_NAME_PARTS)

    def _tree_entries(self) -> tuple[list[tuple[str, str]], bool, str]:
        """Returns (display_entries, truncated, change_fingerprint).

        The fingerprint hashes every walked file's relative path, size and
        mtime_ns, so a created, deleted, renamed, or EDITED file changes the
        digest cache key (WP20 invalidation) without any extra walk.
        """
        entries: list[tuple[str, str]] = []
        identity: list[str] = []
        truncated = False

        def walk(directory: Path, prefix: str, relprefix: str, depth: int) -> None:
            nonlocal truncated
            if depth > self.max_depth or truncated:
                return
            try:
                children = sorted(directory.iterdir(), key=lambda p: (p.is_file(), p.name))
            except OSError:
                return
            for child in children:
                if len(entries) >= self.max_entries:
                    truncated = True
                    return
                if child.name in EXCLUDED_DIRS:
                    continue
                if self._is_sensitive(child.name):
                    continue
                relpath = f"{relprefix}{child.name}"
                if child.is_dir():
                    entries.append((f"{prefix}{child.name}/", f"{relpath}/"))
                    walk(child, prefix + "  ", relpath + "/", depth + 1)
                else:
                    entries.append((f"{prefix}{child.name}", relpath))
                    try:
                        stat = child.stat()
                        identity.append(f"{relpath}:{stat.st_size}:{stat.st_mtime_ns}")
                    except OSError:
                        identity.append(relpath)

        walk(self.repo_root, "", "", 1)
        fingerprint = hashlib.sha256("\n".join(identity).encode("utf-8", errors="replace")).hexdigest()[:16]
        return entries, truncated, fingerprint

    def _git_info(self) -> dict | None:
        """Best-effort git orientation. Benchmark fixture workspaces are plain
        directories, so absence of a repository is normal, not an error."""
        try:
            branch = run_bounded(["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd=str(self.repo_root), timeout_s=5)
            if branch.returncode != 0:
                return None
            head = run_bounded(["git", "log", "-1", "--oneline"], cwd=str(self.repo_root), timeout_s=5)
            dirty = run_bounded(["git", "status", "--porcelain"], cwd=str(self.repo_root), timeout_s=5)
            dirty_lines = [line for line in dirty.stdout.splitlines() if line.strip()]
            return {
                "branch": branch.stdout.strip(),
                "head": head.stdout.strip(),
                "dirty_files": len(dirty_lines),
            }
        except (OSError, subprocess.TimeoutExpired):
            return None

    def _python_symbols(self, entries: list[tuple[str, str]], *, mentions: tuple[str, ...] = ()) -> list[dict]:
        """Top-level def/class signatures, mention files FIRST (WP20).
        Stdlib ``ast`` only; tree-sitter stays a deferred P4 candidate."""
        py_files = [relpath for _, relpath in self._order_entries(
            [entry for entry in entries if entry[1].endswith(".py")], mentions)]
        symbols: list[dict] = []
        for relative in py_files[: self.max_symbol_files]:
            path = self.repo_root / relative
            try:
                if path.stat().st_size > self.max_symbol_lines * 80:
                    continue
                tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
            except (OSError, SyntaxError, ValueError):
                continue
            names = []
            for node in tree.body:
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    signature = f"{'class ' if isinstance(node, ast.ClassDef) else 'def '}{node.name}"
                    names.append(f"{signature}:{node.lineno}")
            if names:
                symbols.append({"file": relative, "definitions": names})
        return symbols
