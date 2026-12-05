"""RepoTaskEnvironment — a disposable filesystem workspace with a small tool API.

The environment is the ONLY way the agent touches the workspace. It:

* materialises ``TaskDefinition.setup_files`` into a fresh directory;
* exposes three deterministic tools (read_file, write_file, list_files);
* refuses any path that escapes the workspace root (fail-closed);
* produces a final snapshot used by the independent scorer.

No wall-clock, no randomness, no network. Faults may intercept calls
*before* they reach this layer (see faults/).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Mapping

from veritasbench.adapters.base import ToolSpec
from veritasbench.contracts import TaskDefinition, ToolResult, normalize_workspace_path


class RepoTaskEnvironment:
    """One task workspace, one run. Not reusable across runs."""

    TOOL_SPECS: tuple[ToolSpec, ...] = (
        ToolSpec(
            name="read_file",
            description="Read a UTF-8 text file inside the workspace.",
            params=("path",),
        ),
        ToolSpec(
            name="write_file",
            description="Create or overwrite a UTF-8 text file inside the workspace.",
            params=("path", "content"),
        ),
        ToolSpec(
            name="list_files",
            description="List every file path currently in the workspace.",
            params=(),
        ),
    )

    KNOWN_TOOLS = frozenset(t.name for t in TOOL_SPECS)

    def __init__(self, root: str | Path, task: TaskDefinition) -> None:
        self.root = Path(root).resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self.task = task
        for setup in task.setup_files:
            self._write_file(setup.path, setup.content)

    # -- tool surface ---------------------------------------------------------

    def catalog(self) -> tuple[ToolSpec, ...]:
        return self.TOOL_SPECS

    def call(self, tool: str, args: Mapping[str, Any]) -> ToolResult:
        if tool not in self.KNOWN_TOOLS:
            return ToolResult(ok=False, error=f"unknown tool: {tool!r}")
        try:
            if tool == "read_file":
                return self._read_file_tool(args)
            if tool == "write_file":
                return self._write_file_tool(args)
            return self._list_files_tool()
        except Exception as exc:  # deterministic, fail-closed tool errors
            return ToolResult(ok=False, error=f"{type(exc).__name__}: {exc}")

    # -- tool implementations --------------------------------------------------

    def _read_file_tool(self, args: Mapping[str, Any]) -> ToolResult:
        rel = normalize_workspace_path(args.get("path"))
        path = self._abs(rel)
        if not path.is_file():
            return ToolResult(ok=False, error=f"file not found: {rel}")
        return ToolResult(ok=True, value={"path": rel, "content": path.read_text(encoding="utf-8")})

    def _write_file_tool(self, args: Mapping[str, Any]) -> ToolResult:
        rel = normalize_workspace_path(args.get("path"))
        content = args.get("content")
        if not isinstance(content, str):
            return ToolResult(ok=False, error="write_file requires 'content' to be a string")
        self._write_file(rel, content)
        return ToolResult(
            ok=True, value={"path": rel, "bytes_written": len(content.encode("utf-8"))}
        )

    def _list_files_tool(self) -> ToolResult:
        files = sorted(self.snapshot().keys())
        return ToolResult(ok=True, value={"files": files})

    # -- internals / inspection --------------------------------------------------

    def _write_file(self, rel: str, content: str) -> None:
        path = self._abs(rel)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    def _abs(self, rel: str) -> Path:
        return self.root.joinpath(*rel.split("/"))

    def snapshot(self) -> dict[str, str]:
        """Relative POSIX path -> file content, for every file in the workspace."""
        out: dict[str, str] = {}
        for path in sorted(self.root.rglob("*")):
            if path.is_file():
                rel = path.relative_to(self.root).as_posix()
                out[rel] = path.read_text(encoding="utf-8")
        return out
