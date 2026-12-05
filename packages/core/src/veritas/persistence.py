"""Atomic JSON writes for the config surfaces that were still plain writes.

The D1 recheck at HEAD classified every persistence surface. `task.json`,
`last-result.json`, `longtask.json`, `journal.json` and `checkpoint.json` were
already written via temp-file + replace (and the last three also fsync). Four
surfaces were not:

    providers.json   tui.json   workspaces.json   credentials.json

A crash mid-write there truncates the file. Every reader treats an unreadable
file as "no config", so the failure mode is silent loss of the user's providers
or settings rather than a crash -- recoverable, but not acceptable for a file the
user just spent five fields creating.

This helper is deliberately NOT applied to SQLite (which has its own
transactions) or to append-only logs (which cannot be corrupted by a partial
write in the same way).
"""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any


def write_json_atomic(path: Path, payload: Any, *, indent: int = 2) -> None:
    """Write JSON so a reader never sees a half-written file.

    Same shape as the existing longtask/journal/checkpoint writers: a temp file
    in the destination directory, flushed and fsynced, then replaced. A failure
    before the replace leaves the previous file untouched.
    """
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(payload, indent=indent, ensure_ascii=False) + "\n"
    handle, temp_name = tempfile.mkstemp(dir=str(path.parent), suffix=".tmp")
    try:
        with open(handle, "w", encoding="utf-8", newline="\n") as out:
            out.write(text)
            out.flush()
            os.fsync(out.fileno())
        os.replace(temp_name, path)
    except BaseException:
        # never leave the temp file behind on failure
        try:
            os.unlink(temp_name)
        except OSError:
            pass
        raise
