"""DD3 — the approval store: the three-key UI decision, persisted where Core reads.

**The model is pre-authorization binding, not mid-run interception** (DD3 preflight §2.2, and the
parent plan §6's registered constraint): Core's PROMPT semantics is *"refuse and record"*, not
*"pause mid-run"*, so a browser approval is **a pre-grant for the next attempt of this exact
request**, and the UI must present it that way. The three keys mean:

- `allow-once` — pre-authorize the **next** attempt of this exact (tool, action) pair; the rule
  then burns (one grant, one use).
- `always`   — pre-authorize every future attempt of the pair until the profile or the store says
  otherwise.
- `deny`     — pre-refuse the next attempt; the wrapper turns this into a typed DENY without
  waking the Core peer for an answer it did not give.

**What this store is not.** It is not a second Core. It does not evaluate capabilities, does not
override a Core DENY, and does not cache anything about a decision Core made: `decisions` is the
operator's will about the next attempt, read fresh on every authorization — a rule that burns is
deleted in the same write that reads it, so a stale grant cannot survive a restart of the process.

**Where the binding lives.** The wrapped authorizer's returned `binding_digest` is always the
identity digest of the attempt being asked about (never a stored one), so the start-site §11 check
still binds the grant to the exact body Core or the wrapper authorized. An `allow-once` for
`apply_patch(notes.txt)` cannot start `apply_patch(other.txt)` — the digests differ.
"""

from __future__ import annotations

import json
import os
import tempfile
import threading
from pathlib import Path

#: The operator's three words. The wire's `prompt` outcome is what makes the UI show the keys;
#: these are what the UI writes back.
APPROVAL_ALLOW_ONCE = "allow-once"
APPROVAL_ALWAYS = "always"
APPROVAL_DENY = "deny"

APPROVAL_DECISIONS: tuple[str, ...] = (APPROVAL_ALLOW_ONCE, APPROVAL_ALWAYS, APPROVAL_DENY)

SCHEMA_VERSION = 1


class ApprovalStore:
    """The operator's three-key decisions, persisted and read fresh.

    Storage is one JSON file, written atomically (temp + rename) the way the durable log and the
    edit journal treat their crash surfaces. Reads are served from the in-memory map, which every
    mutation reloads from disk — so two processes (or a test and the service worker) cannot hold
    diverging copies.
    """

    def __init__(self, path: Path):
        self.path = Path(path)
        self._lock = threading.Lock()
        self._decisions: dict[str, str] = {}
        self._load()

    # -- persistence -----------------------------------------------------------

    def _load(self) -> None:
        self._decisions = {}
        if not self.path.exists():
            return
        raw = json.loads(self.path.read_text(encoding="utf-8"))
        if int(raw.get("schema_version", 0)) != SCHEMA_VERSION:
            raise ValueError(
                f"approval store schema {raw.get('schema_version')!r} is not "
                f"{SCHEMA_VERSION}; refusing to interpret it"
            )
        decisions = raw.get("decisions", {})
        if not isinstance(decisions, dict):
            raise ValueError("approval store 'decisions' is not an object")
        for key, value in decisions.items():
            if value not in APPROVAL_DECISIONS:
                raise ValueError(f"approval decision {value!r} for {key!r} is not a known word")
            self._decisions[str(key)] = str(value)

    def _persist(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(
            {"schema_version": SCHEMA_VERSION, "decisions": self._decisions},
            ensure_ascii=False,
            indent=1,
            sort_keys=True,
        )
        handle, temp_name = tempfile.mkstemp(dir=str(self.path.parent), suffix=".tmp")
        try:
            with os.fdopen(handle, "w", encoding="utf-8") as handle_out:
                handle_out.write(payload)
                handle_out.flush()
                os.fsync(handle_out.fileno())
            os.replace(temp_name, self.path)
        except BaseException:
            if os.path.exists(temp_name):
                os.unlink(temp_name)
            raise

    # -- the three keys ---------------------------------------------------------

    @staticmethod
    def key(tool_id: str, action: str) -> str:
        """The binding key: `tool\naction`. A separator that cannot appear in either word."""
        return f"{tool_id}\n{action}"

    def record(self, tool_id: str, action: str, decision: str) -> None:
        """Persist one three-key decision. Unknown words are a caller bug, refused loudly."""
        if decision not in APPROVAL_DECISIONS:
            raise ValueError(f"unknown approval decision {decision!r}")
        with self._lock:
            self._load()
            self._decisions[self.key(tool_id, action)] = decision
            self._persist()

    def peek(self, tool_id: str, action: str) -> str | None:
        """The recorded decision for this pair, or None. Does not consume an allow-once."""
        with self._lock:
            self._load()
            return self._decisions.get(self.key(tool_id, action))

    def consume(self, tool_id: str, action: str) -> str | None:
        """The decision for this pair, consuming an `allow-once`.

        `always` survives; `deny` survives (it binds every future attempt until changed);
        `allow-once` is deleted in the same write that returns it — one grant, one use.
        """
        with self._lock:
            self._load()
            key = self.key(tool_id, action)
            decision = self._decisions.get(key)
            if decision == APPROVAL_ALLOW_ONCE:
                del self._decisions[key]
                self._persist()
            return decision

    def clear(self, tool_id: str, action: str | None = None) -> None:
        """Forget one binding, or all of them. Surfaced for a settings page; not used by dispatch."""
        with self._lock:
            self._load()
            if action is None:
                self._decisions.clear()
            else:
                self._decisions.pop(self.key(tool_id, action), None)
            self._persist()

    def all_decisions(self) -> dict[str, str]:
        """A copy of the recorded decisions, for the UI. Keys are `tool\naction`."""
        with self._lock:
            self._load()
            return dict(self._decisions)
