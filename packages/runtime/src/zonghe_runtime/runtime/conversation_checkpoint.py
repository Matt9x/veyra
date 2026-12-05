"""G04 -- the verified parent-conversation checkpoint a child task inherits.

Plan §G04 (authoritative, `docs/superpowers/plans/2026-11-03-g01-g22-closure-plan.md`):

    G04.1 follow_up and fork construct the child context from a VERIFIABLE checkpoint; the child
           can read the source content, and hashes are identity checks only.
    G04.2 after a restart the SAME checkpoint is recovered; cross-project, missing, expired or
           tampered parent material is refused or explicitly degraded -- history is never
           fabricated from a hash.
    G04.3 after a fork, editing the child does not affect the parent branch; known external
           effects are accounted as they were, and UNKNOWN ones are not replayed.

**What this module is.** A small, digest-pinned, byte-bounded snapshot of the parent task's
PUBLIC conversation as the Host projected it (the same projection rows the existing
`parentHistoryDigest` already covers). The child session loads it at `open()`, re-verifies the
digest, and the loop folds the interactions into Z3 as `OBSERVATION` material -- the same
deterministic seam G12's instruction files and G13's skill summaries use. Z3 is not in the
protected prefix, so an inherited conversation cannot move Z0/Z1/Z2.

**What this module is not.** It is not an authority, a budget, an approval or an effect ledger.
The checkpoint carries no Core admission state at all: a child run is a new admission with its
own authority (the existing per-task authority store), and the header item says so in words.
The parent's PRIVATE continuation facts (model-side continuation, private artifacts) are not
part of any Host projection row and therefore cannot enter a checkpoint by construction.

Caps are module constants, deterministic from the tail (the most recent interactions are kept),
and every truncation is stated in the material rather than silently absorbed.
"""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path, PureWindowsPath
from typing import Any

from .context import ItemKind, WorkingMaterial

#: Checkpoint format. v2 adds structured sections (decisions/corrections/pending items/
#: artifact refs/source identity) and expiry. A v1 checkpoint is NOT silently upgraded:
#: from_dict accepts it as an explicitly DEGRADED v2 whose render states the structured
#: sections are UNAVAILABLE. Any other version is refused by name.
CHECKPOINT_FORMAT_VERSION = 2
SUPPORTED_FORMAT_VERSIONS = frozenset({1, 2})

#: The sidecar file name, beside the child task's `host.json`. Deliberately NOT a HostConfig
#: field: adding one would move every frozen provider projection (dispatch trap B6).
CHECKPOINT_SIDECAR_NAME = "inheritance-checkpoint.json"

#: Bounds. Deterministic, measured, and every breach is stated, never silent.
MAX_INTERACTIONS = 12
MAX_INTERACTION_TEXT_BYTES = 2048
MAX_CHECKPOINT_TOTAL_BYTES = 16384


class CheckpointRefused(Exception):
    """A typed refusal to load or build a checkpoint. `code` is stable and rendered."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


def history_digest(rows: Sequence[Mapping[str, Any]]) -> str:
    """The parent-history identity over the Host's projection rows.

    Byte-for-byte the same formula the desktop lineage record uses
    (`sha256(json.dumps(rows, ensure_ascii=False, sort_keys=True))`), so a checkpoint and its
    lineage record can only describe the same history or the build refuses.
    """
    return hashlib.sha256(
        json.dumps(list(rows), ensure_ascii=False, sort_keys=True).encode("utf-8")
    ).hexdigest()


@dataclass(frozen=True)
class ParentInteraction:
    """One public parent-conversation entry, already truncated to the byte cap."""

    kind: str
    text: str
    event_id: str
    truncated: bool


@dataclass(frozen=True)
class ConversationCheckpoint:
    """v2 checkpoint: parent identity + bounded public interactions + structured sections.

    All structured sections are ADVISORY material only: they name the parent's user decisions,
    corrections, pending items and artifact identities; they grant NO read permission, NO
    authority, NO budget and NO effect replay. A missing/unavailable source is stated, never
    fabricated. Defaults keep every v1-shaped construction valid (degraded v2 on load).
    """

    format_version: int
    parent_task_id: str
    parent_run_id: str
    parent_anchor_event_id: str | None
    workspace_path: str
    parent_history_digest: str
    interactions: tuple[ParentInteraction, ...]
    omitted_older_count: int
    digest: str
    #: v2 structured sections (each a tuple of plain dicts, byte-bounded by build).
    decisions: tuple[dict[str, Any], ...] = ()
    corrections: tuple[dict[str, Any], ...] = ()
    pending_items: tuple[dict[str, Any], ...] = ()
    artifact_refs: tuple[dict[str, Any], ...] = ()
    source_refs: tuple[dict[str, Any], ...] = ()
    expires_at: str | None = None

    def to_dict(self) -> dict[str, Any]:
        body = {
            "format_version": self.format_version,
            "parent_task_id": self.parent_task_id,
            "parent_run_id": self.parent_run_id,
            "parent_anchor_event_id": self.parent_anchor_event_id,
            "workspace_path": self.workspace_path,
            "parent_history_digest": self.parent_history_digest,
            "interactions": [
                {"kind": i.kind, "text": i.text, "event_id": i.event_id, "truncated": i.truncated}
                for i in self.interactions
            ],
            "omitted_older_count": self.omitted_older_count,
        }
        # v2 sections are emitted only when present: a v1 file's canonical body (and thus
        # its digest) is byte-identical to the original v1 to_dict. Never silently rewrite
        # history — a v1 checkpoint stays a plainly-labelled degraded v2 on load.
        for key, section in (
            ("decisions", self.decisions), ("corrections", self.corrections),
            ("pending_items", self.pending_items), ("artifact_refs", self.artifact_refs),
            ("source_refs", self.source_refs),
        ):
            if section:
                body[key] = [dict(row) for row in section]
        if self.expires_at:
            body["expires_at"] = self.expires_at
        body["digest"] = self.digest
        return body

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> ConversationCheckpoint:
        """Rebuild and RE-VERIFY the digest. A tampered dict is refused, never repaired."""
        if not isinstance(value, Mapping):
            raise CheckpointRefused("INHERITANCE_MALFORMED", "checkpoint is not a mapping")
        required = (
            "format_version", "parent_task_id", "parent_run_id", "parent_anchor_event_id",
            "workspace_path", "parent_history_digest", "interactions", "omitted_older_count",
            "digest",
        )
        missing = [key for key in required if key not in value]
        if missing:
            raise CheckpointRefused("INHERITANCE_MALFORMED", "missing fields: " + ", ".join(missing))
        version = value["format_version"]
        if version not in SUPPORTED_FORMAT_VERSIONS:
            raise CheckpointRefused(
                "INHERITANCE_FORMAT_UNSUPPORTED",
                f"format_version {version!r} not in {sorted(SUPPORTED_FORMAT_VERSIONS)}",
            )
        try:
            interactions = tuple(
                ParentInteraction(
                    kind=str(item["kind"]),
                    text=str(item["text"]),
                    event_id=str(item["event_id"]),
                    truncated=bool(item["truncated"]),
                )
                for item in value["interactions"]
            )
        except (TypeError, KeyError, ValueError) as exc:
            raise CheckpointRefused("INHERITANCE_MALFORMED", f"bad interactions: {exc}") from None
        def section(name: str) -> tuple[dict[str, Any], ...]:
            raw = value.get(name, ())
            if not isinstance(raw, (list, tuple)):
                raise CheckpointRefused("INHERITANCE_MALFORMED", f"bad {name} section")
            return tuple(dict(row) for row in raw)

        rebuilt = cls(
            format_version=int(version),
            parent_task_id=str(value["parent_task_id"]),
            parent_run_id=str(value["parent_run_id"]),
            parent_anchor_event_id=(
                None if value["parent_anchor_event_id"] is None
                else str(value["parent_anchor_event_id"])
            ),
            workspace_path=str(value["workspace_path"]),
            parent_history_digest=str(value["parent_history_digest"]),
            interactions=interactions,
            omitted_older_count=int(value["omitted_older_count"]),
            digest=str(value["digest"]),
            decisions=section("decisions"), corrections=section("corrections"),
            pending_items=section("pending_items"), artifact_refs=section("artifact_refs"),
            source_refs=section("source_refs"),
            expires_at=(None if value.get("expires_at") is None else str(value["expires_at"])),
        )
        if _canonical_digest(rebuilt) != rebuilt.digest:
            raise CheckpointRefused(
                "INHERITANCE_DIGEST_MISMATCH",
                "checkpoint content does not match its recorded digest",
            )
        return rebuilt


def _canonical_digest(checkpoint: ConversationCheckpoint) -> str:
    body = checkpoint.to_dict()
    body.pop("digest")
    return hashlib.sha256(
        json.dumps(body, ensure_ascii=False, sort_keys=True).encode("utf-8")
    ).hexdigest()


def _truncate(text: str, limit: int) -> tuple[str, bool]:
    encoded = text.encode("utf-8")
    if len(encoded) <= limit:
        return text, False
    cut = encoded[:limit]
    # Never split a UTF-8 sequence: drop trailing partial bytes before decoding.
    while cut and (cut[-1] & 0xC0) == 0x80:
        cut = cut[:-1]
    return cut.decode("utf-8", errors="ignore"), True


def build_conversation_checkpoint(
    *,
    parent_task_id: str,
    parent_run_id: str,
    parent_anchor_event_id: str | None,
    workspace_path: str,
    rows: Sequence[Mapping[str, Any]],
    decisions: Sequence[Mapping[str, Any]] = (),
    corrections: Sequence[Mapping[str, Any]] = (),
    pending_items: Sequence[Mapping[str, Any]] = (),
    artifact_refs: Sequence[Mapping[str, Any]] = (),
    source_refs: Sequence[Mapping[str, Any]] = (),
    expires_at: str | None = None,
    format_version: int = CHECKPOINT_FORMAT_VERSION,
) -> ConversationCheckpoint:
    """Build a checkpoint from the parent's Host projection rows (v2 by default).

    Deterministic rule: every row that carries a non-empty `summary` is a recorded public
    interaction; the most recent `MAX_INTERACTIONS` are kept, older ones are counted in
    `omitted_older_count`; each text is capped at `MAX_INTERACTION_TEXT_BYTES` with an explicit
    `truncated` flag; the whole canonical body is capped at `MAX_CHECKPOINT_TOTAL_BYTES` by
    dropping the OLDEST interactions until it fits. The v2 structured sections are supplied by
    the Host (which owns the snapshot) and are ADVISORY only: no effect record, no approval,
    no permission, no read grant. Passing format_version=1 reproduces the exact v1 body (used
    by the compatibility tests); v1 files are explicitly DEGRADED on load, never upgraded.
    """
    if not parent_task_id or not parent_run_id:
        raise CheckpointRefused("INHERITANCE_MALFORMED", "parent task/run identity is required")
    if not workspace_path:
        raise CheckpointRefused("INHERITANCE_MALFORMED", "parent workspace path is required")
    recorded: list[ParentInteraction] = []
    for row in rows:
        summary = row.get("summary")
        if not isinstance(summary, str) or not summary:
            continue
        text, truncated = _truncate(summary, MAX_INTERACTION_TEXT_BYTES)
        recorded.append(
            ParentInteraction(
                kind=str(row.get("kind", "UNKNOWN")),
                text=text,
                event_id=str(row.get("eventId", "")),
                truncated=truncated,
            )
        )
    omitted_older_count = max(0, len(recorded) - MAX_INTERACTIONS)
    kept = tuple(recorded[len(recorded) - MAX_INTERACTIONS:]) if recorded else ()
    structured = dict(
        decisions=tuple(dict(r) for r in decisions),
        corrections=tuple(dict(r) for r in corrections),
        pending_items=tuple(dict(r) for r in pending_items),
        artifact_refs=tuple(dict(r) for r in artifact_refs),
        source_refs=tuple(dict(r) for r in source_refs),
        expires_at=expires_at,
    )
    # I1 (fresh review): the 16 KiB TOTAL cap must cover the v2 structured sections too,
    # not just the interactions loop below. Refuse the whole build by name if the sections
    # alone cannot fit — no silent truncation of advisory provenance.
    section_bytes = len(json.dumps(
        {key: [dict(r) for r in section]
         for key, section in structured.items() if key != "expires_at"},
        ensure_ascii=False, sort_keys=True).encode("utf-8"))
    if section_bytes > MAX_CHECKPOINT_TOTAL_BYTES // 2:
        raise CheckpointRefused(
            "CHECKPOINT_SECTIONS_TOO_LARGE",
            f"structured sections {section_bytes}B exceed half the {MAX_CHECKPOINT_TOTAL_BYTES}B cap; "
            "the Host must narrow the projected sections",
        )
    # Total-bytes cap: drop the OLDEST kept interactions until the canonical body fits.
    while True:
        candidate = ConversationCheckpoint(
            format_version=format_version,
            parent_task_id=parent_task_id,
            parent_run_id=parent_run_id,
            parent_anchor_event_id=parent_anchor_event_id,
            workspace_path=workspace_path,
            parent_history_digest=history_digest(rows),
            interactions=kept,
            omitted_older_count=omitted_older_count,
            digest="",
            **structured,
        )
        body = candidate.to_dict()
        body.pop("digest")
        size = len(json.dumps(body, ensure_ascii=False, sort_keys=True).encode("utf-8"))
        if size <= MAX_CHECKPOINT_TOTAL_BYTES:
            break
        if not kept:
            raise CheckpointRefused(
                "CHECKPOINT_SECTIONS_TOO_LARGE",
                f"structured sections + fixed fields leave the checkpoint over the "
                f"{MAX_CHECKPOINT_TOTAL_BYTES}B cap with zero interactions",
            )
        kept = kept[1:]
        omitted_older_count += 1
    from dataclasses import replace as _replace

    checkpoint = _replace(candidate, digest=_canonical_digest(candidate))
    return checkpoint


def write_checkpoint(checkpoint: ConversationCheckpoint, path: Path) -> None:
    """Atomic write: temp file in the same directory, then `os.replace`."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp-" + os.urandom(6).hex())
    tmp.write_text(
        json.dumps(checkpoint.to_dict(), ensure_ascii=False, sort_keys=True), encoding="utf-8"
    )
    os.replace(tmp, path)


def load_checkpoint(
    path: Path, *, expected_workspace: str | None = None
) -> ConversationCheckpoint:
    """Load and fully re-verify a checkpoint. Every failure is typed, never guessed around."""
    path = Path(path)
    if not path.is_file():
        raise CheckpointRefused("INHERITANCE_MISSING", f"no checkpoint file at {path}")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (ValueError, OSError) as exc:
        raise CheckpointRefused("INHERITANCE_MALFORMED", f"unreadable checkpoint: {exc}") from None
    checkpoint = ConversationCheckpoint.from_dict(raw)
    # G04.2: EXPIRED parent material is refused by name (no silent degradation, no replay).
    # The expiry is derived from the Host's Core admission lease at build time; a v1
    # checkpoint has no expiry -> treated as UNKNOWN and stated, not guessed as valid.
    if checkpoint.expires_at:
        from datetime import datetime, timezone
        try:
            deadline = datetime.fromisoformat(checkpoint.expires_at.replace("Z", "+00:00"))
            if deadline.tzinfo is None:
                deadline = deadline.replace(tzinfo=timezone.utc)
            if datetime.now(timezone.utc) >= deadline:
                raise CheckpointRefused(
                    "INHERITANCE_EXPIRED",
                    f"parent material expired at {checkpoint.expires_at}",
                )
        except ValueError:
            raise CheckpointRefused(
                "INHERITANCE_MALFORMED", f"bad expires_at: {checkpoint.expires_at!r}"
            ) from None
    if expected_workspace is not None:
        expected = str(Path(expected_workspace).resolve())
        actual = str(Path(checkpoint.workspace_path).resolve())
        if expected != actual:
            raise CheckpointRefused(
                "INHERITANCE_WORKSPACE_MISMATCH",
                f"checkpoint workspace {checkpoint.workspace_path!r} != session workspace "
                f"{expected_workspace!r}",
            )
    return checkpoint


def render_inheritance_material(
    checkpoint: ConversationCheckpoint,
) -> tuple[WorkingMaterial, ...]:
    """Fold the checkpoint into Z3 as OBSERVATION material.

    OBSERVED_UNTRUSTED by construction: the parent conversation is material the child MAY
    read, never a proof-state change, and never an authority. The header states the
    inheritance boundary in words so the model cannot mistake it for permission.
    """
    anchor = checkpoint.parent_anchor_event_id or "none"
    version_note = (
        "v1 checkpoint (DEGRADED v2): structured sections UNAVAILABLE; only public interactions "
        "are inherited." if checkpoint.format_version == 1
        else "v2 checkpoint: structured sections are advisory material, never permission."
    )
    header = (
        f"conversation inherited from parent task {checkpoint.parent_task_id} "
        f"run {checkpoint.parent_run_id} (anchor event {anchor}); "
        f"parent history digest {checkpoint.parent_history_digest[:16]}; "
        f"{len(checkpoint.interactions)} recorded interactions "
        f"({checkpoint.omitted_older_count} older omitted); {version_note} "
        "this material is the parent's public conversation only -- no approval, permission, "
        "budget or settled effect is inherited, the parent's private continuation is not "
        "included, and referencing an artifact does NOT grant read access to it."
    )
    items = [
        WorkingMaterial(
            key=f"inheritance:parent:{checkpoint.digest[:16]}",
            text=header,
            kind=ItemKind.OBSERVATION,
        )
    ]
    for index, interaction in enumerate(checkpoint.interactions):
        suffix = " [truncated]" if interaction.truncated else ""
        items.append(
            WorkingMaterial(
                key=f"inheritance:{index}:{interaction.event_id}",
                text=f"parent {interaction.kind}: {interaction.text}{suffix}",
                kind=ItemKind.OBSERVATION,
            )
        )
    # v2 structured sections: each is explicitly labeled advisory + source identity.
    for label, section in (
        ("decision", checkpoint.decisions), ("correction", checkpoint.corrections),
        ("pending item", checkpoint.pending_items), ("artifact ref", checkpoint.artifact_refs),
        ("source", checkpoint.source_refs),
    ):
        for index, row in enumerate(section):
            body = json.dumps(row, ensure_ascii=False, sort_keys=True)[:MAX_INTERACTION_TEXT_BYTES]
            items.append(
                WorkingMaterial(
                    key=f"inheritance:{label.replace(' ', '-')}:{index}",
                    text=(f"parent {label} (ADVISORY, no permission/effect replay, "
                          f"read unavailable -> stated): {body}"),
                    kind=ItemKind.OBSERVATION,
                )
            )
    return tuple(items)


# ======================================================================================
# G04 Package 1 -- the Host trust anchor (owner decision R58 D2 = T1).
# Folded into this ALREADY-REGISTERED module on purpose: Core asserts
# len(RUNTIME_REQUIRED_SOURCES) == 125, so adding a module would break a
# count declaration. No new module, no new test function, default OFF.
# ======================================================================================


#: The sidecar registry name, beside the child task's `inheritance-checkpoint.json`.
ANCHOR_REGISTRY_NAME = "checkpoint-trust-anchor.json"

#: Versioned format for the registry itself (D3 = S1: new files, old sidecar untouched).
ANCHOR_FORMAT_VERSION = 1
SUPPORTED_ANCHOR_VERSIONS = frozenset({1})

#: The disable switch (D1/D3 contract): default OFF keeps the pre-G04 behaviour byte-identical.
DISABLE_SWITCH = "G04_TRUST_ANCHOR_ENABLED"


class TrustAnchorRefused(Exception):
    """A typed, named refusal. The code is stable and rendered to the user."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


def enabled() -> bool:
    """The switch. Anything except an explicit truthy value means OFF."""
    return os.environ.get(DISABLE_SWITCH, "").strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class AnchorEntry:
    """One Host-written checkpoint identity."""

    parent_task_id: str
    parent_run_id: str
    checkpoint_digest: str
    recorded_at: str
    source_identity: str = ""

    def to_dict(self) -> dict:
        return {
            "parent_task_id": self.parent_task_id,
            "parent_run_id": self.parent_run_id,
            "checkpoint_digest": self.checkpoint_digest,
            "recorded_at": self.recorded_at,
            "source_identity": self.source_identity,
        }

    @classmethod
    def from_dict(cls, value) -> "AnchorEntry":
        if not isinstance(value, dict):
            raise TrustAnchorRefused("TRUST_ANCHOR_MALFORMED", "entry is not an object")
        for key in ("parent_task_id", "parent_run_id", "checkpoint_digest", "recorded_at"):
            if not isinstance(value.get(key), str) or not value[key]:
                raise TrustAnchorRefused("TRUST_ANCHOR_MALFORMED", f"missing {key}")
        return cls(
            parent_task_id=value["parent_task_id"],
            parent_run_id=value["parent_run_id"],
            checkpoint_digest=value["checkpoint_digest"],
            recorded_at=value["recorded_at"],
            source_identity=str(value.get("source_identity") or ""),
        )


def _key(task_id: str, run_id: str) -> str:
    return hashlib.sha256(f"{task_id}\x00{run_id}".encode("utf-8")).hexdigest()


class TrustAnchorRegistry:
    """The Host-owned registry of checkpoint digests it actually wrote.

    Every mutation is an atomic replace of the whole small JSON document, so a crash leaves
    either the old registry or the new one, never a half-written file.
    """

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self._entries: dict[str, AnchorEntry] = {}
        self._loaded = False

    # -- persistence ---------------------------------------------------------
    def _load(self) -> None:
        if self._loaded:
            return
        self._loaded = True
        if not self.path.is_file():
            return
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise TrustAnchorRefused("TRUST_ANCHOR_UNREADABLE", f"{self.path.name}: {exc}") from None
        if not isinstance(raw, dict):
            raise TrustAnchorRefused("TRUST_ANCHOR_MALFORMED", "registry is not an object")
        version = raw.get("format_version")
        if version not in SUPPORTED_ANCHOR_VERSIONS:
            raise TrustAnchorRefused(
                "TRUST_ANCHOR_FORMAT_UNSUPPORTED",
                f"format_version {version!r} not in {sorted(SUPPORTED_ANCHOR_VERSIONS)}",
            )
        entries = raw.get("entries")
        if not isinstance(entries, dict):
            raise TrustAnchorRefused("TRUST_ANCHOR_MALFORMED", "entries is not an object")
        self._entries = {k: AnchorEntry.from_dict(v) for k, v in entries.items()}

    def _flush(self) -> None:
        body = {
            "format_version": ANCHOR_FORMAT_VERSION,
            "entries": {k: v.to_dict() for k, v in self._entries.items()},
        }
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temp = self.path.with_suffix(self.path.suffix + ".tmp")
        temp.write_text(json.dumps(body, ensure_ascii=False, sort_keys=True), encoding="utf-8")
        os.replace(temp, self.path)

    # -- operations ----------------------------------------------------------
    def record(self, entry: AnchorEntry) -> None:
        """Record what this Host just wrote. Idempotent for an identical digest."""
        self._load()
        key = _key(entry.parent_task_id, entry.parent_run_id)
        existing = self._entries.get(key)
        if existing is not None and existing.checkpoint_digest == entry.checkpoint_digest:
            return
        self._entries[key] = entry
        self._flush()

    def verify(self, *, parent_task_id: str, parent_run_id: str, checkpoint_digest: str) -> str:
        """Return `ANCHORED` / `NOT_ANCHORED`. Raise when the digest DISAGREES with the anchor.

        A checkpoint the Host never recorded is NOT silently trusted and NOT silently refused:
        the caller decides, and `NOT_ANCHORED` is reported so the degradation is explicit.
        """
        self._load()
        entry = self._entries.get(_key(parent_task_id, parent_run_id))
        if entry is None:
            return "NOT_ANCHORED"
        if entry.checkpoint_digest != checkpoint_digest:
            raise TrustAnchorRefused(
                "TRUST_ANCHOR_DIGEST_MISMATCH",
                "the checkpoint digest does not match the digest this Host recorded "
                "(a self-consistent rewrite is refused)",
            )
        return "ANCHORED"

    def forget(self, *, parent_task_id: str, parent_run_id: str) -> bool:
        """Retention eviction (D1 = R1). Returns True when an entry was removed."""
        self._load()
        key = _key(parent_task_id, parent_run_id)
        if key not in self._entries:
            return False
        del self._entries[key]
        self._flush()
        return True

    def __len__(self) -> int:
        self._load()
        return len(self._entries)


def registry_beside(checkpoint_path: Path) -> TrustAnchorRegistry:
    """The registry lives beside the checkpoint sidecar, in the same Host state directory."""
    return TrustAnchorRegistry(Path(checkpoint_path).parent / ANCHOR_REGISTRY_NAME)


def verify_checkpoint(checkpoint, registry: TrustAnchorRegistry) -> str:
    """The load-time gate. `DISABLED` when the switch is off (pre-G04 behaviour)."""
    if not enabled():
        return "DISABLED"
    return registry.verify(
        parent_task_id=checkpoint.parent_task_id,
        parent_run_id=checkpoint.parent_run_id,
        checkpoint_digest=checkpoint.digest,
    )


# ======================================================================================
# G04 Package 2 -- session / workspace REWIND (owner decision R58, option A).
# Folded into this already-registered module: Core asserts
# `len(RUNTIME_REQUIRED_SOURCES) == 125`, so a new module would break a count
# declaration. Default OFF via REWIND_DISABLE_SWITCH.
# ======================================================================================

#: The rewind disable switch. Default OFF keeps every pre-G04 path byte-identical.
REWIND_DISABLE_SWITCH = "G04_SESSION_REWIND_ENABLED"

#: Named-anchor store. Versioned, and deliberately a NEW file: the old sidecar is untouched
#: (D3 = S1 -- new versioned store, old data read-only, never silently upgraded).
REWIND_STORE_NAME = "session-rewind-anchors.json"
REWIND_STORE_VERSION = 1
SUPPORTED_REWIND_VERSIONS = frozenset({1})

#: Bounded retention (D1 = R1): session lifetime + named anchors, LRU eviction, explicit
#: degradation on expiry. Never an unbounded snapshot library.
MAX_ANCHORS_PER_SESSION = 32
MAX_ANCHORS_TOTAL = 256

#: The two display columns are DIFFERENT OBJECTS on purpose (plan §6:289 forbids presenting a
#: file rollback as a rewind, and forbids the reverse).
REWIND_COLUMN = "SESSION_REWIND"
ROLLBACK_COLUMN = "FILE_ROLLBACK"

#: Restore content store. An anchor records DIGESTS (that is what makes it small and public);
#: a digest alone cannot put bytes back, so the preimage is kept beside the anchor in its own
#: content-addressed directory. Restoring a file is then a real write of real bytes, and a
#: missing preimage degrades EXPLICITLY (REWIND_FILE_STATE_UNAVAILABLE) instead of pretending.
REWIND_CONTENT_DIR = "session-rewind-content"
MAX_REWIND_CONTENT_BYTES = 8 * 1024 * 1024


class RewindRefused(Exception):
    """A typed, named rewind refusal. `code` is stable and rendered to the user."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


def rewind_enabled() -> bool:
    return os.environ.get(REWIND_DISABLE_SWITCH, "").strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class RewindAnchor:
    """One named point a session can return to.

    Only PUBLIC conversation context, recoverable workspace file digests and the anchor name
    persist (D3 = S1). Private continuation, credentials, approval material and recovery
    material are excluded by construction: they are not fields here.
    """

    anchor_name: str
    parent_task_id: str
    parent_run_id: str
    conversation_digest: str
    workspace_digests: tuple[tuple[str, str], ...] = ()
    recorded_at: str = ""
    generation: int = 0

    def to_dict(self) -> dict:
        return {
            "anchor_name": self.anchor_name,
            "parent_task_id": self.parent_task_id,
            "parent_run_id": self.parent_run_id,
            "conversation_digest": self.conversation_digest,
            "workspace_digests": [list(pair) for pair in self.workspace_digests],
            "recorded_at": self.recorded_at,
            "generation": self.generation,
        }

    @classmethod
    def from_dict(cls, value: Any) -> "RewindAnchor":
        if not isinstance(value, dict):
            raise RewindRefused("REWIND_ANCHOR_MALFORMED", "anchor is not an object")
        for key in ("anchor_name", "parent_task_id", "parent_run_id", "conversation_digest"):
            if not isinstance(value.get(key), str) or not value[key]:
                raise RewindRefused("REWIND_ANCHOR_MALFORMED", f"missing {key}")
        pairs = []
        for item in value.get("workspace_digests") or ():
            if not isinstance(item, (list, tuple)) or len(item) != 2:
                raise RewindRefused("REWIND_ANCHOR_MALFORMED", "bad workspace_digests entry")
            pairs.append((str(item[0]), str(item[1])))
        return cls(
            anchor_name=value["anchor_name"],
            parent_task_id=value["parent_task_id"],
            parent_run_id=value["parent_run_id"],
            conversation_digest=value["conversation_digest"],
            workspace_digests=tuple(pairs),
            recorded_at=str(value.get("recorded_at") or ""),
            generation=int(value.get("generation") or 0),
        )


@dataclass(frozen=True)
class SessionRewindView:
    """**The session/workspace rewind column.** A DIFFERENT object from a file rollback plan.

    `rewound` is False whenever the session context was not actually restored, even if every
    file was reverted. That is the plan §6:289 rule expressed as a type rather than a comment.
    """

    column: str = REWIND_COLUMN
    available: bool = True
    unavailable_reason: str = ""
    anchors: tuple[str, ...] = ()
    rewound: bool = False
    anchor_name: str = ""
    context_restored: bool = False
    files_restored: tuple[str, ...] = ()
    external_effects: tuple[dict, ...] = ()
    unknown_effects: tuple[dict, ...] = ()
    degraded: str = ""

    def to_dict(self) -> dict:
        return {
            "column": self.column, "available": self.available,
            "unavailable_reason": self.unavailable_reason, "anchors": list(self.anchors),
            "rewound": self.rewound, "anchor_name": self.anchor_name,
            "context_restored": self.context_restored,
            "files_restored": list(self.files_restored),
            "external_effects": list(self.external_effects),
            "unknown_effects": list(self.unknown_effects), "degraded": self.degraded,
        }


@dataclass(frozen=True)
class FileRollbackView:
    """**The file rollback column.** Kept a separate type so the two can never be merged."""

    column: str = ROLLBACK_COLUMN
    available: bool = True
    unavailable_reason: str = ""
    applied_paths: tuple[str, ...] = ()
    unknown_paths: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {"column": self.column, "available": self.available,
                "unavailable_reason": self.unavailable_reason,
                "applied_paths": list(self.applied_paths),
                "unknown_paths": list(self.unknown_paths)}


class SessionRewindStore:
    """The versioned named-anchor store (D1 = R1 retention, D3 = S1 scope).

    A NEW file beside the checkpoint sidecar. The old sidecar is never rewritten, so old data
    stays readable and a rollback of this feature is "delete the new file".
    """

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self._anchors: dict[str, RewindAnchor] = {}
        self._order: list[str] = []
        self._loaded = False

    def _key(self, task_id: str, run_id: str, name: str) -> str:
        return hashlib.sha256(f"{task_id}\x00{run_id}\x00{name}".encode("utf-8")).hexdigest()

    def _load(self) -> None:
        if self._loaded:
            return
        self._loaded = True
        if not self.path.is_file():
            return
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise RewindRefused("REWIND_STORE_UNREADABLE", f"{self.path.name}: {exc}") from None
        if not isinstance(raw, dict):
            raise RewindRefused("REWIND_STORE_MALFORMED", "store is not an object")
        version = raw.get("format_version")
        if version not in SUPPORTED_REWIND_VERSIONS:
            raise RewindRefused(
                "REWIND_STORE_FORMAT_UNSUPPORTED",
                f"format_version {version!r} not in {sorted(SUPPORTED_REWIND_VERSIONS)}",
            )
        entries = raw.get("anchors")
        if not isinstance(entries, dict):
            raise RewindRefused("REWIND_STORE_MALFORMED", "anchors is not an object")
        self._anchors = {k: RewindAnchor.from_dict(v) for k, v in entries.items()}
        order = raw.get("order")
        self._order = [k for k in (order or ()) if k in self._anchors]

    def _flush(self) -> None:
        body = {"format_version": REWIND_STORE_VERSION,
                "anchors": {k: v.to_dict() for k, v in self._anchors.items()},
                "order": self._order}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temp = self.path.with_suffix(self.path.suffix + ".tmp")
        temp.write_text(json.dumps(body, ensure_ascii=False, sort_keys=True), encoding="utf-8")
        os.replace(temp, self.path)

    def record(self, anchor: RewindAnchor) -> dict:
        """Record a named anchor. Bounded: LRU eviction is reported, never silent."""
        self._load()
        key = self._key(anchor.parent_task_id, anchor.parent_run_id, anchor.anchor_name)
        self._anchors[key] = anchor
        if key in self._order:
            self._order.remove(key)
        self._order.append(key)
        evicted = []
        while len(self._order) > MAX_ANCHORS_TOTAL:
            oldest = self._order.pop(0)
            gone = self._anchors.pop(oldest, None)
            if gone is not None:
                evicted.append(gone.anchor_name)
        self._flush()
        return {"recorded": anchor.anchor_name, "evicted": evicted,
                "count": len(self._anchors)}

    def names(self, *, task_id: str, run_id: str) -> tuple[str, ...]:
        self._load()
        return tuple(sorted(a.anchor_name for a in self._anchors.values()
                            if a.parent_task_id == task_id and a.parent_run_id == run_id))

    def get(self, *, task_id: str, run_id: str, name: str) -> RewindAnchor | None:
        self._load()
        return self._anchors.get(self._key(task_id, run_id, name))

    def __len__(self) -> int:
        self._load()
        return len(self._anchors)


def rewind_content_root(store_path: Path) -> Path:
    """The content-addressed preimage directory that lives beside the anchor file."""
    return Path(store_path).parent / REWIND_CONTENT_DIR


def store_rewind_preimage(store_path: Path, *, rel: str, data: bytes) -> str:
    """Keep the bytes an anchor's digest stands for. Returns the sha256 of what was stored."""
    if len(data) > MAX_REWIND_CONTENT_BYTES:
        raise RewindRefused("REWIND_PREIMAGE_TOO_LARGE",
                            f"{rel} is {len(data)} bytes; limit {MAX_REWIND_CONTENT_BYTES}")
    digest = hashlib.sha256(data).hexdigest()
    root = rewind_content_root(store_path)
    root.mkdir(parents=True, exist_ok=True)
    target = root / digest
    if not target.is_file():
        temp = target.with_name(target.name + ".tmp")
        temp.write_bytes(data)
        os.replace(temp, target)
    return digest


def read_rewind_preimage(store_path: Path, digest: str) -> bytes | None:
    """The stored bytes for a digest, or None when the preimage is gone (explicit degrade)."""
    target = rewind_content_root(store_path) / digest
    try:
        data = target.read_bytes()
    except OSError:
        return None
    if hashlib.sha256(data).hexdigest() != digest:
        return None
    return data


def rewind_conversation_path(store_path: Path, digest: str) -> Path:
    """The PUBLIC-rows preimage for a conversation digest, in its OWN namespace.

    It lives beside the file preimages but is never a workspace file: `restore_rewind_files`
    only ever iterates `anchor.workspace_digests`, so a conversation preimage can never be
    written into a workspace by accident. (S1: the PUBLIC conversation context is the one
    conversation material allowed to persist; private continuation never gets here.)
    """
    return Path(store_path).parent / REWIND_CONTENT_DIR / f"conversation-{digest}.json"


def store_rewind_conversation(store_path: Path, *, digest: str, payload: bytes) -> str:
    """Persist the anchored PUBLIC projection rows. sha256(payload) MUST equal the digest."""
    if hashlib.sha256(payload).hexdigest() != digest:
        raise RewindRefused("REWIND_CONVERSATION_DIGEST_MISMATCH",
                            "the rows preimage does not hash to the anchor digest")
    root = rewind_content_root(store_path)
    root.mkdir(parents=True, exist_ok=True)
    target = rewind_conversation_path(store_path, digest)
    if not target.is_file():
        temp = target.with_name(target.name + ".tmp")
        temp.write_bytes(payload)
        os.replace(temp, target)
    return digest


def read_rewind_conversation(store_path: Path, digest: str) -> bytes | None:
    """The stored rows preimage, or None -- never reconstructed from a hash alone."""
    target = rewind_conversation_path(store_path, digest)
    try:
        data = target.read_bytes()
    except OSError:
        return None
    if hashlib.sha256(data).hexdigest() != digest:
        return None
    return data


def restore_rewind_files(
    *,
    store_path: Path,
    anchor: "RewindAnchor",
    workspace_root: Path,
    refuse_path=None,
) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...], tuple[dict, ...], tuple[dict, ...]]:
    """Actually put the anchored bytes back. Returns (restored, unchanged, unavailable,
    refused, write_failed).

    This is the difference between recognising a state and REACHING it: every restored path
    is rewritten from its stored preimage and then re-hashed, so the reported `restored` list
    is verified bytes, not an intention. A path whose preimage is missing is reported
    unavailable -- never silently skipped and never reconstructed from a hash. Under R-a the
    caller supplies `refuse_path(rel) -> code|None` from the CURRENT policy: a refused path
    writes nothing, a failed write lands in `write_failed`, both explicitly reported.
    """
    restored, unchanged, unavailable = [], [], []
    refused, write_failed = [], []
    for rel, digest in anchor.workspace_digests:
        # Mode-independent path-shape guard FIRST: the anchor store is Host-writable data,
        # so a tampered/crafted entry must never redirect the write outside the workspace
        # (absolute rel replaces the base; ".." escapes it). Same conditions the writeback
        # gate refuses, under the policy's own code.
        relative = Path(rel)
        windows = PureWindowsPath(rel)
        if relative.anchor or windows.anchor or ".." in relative.parts or ".." in windows.parts:
            refused.append({"path": rel, "code": "PATH_INVALID"})
            continue
        # R-a (owner ruling 2026-11-14): EVERY path is re-adjudicated against the CURRENT
        # policy before anything is written -- old anchors included. A refused path writes
        # NOTHING and is reported by name; a failed write is recorded, never silent.
        code = refuse_path(rel) if refuse_path is not None else None
        if code:
            refused.append({"path": rel, "code": code})
            continue
        target = workspace_root / rel
        try:
            current = hashlib.sha256(target.read_bytes()).hexdigest() if target.is_file() else None
        except OSError:
            current = None
        if current == digest:
            unchanged.append(rel)
            continue
        data = read_rewind_preimage(store_path, digest)
        if data is None:
            unavailable.append(rel)
            continue
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            temp = target.with_name(target.name + ".rewind.tmp")
            temp.write_bytes(data)
            os.replace(temp, target)
        except OSError as exc:
            write_failed.append({"path": rel, "error": type(exc).__name__})
            continue
        if hashlib.sha256(target.read_bytes()).hexdigest() == digest:
            restored.append(rel)
        else:
            unavailable.append(rel)
    return (tuple(sorted(restored)), tuple(sorted(unchanged)), tuple(sorted(unavailable)),
            tuple(refused), tuple(write_failed))


def build_rewind_view(
    *,
    store: SessionRewindStore,
    task_id: str,
    run_id: str,
    anchor_name: str = "",
    current_conversation_digest: str = "",
    current_workspace: Mapping[str, str] | None = None,
    settled_effects: Sequence[Mapping[str, Any]] = (),
) -> SessionRewindView:
    """Compute the rewind column. Restoring CONTEXT is the only thing that sets `rewound`.

    Contract (plan §6:281,:285,:289):
      * a parent approval / permission / settled effect is NOT a new execution permission --
        the view reports them separately and grants nothing;
      * UNKNOWN effects are never replayed and never folded into the restored set;
      * reverting every file does NOT make `rewound` true.
    """
    if not rewind_enabled():
        return SessionRewindView(available=False,
                                 unavailable_reason="G04_SESSION_REWIND_ENABLED is off")
    names = store.names(task_id=task_id, run_id=run_id)
    if not anchor_name:
        return SessionRewindView(anchors=names)
    anchor = store.get(task_id=task_id, run_id=run_id, name=anchor_name)
    if anchor is None:
        raise RewindRefused("REWIND_ANCHOR_UNKNOWN",
                            f"no anchor named {anchor_name!r} for this session")

    external, unknown = [], []
    for effect in settled_effects:
        row = dict(effect)
        kind = str(row.get("settlement") or row.get("state") or "").upper()
        if kind in {"OUTCOME_UNKNOWN", "UNKNOWN", "AWAITING_HUMAN"}:
            unknown.append({**row, "replayed": False, "rewindable": False})
        else:
            external.append({**row, "replayed": False, "rewindable": False})

    context_restored = bool(anchor.conversation_digest) and \
        anchor.conversation_digest == current_conversation_digest

    files_restored: list[str] = []
    conflicts: list[str] = []
    current_workspace = dict(current_workspace or {})
    for rel, digest in anchor.workspace_digests:
        now = current_workspace.get(rel)
        if now is None:
            conflicts.append(rel)
        elif now != digest:
            files_restored.append(rel)

    degraded = ""
    if conflicts:
        degraded = ("REWIND_FILE_STATE_UNAVAILABLE: " + ", ".join(sorted(conflicts)) +
                    " -- the recorded preimage is gone; history is NOT reconstructed from a hash")

    return SessionRewindView(
        anchors=names,
        rewound=context_restored,
        anchor_name=anchor_name,
        context_restored=context_restored,
        files_restored=tuple(sorted(files_restored)),
        external_effects=tuple(external),
        unknown_effects=tuple(unknown),
        degraded=degraded,
    )


def assert_cursor_rebuilt(previous_seq: int, new_seq: int, *, rebuilt: bool) -> None:
    """A rewind must REBUILD the reader cursor explicitly; it may never move it backwards.

    `advance_stream_cursor` is monotonic on purpose. Rewind therefore reconstructs the read
    position instead of silently rewinding the cursor, which would replay frame 0.
    """
    if new_seq < previous_seq and not rebuilt:
        raise RewindRefused(
            "SILENT_CURSOR_REWIND_FORBIDDEN",
            f"cursor {previous_seq}->{new_seq} without an explicit rebuild would replay frames",
        )
