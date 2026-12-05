"""UPG3 — output artifacts and permission-checked paginated readback.

Plan §9 UPG3 bullets 5 and the §5.1 rule:

    "支持完整/部分输出 artifacts 和有权限的分页回读"
    "输出 artifacts 必须先形成可读取记录，再发布成功指针；保存失败时返回明确缺失状态和有界预览，
     不回退为无限 inline 内容。"

and the exit condition:

    "全文保存失败时不产假指针"

**The order is the contract.** An artifact pointer may only be published AFTER the readable
record exists. A pointer to something nobody can read is worse than no pointer at all, because it
converts "we lost the output" into "the output is fine", and only the first is actionable.

**Partial capture is recorded as partial.** When a bounded capture clips a stream, the artifact
says so and how much was kept. §5.1.1 refuses to let a clipped stream become proof, so the
clipping has to be visible at the artifact layer too -- otherwise the matcher's refusal and the
artifact's claim would disagree.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
from itertools import islice
from pathlib import Path
import threading
from uuid import uuid4
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Mapping


class ReadRefusal(str, Enum):
    """Why a readback was refused. Closed, so a refusal is actionable."""

    UNKNOWN_ARTIFACT = "UNKNOWN_ARTIFACT"
    UNAUTHORISED = "UNAUTHORISED"
    NOT_READABLE = "NOT_READABLE"
    RANGE_BEYOND_END = "RANGE_BEYOND_END"
    INVALID_PAGE = "INVALID_PAGE"


@dataclass
class Artifact:
    """A stored output, or an honest statement that it is missing or partial."""

    artifact_id: str
    stream: str  # "stdout" | "stderr" | "combined"
    content: str
    #: True when a bounded capture clipped the content.
    partial: bool = False
    #: Bytes the producer saw before the capture bound was applied (>= len(content) when partial).
    total_bytes: int = 0
    readable: bool = True
    missing_reason: str = ""

    @property
    def size_bytes(self) -> int:
        return len(self.content.encode("utf-8"))

    def digest(self) -> str:
        return "sha256:" + hashlib.sha256(self.content.encode("utf-8")).hexdigest()


@dataclass
class ArtifactPointer:
    """What a caller stores. Its existence is a claim that the artifact is READABLE."""

    artifact_id: str
    size_bytes: int
    partial: bool
    digest: str


@dataclass
class ArtifactChunk:
    """One page of a readback, with enough context to continue or to stop."""

    artifact_id: str
    offset: int
    content: str
    total_bytes: int
    #: True when more content follows.
    more: bool
    partial: bool = False
    next_offset: int = 0


class ArtifactStore:
    """Holds artifacts, and refuses to publish a pointer it cannot back.

    The persistence callback models the write that can fail. If it fails, NO pointer is returned
    and the artifact is not registered, so a caller either has a readable artifact or knows it
    does not -- never a pointer to nothing.
    """

    def __init__(self, *, write: "callable | None" = None, max_inline_bytes: int = 65_536,
                 root: Path | None = None, max_artifact_bytes: int = 8 << 20,
                 max_disk_bytes: int = 64 << 20, max_artifacts: int = 2048) -> None:
        self._artifacts: dict[str, Artifact] = {}
        self._write = write
        self._max_inline = max_inline_bytes
        self._lock = threading.RLock()
        for value in (max_inline_bytes, max_artifact_bytes, max_disk_bytes, max_artifacts):
            if type(value) is not int or value <= 0:
                raise ValueError("FINITE_ARTIFACT_LIMIT_REQUIRED")
        self._max_artifact = max_artifact_bytes
        self._max_disk = max_disk_bytes
        self._max_artifacts = max_artifacts
        self._registered_root_path = Path(os.path.abspath(root)) if root is not None else None
        self._registered_root_identity = None
        self._root = Path(root).resolve() if root is not None else None
        if self._root is not None:
            self._root.mkdir(parents=True, exist_ok=True)
            root_state = self._root.stat()
            self._registered_root_identity = (root_state.st_dev, root_state.st_ino)
            self._restore()

    def _path(self, artifact_id: str, suffix: str) -> Path:
        return self._root / (hashlib.sha256(artifact_id.encode("utf-8")).hexdigest() + suffix)

    def _atomic_write(self, target: Path, content: bytes) -> None:
        temporary = self._root / ("artifact-" + uuid4().hex + ".tmp")
        with temporary.open("xb") as output:
            output.write(content)
            output.flush()
            os.fsync(output.fileno())
        temporary.replace(target)

    def _persist(self, artifact: Artifact) -> None:
        if self._root is None:
            return
        body = artifact.content.encode("utf-8")
        metadata = dict(version=1, artifact_id=artifact.artifact_id, stream=artifact.stream,
                        partial=artifact.partial, total_bytes=artifact.total_bytes,
                        readable=artifact.readable, missing_reason=artifact.missing_reason,
                        size_bytes=len(body), sha256=hashlib.sha256(body).hexdigest(),
                        retention="task_local")
        metadata_bytes = json.dumps(metadata, ensure_ascii=False, sort_keys=True).encode("utf-8")
        if len(metadata_bytes) > 16384:
            raise ValueError("ARTIFACT_METADATA_LIMIT")
        if artifact.readable:
            self._atomic_write(self._path(artifact.artifact_id, ".txt"), body)
        self._atomic_write(self._path(artifact.artifact_id, ".meta.json"), metadata_bytes)

    def _payload_disk_bytes(self) -> int:
        """Payload cap counts orphan bodies/temporary writes as well as published output.

        Metadata is separately bounded by item count and a 16 KiB per-record cap.
        Existing data is retained when a limit is reached.
        """
        total = 0
        for number, path in enumerate(self._root.iterdir()):
            if number >= self._max_artifacts * 3:
                raise ValueError("ARTIFACT_METADATA_LIMIT")
            if path.suffix in {".txt", ".tmp"}:
                total += path.stat().st_size
        return total

    def _restore(self) -> None:
        paths = sorted(islice(self._root.glob("*.meta.json"), self._max_artifacts + 1))
        if len(paths) > self._max_artifacts:
            raise ValueError("ARTIFACT_METADATA_LIMIT")
        restored_bytes = 0
        for path in paths:
            try:
                if path.is_symlink() or path.stat().st_size > 16384:
                    raise ValueError()
                meta = json.loads(path.read_text(encoding="utf-8"))
                expected_keys = {"version", "artifact_id", "stream", "partial", "total_bytes", "readable",
                                 "missing_reason", "size_bytes", "sha256", "retention"}
                if type(meta) is not dict or set(meta) != expected_keys or type(meta["version"]) is not int or meta["version"] != 1:
                    raise ValueError()
                if type(meta["artifact_id"]) is not str or not 1 <= len(meta["artifact_id"]) <= 1024:
                    raise ValueError()
                if path != self._path(meta["artifact_id"], ".meta.json") or meta["retention"] != "task_local":
                    raise ValueError()
                for key in ("stream", "missing_reason", "sha256"):
                    if type(meta[key]) is not str:
                        raise ValueError()
                if len(meta["stream"]) > 128 or len(meta["missing_reason"]) > 4096 or len(meta["sha256"]) != 64:
                    raise ValueError()
                if any(type(meta[k]) is not bool for k in ("partial", "readable")):
                    raise ValueError()
                if any(type(meta[k]) is not int or meta[k] < 0 for k in ("size_bytes", "total_bytes")):
                    raise ValueError()
                if meta["size_bytes"] > self._max_artifact:
                    raise ValueError()
                restored_bytes += meta["size_bytes"]
                if restored_bytes > self._max_disk or meta["artifact_id"] in self._artifacts:
                    raise ValueError()
            except (OSError, ValueError, KeyError, UnicodeError, RecursionError):
                raise ValueError("ARTIFACT_METADATA_INVALID") from None
            content, readable, reason = "", meta["readable"], meta["missing_reason"]
            if readable:
                try:
                    body_path = self._path(meta["artifact_id"], ".txt")
                    if body_path.is_symlink() or body_path.stat().st_size != meta["size_bytes"]:
                        raise ValueError()
                    with body_path.open("rb") as source:
                        body = source.read(self._max_artifact + 1)
                    if len(body) != meta["size_bytes"] or hashlib.sha256(body).hexdigest() != meta["sha256"]:
                        raise ValueError()
                    content = body.decode("utf-8", errors="strict")
                except (OSError, ValueError, UnicodeError):
                    readable, reason = False, "ARTIFACT_BODY_UNAVAILABLE"
            self._artifacts[meta["artifact_id"]] = Artifact(meta["artifact_id"], meta["stream"], content,
                partial=meta["partial"], total_bytes=meta["total_bytes"], readable=readable, missing_reason=reason)

    def store(
        self, *, artifact_id: str, stream: str, content: str, partial: bool = False, total_bytes: int = 0
    ) -> ArtifactPointer | None:
        """Store and publish. Returns None when the write failed -- and registers nothing."""
        if type(artifact_id) is not str or not 1 <= len(artifact_id) <= 1024 or type(content) is not str:
            raise ValueError("INVALID_ARTIFACT_CONTENT")
        if type(stream) is not str or not 1 <= len(stream) <= 128 or type(partial) is not bool or type(total_bytes) is not int or total_bytes < 0:
            raise ValueError("INVALID_ARTIFACT_METADATA")
        try:
            encoded = content.encode("utf-8", errors="strict")
        except UnicodeError:
            raise ValueError("INVALID_ARTIFACT_CONTENT") from None
        if len(encoded) > self._max_artifact:
            raise ValueError("ARTIFACT_CAPTURE_LIMIT")
        artifact = Artifact(artifact_id, stream, content, partial=partial, total_bytes=total_bytes or len(encoded))
        if artifact.total_bytes < len(encoded):
            raise ValueError("INVALID_ARTIFACT_METADATA")
        with self._lock:
            previous = self._artifacts.get(artifact_id)
            if self._root is not None and previous is not None:
                if previous == artifact:
                    return ArtifactPointer(artifact_id, artifact.size_bytes, partial, artifact.digest())
                raise ValueError("ARTIFACT_ID_CONFLICT")
            if previous is None and len(self._artifacts) >= self._max_artifacts:
                raise ValueError("ARTIFACT_METADATA_LIMIT")
            disk_bytes = self._payload_disk_bytes() if self._root is not None else sum(
                item.size_bytes for key, item in self._artifacts.items() if key != artifact_id)
            if disk_bytes + len(encoded) > self._max_disk:
                raise ValueError("ARTIFACT_DISK_LIMIT")
            if self._write is not None:
                self._write(artifact_id, content)
            self._persist(artifact)
            self._artifacts[artifact_id] = artifact
        return ArtifactPointer(
            artifact_id=artifact.artifact_id,
            size_bytes=artifact.size_bytes,
            partial=artifact.partial,
            digest=artifact.digest(),
        )

    def record_missing(self, *, artifact_id: str, stream: str, reason: str) -> Artifact:
        """Record that output could NOT be saved.

        An explicit missing record rather than an absent entry: a caller must be able to tell
        "we tried and failed" from "nobody asked", and only the first should stop a run.
        """
        if type(artifact_id) is not str or not 1 <= len(artifact_id) <= 1024 or type(stream) is not str or not 1 <= len(stream) <= 128:
            raise ValueError("INVALID_ARTIFACT_METADATA")
        if type(reason) is not str or len(reason) > 4096:
            raise ValueError("INVALID_ARTIFACT_METADATA")
        artifact = Artifact(
            artifact_id=str(artifact_id), stream=str(stream), content="",
            readable=False, missing_reason=str(reason),
        )
        with self._lock:
            previous = self._artifacts.get(artifact_id)
            if self._root is not None and previous is not None:
                if previous == artifact:
                    return previous
                raise ValueError("ARTIFACT_ID_CONFLICT")
            if artifact.artifact_id not in self._artifacts and len(self._artifacts) >= self._max_artifacts:
                raise ValueError("ARTIFACT_METADATA_LIMIT")
            self._persist(artifact)
            self._artifacts[str(artifact_id)] = artifact
        return artifact

    def get(self, artifact_id: str) -> Artifact | None:
        return self._artifacts.get(str(artifact_id))

    def read_registered_bytes(self, artifact_id: str, *, expected_sha256: str,
                              expected_size_bytes: int, expected_stream: str,
                              max_bytes: int = 65536) -> bytes:
        """Reread one complete persisted text body against the original registration.

        The Owner caller must separately admit the current review, bundle membership,
        producer/source and authority. This internal store read grants no such permission.
        The mutable in-memory catalogue is deliberately not a body source.
        """
        from .native_paths import NativePathRefused, reject_reparse_segments, verified_read

        if (type(artifact_id) is not str or not 1 <= len(artifact_id) <= 1024
                or type(expected_sha256) is not str or len(expected_sha256) != 64
                or any(value not in "0123456789abcdef" for value in expected_sha256)
                or type(expected_stream) is not str or not 1 <= len(expected_stream) <= 128
                or type(max_bytes) is not int or not 1 <= max_bytes <= 65536
                or type(expected_size_bytes) is not int or not 0 <= expected_size_bytes <= max_bytes):
            raise ValueError("REGISTERED_ARTIFACT_FACTS_INVALID")
        if self._root is None or self._registered_root_path is None:
            raise ValueError("REGISTERED_ARTIFACT_PERSISTENCE_REQUIRED")

        def identity(value):
            return (value.st_dev, value.st_ino, value.st_size, value.st_mtime_ns,
                    value.st_nlink)

        def check(path):
            reject_reparse_segments(self._registered_root_path)
            root_state = self._registered_root_path.stat(follow_symlinks=False)
            if (not stat.S_ISDIR(root_state.st_mode)
                    or (root_state.st_dev, root_state.st_ino) != self._registered_root_identity
                    or self._registered_root_path.resolve() != self._root):
                raise ValueError("REGISTERED_ARTIFACT_ROOT_CHANGED")
            selected = reject_reparse_segments(path)
            if selected.parent != self._root:
                raise ValueError("REGISTERED_ARTIFACT_PATH_REFUSED")

        def capture(path, limit):
            check(path)
            with verified_read(path, check) as source:
                before = os.fstat(source.fileno())
                if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
                    raise ValueError("REGISTERED_ARTIFACT_FILE_IDENTITY")
                if before.st_size > limit:
                    raise ValueError("REGISTERED_ARTIFACT_SIZE_LIMIT")
                body = source.read(limit + 1)
                after = os.fstat(source.fileno())
            check(path)
            current = path.stat(follow_symlinks=False)
            if (len(body) > limit or len(body) != before.st_size
                    or identity(before) != identity(after) or identity(after) != identity(current)):
                raise ValueError("REGISTERED_ARTIFACT_UNSTABLE")
            return body, identity(current)

        def strict_pairs(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    raise ValueError("REGISTERED_ARTIFACT_METADATA_INVALID")
                result[key] = value
            return result

        with self._lock:
            try:
                body_path = self._path(artifact_id, ".txt")
                metadata_path = self._path(artifact_id, ".meta.json")
                metadata_bytes, metadata_identity = capture(metadata_path, 16384)
                try:
                    metadata = json.loads(metadata_bytes.decode("utf-8", errors="strict"),
                                          object_pairs_hook=strict_pairs)
                except (UnicodeError, ValueError, RecursionError):
                    raise ValueError("REGISTERED_ARTIFACT_METADATA_INVALID") from None
                keys = {"version", "artifact_id", "stream", "partial", "total_bytes", "readable",
                        "missing_reason", "size_bytes", "sha256", "retention"}
                if (type(metadata) is not dict or set(metadata) != keys
                        or type(metadata["version"]) is not int or metadata["version"] != 1
                        or type(metadata["size_bytes"]) is not int
                        or type(metadata["total_bytes"]) is not int
                        or metadata["artifact_id"] != artifact_id
                        or metadata["stream"] != expected_stream
                        or metadata["sha256"] != expected_sha256
                        or metadata["size_bytes"] != expected_size_bytes
                        or metadata["total_bytes"] != expected_size_bytes
                        or metadata["partial"] is not False or metadata["readable"] is not True
                        or metadata["missing_reason"] != "" or metadata["retention"] != "task_local"):
                    raise ValueError("REGISTERED_ARTIFACT_METADATA_MISMATCH")
                body, body_identity = capture(body_path, max_bytes)
                if len(body) != expected_size_bytes or hashlib.sha256(body).hexdigest() != expected_sha256:
                    raise ValueError("REGISTERED_ARTIFACT_INTEGRITY_FAILED")
                if any(value < 32 and value not in {9, 10, 13} or value == 127 for value in body):
                    raise ValueError("REGISTERED_ARTIFACT_BINARY")
                try:
                    body.decode("utf-8", errors="strict")
                except UnicodeError:
                    raise ValueError("REGISTERED_ARTIFACT_ENCODING_INVALID") from None
                for path, captured_identity in ((metadata_path, metadata_identity), (body_path, body_identity)):
                    check(path)
                    if identity(path.stat(follow_symlinks=False)) != captured_identity:
                        raise ValueError("REGISTERED_ARTIFACT_UNSTABLE")
                return body
            except NativePathRefused as exc:
                raise ValueError("REGISTERED_ARTIFACT_" + exc.code) from None
            except (OSError, UnicodeError):
                raise ValueError("REGISTERED_ARTIFACT_UNREADABLE") from None

    def read(
        self,
        *,
        artifact_id: str,
        offset: int = 0,
        limit: int,
        authorised_paths: tuple[str, ...] = (),
        requested_path: str = "",
    ) -> tuple[ArtifactChunk | None, ReadRefusal | None]:
        """A bounded, permission-checked page.

        `limit` is required: an unbounded read is how "return the whole thing" reintroduces the
        unbounded inline content §5.1 refuses to fall back to.
        """
        artifact = self._artifacts.get(str(artifact_id))
        if artifact is None:
            return None, ReadRefusal.UNKNOWN_ARTIFACT
        if not artifact.readable:
            return None, ReadRefusal.NOT_READABLE
        if authorised_paths and requested_path and requested_path not in authorised_paths:
            # Path authority is applied to the READ, not only to the write that produced it.
            return None, ReadRefusal.UNAUTHORISED
        if type(limit) is not int or not 1 <= limit <= 65536 or type(offset) is not int:
            return None, ReadRefusal.INVALID_PAGE
        if offset < 0 or offset > artifact.size_bytes:
            return None, ReadRefusal.RANGE_BEYOND_END
        payload = artifact.content.encode("utf-8")
        if offset < len(payload) and payload[offset] & 0xC0 == 0x80:
            return None, ReadRefusal.INVALID_PAGE
        window = payload[offset : offset + limit]
        try:
            text = window.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            if exc.start == 0:
                return None, ReadRefusal.INVALID_PAGE
            window = window[:exc.start]
            text = window.decode("utf-8", errors="strict")
        consumed = len(window)
        next_offset = offset + consumed
        return (
            ArtifactChunk(
                artifact_id=artifact.artifact_id,
                offset=offset,
                content=text,
                total_bytes=artifact.size_bytes,
                more=next_offset < artifact.size_bytes,
                partial=artifact.partial,
                next_offset=next_offset,
            ),
            None,
        )

    def inline_or_pointer(self, *, artifact_id: str, content: str, stream: str) -> tuple[str, ArtifactPointer | None]:
        """The §5.1 rule: small output may be inline; large output MUST be an artifact.

        Returns (inline_text, pointer). Large content returns an empty inline string and a
        pointer, so the caller cannot accidentally inline something unbounded.
        """
        encoded = content.encode("utf-8")
        if len(encoded) <= self._max_inline:
            return content, self.store(artifact_id=artifact_id, stream=stream, content=content)
        return "", self.store(artifact_id=artifact_id, stream=stream, content=content)
