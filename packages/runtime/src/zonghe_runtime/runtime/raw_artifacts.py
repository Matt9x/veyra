"""Immutable raw stdout/stderr captures. Core registers provenance separately.

Keep this store in artifact_root/raw, separate from the UTF-8 presentation store.
Capture completeness describes the captured stream, never verification success.
"""
from __future__ import annotations

import base64
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import threading
from uuid import uuid4


class RawArtifactRefused(ValueError):
    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


@dataclass(frozen=True)
class RawArtifactPointer:
    artifact_id: str
    stream: str
    size_bytes: int
    sha256: str
    capture_complete: bool


@dataclass(frozen=True)
class RawArtifactPage:
    artifact_id: str
    offset: int
    content_base64: str
    next_offset: int
    more: bool
    captured_bytes: int
    total_bytes: int | None
    partial: bool
    encoding: str = "base64"


def _object(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError("duplicate metadata")
        value[key] = item
    return value


class TypedRawArtifactStorage:
    def __init__(self, *, root: Path, max_artifact_bytes: int = 8 << 20,
                 max_disk_bytes: int = 64 << 20, max_artifacts: int = 2048):
        if any(type(v) is not int or v < 1 for v in (max_artifact_bytes, max_disk_bytes, max_artifacts)):
            raise RawArtifactRefused("FINITE_ARTIFACT_LIMIT_REQUIRED")
        selected = Path(root)
        if selected.exists() and self._is_link(selected):
            raise RawArtifactRefused("ARTIFACT_ROOT_INVALID")
        self.root = selected.resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self.max_artifact_bytes = max_artifact_bytes
        self.max_disk_bytes = max_disk_bytes
        self.max_artifacts = max_artifacts
        self._lock = threading.RLock()

    @staticmethod
    def _is_link(path):
        return path.is_symlink() or bool(getattr(path.stat(), "st_file_attributes", 0) & 1024)

    def _paths(self, artifact_id):
        if type(artifact_id) is not str or not artifact_id.strip() or len(artifact_id) > 1024:
            raise RawArtifactRefused("INVALID_ARTIFACT_ID")
        token = hashlib.sha256(artifact_id.encode("utf-8")).hexdigest()
        return self.root / (token + ".bin"), self.root / (token + ".raw.meta.json")

    def _atomic_write(self, target: Path, data: bytes):
        temporary = self.root / ("capture-" + uuid4().hex + ".tmp")
        with temporary.open("xb") as output:
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        temporary.replace(target)
        if os.name != "nt":
            descriptor = os.open(self.root, os.O_RDONLY)
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)

    def _quota(self):
        used, records = 0, 0
        for number, path in enumerate(self.root.iterdir()):
            if number >= self.max_artifacts * 3:
                raise RawArtifactRefused("ARTIFACT_METADATA_LIMIT")
            if self._is_link(path) or not path.is_file():
                raise RawArtifactRefused("ARTIFACT_STORAGE_INVALID")
            if path.name.endswith(".raw.meta.json"):
                records += 1
            elif path.suffix in {".bin", ".tmp"}:
                used += path.stat().st_size
        if records >= self.max_artifacts:
            raise RawArtifactRefused("ARTIFACT_METADATA_LIMIT")
        return used

    def save(self, *, artifact_id: str, stream: str, data: bytes, capture_complete: bool):
        if stream not in {"stdout", "stderr"} or type(data) is not bytes or type(capture_complete) is not bool:
            raise RawArtifactRefused("INVALID_RAW_CAPTURE")
        if len(data) > self.max_artifact_bytes:
            raise RawArtifactRefused("ARTIFACT_SIZE_LIMIT")
        body, metadata = self._paths(artifact_id)
        pointer = RawArtifactPointer(artifact_id, stream, len(data), hashlib.sha256(data).hexdigest(), capture_complete)
        with self._lock:
            if body.exists() or metadata.exists():
                try:
                    prior, _ = self._load(artifact_id)
                except RawArtifactRefused:
                    raise RawArtifactRefused("ARTIFACT_ID_CONFLICT") from None
                if prior != pointer:
                    raise RawArtifactRefused("ARTIFACT_ID_CONFLICT")
                return prior
            if self._quota() + len(data) > self.max_disk_bytes:
                raise RawArtifactRefused("ARTIFACT_DISK_LIMIT")
            meta = dict(version=1, storage_kind="raw_bytes", artifact_id=artifact_id, stream=stream,
                size_bytes=len(data), sha256=pointer.sha256, capture_complete=capture_complete, readable=True)
            encoded = json.dumps(meta, ensure_ascii=False, sort_keys=True).encode("utf-8")
            if len(encoded) > 16384:
                raise RawArtifactRefused("ARTIFACT_METADATA_LIMIT")
            try:
                self._atomic_write(body, data)
                self._atomic_write(metadata, encoded)
            except OSError:
                # An orphan capture is retained and charged against disk capacity.
                return None
            return pointer

    def _load(self, artifact_id):
        body, metadata = self._paths(artifact_id)
        if not metadata.exists():
            raise RawArtifactRefused("UNKNOWN_ARTIFACT")
        try:
            if self._is_link(metadata) or metadata.stat().st_size > 16384:
                raise ValueError()
            with metadata.open("rb") as source:
                encoded = source.read(16385)
            meta = json.loads(encoded.decode("utf-8", errors="strict"), object_pairs_hook=_object)
            expected = {"version", "storage_kind", "artifact_id", "stream", "size_bytes", "sha256", "capture_complete", "readable"}
            if type(meta) is not dict or set(meta) != expected or type(meta["version"]) is not int or meta["version"] != 1:
                raise ValueError()
            if meta["storage_kind"] != "raw_bytes" or meta["artifact_id"] != artifact_id or meta["stream"] not in {"stdout", "stderr"}:
                raise ValueError()
            if type(meta["size_bytes"]) is not int or not 0 <= meta["size_bytes"] <= self.max_artifact_bytes:
                raise ValueError()
            if type(meta["sha256"]) is not str or not re.fullmatch("[0-9a-f]{64}", meta["sha256"]):
                raise ValueError()
            if type(meta["capture_complete"]) is not bool or type(meta["readable"]) is not bool:
                raise ValueError()
        except (OSError, ValueError, KeyError, TypeError, UnicodeError, RecursionError):
            raise RawArtifactRefused("ARTIFACT_METADATA_INVALID") from None
        try:
            if not meta["readable"] or self._is_link(body) or body.stat().st_size != meta["size_bytes"]:
                raise ValueError()
            with body.open("rb") as source:
                data = source.read(self.max_artifact_bytes + 1)
            if len(data) != meta["size_bytes"] or hashlib.sha256(data).hexdigest() != meta["sha256"]:
                raise ValueError()
        except (OSError, ValueError):
            raise RawArtifactRefused("NOT_READABLE") from None
        return RawArtifactPointer(artifact_id, meta["stream"], len(data), meta["sha256"], meta["capture_complete"]), data

    def read_bytes(self, artifact_id: str) -> bytes:
        with self._lock:
            return self._load(artifact_id)[1]

    def catalogue(self):
        records = []
        with self._lock:
            for number, path in enumerate(self.root.glob("*.raw.meta.json")):
                if number >= self.max_artifacts:
                    raise RawArtifactRefused("ARTIFACT_METADATA_LIMIT")
                if self._is_link(path) or path.stat().st_size > 16384:
                    raise RawArtifactRefused("ARTIFACT_METADATA_INVALID")
                try:
                    value = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_object)
                    pointer, _ = self._load(value["artifact_id"])
                except (ValueError, KeyError, TypeError, OSError):
                    raise RawArtifactRefused("ARTIFACT_METADATA_INVALID") from None
                records.append(pointer)
        return tuple(records)

    def read_page(self, artifact_id: str, *, offset: int = 0, limit: int = 65536):
        if type(offset) is not int or offset < 0 or type(limit) is not int or not 1 <= limit <= 65536:
            raise RawArtifactRefused("INVALID_PAGE")
        with self._lock:
            pointer, data = self._load(artifact_id)
            if offset > len(data):
                raise RawArtifactRefused("RANGE_BEYOND_END")
            page = data[offset:offset + limit]
            next_offset = offset + len(page)
            return RawArtifactPage(artifact_id, offset, base64.b64encode(page).decode("ascii"), next_offset,
                next_offset < len(data), len(data), len(data) if pointer.capture_complete else None, not pointer.capture_complete)
