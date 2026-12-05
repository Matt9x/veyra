"""Headless desktop command service shared by Electron and the CLI.

This boundary persists command receipts before dispatch. Core remains responsible
for authorization and verdicts; a recorded receipt is never an execution result.
"""
from __future__ import annotations

import hashlib
import json
from copy import deepcopy
import os
from pathlib import Path
import sqlite3
import threading
from typing import Any, Protocol

from .contracts import READ_METHODS, DesktopRequest, RequestError, error_reply, validate_request


_SETTINGS_METHODS = {"settings.read", "settings.validate", "settings.save", "settings.context",
                     "settings.providerOptions", "settings.preflight"}

_AUTONOMY_RECEIPT_METHODS = frozenset({
    "workbench.acknowledgeDelivery", "workbench.setDraftAutonomy", "workbench.confirmDraft",
})


class ServiceError(RuntimeError):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


class Backend(Protocol):
    """A host-owned facade adapter; never supplied by renderer input."""
    def handle(self, request: DesktopRequest) -> Any: ...
    def close(self) -> None: ...


def default_state_root() -> Path:
    base = Path(os.environ.get("LOCALAPPDATA") or (Path.home() / ".local" / "share"))
    return base / "Zonghe" / "desktop-v3"


def state_root_overlaps_workspace(state_root: str | Path, workspace: str | Path) -> bool:
    state, selected = Path(state_root).resolve(), Path(workspace).resolve()
    return state.is_relative_to(selected) or selected.is_relative_to(state)


def empty_snapshot(reason: str) -> dict[str, Any]:
    return {
        "revision": "0", "workspace": None, "sessions": [], "activeSessionId": None,
        "header": {"taskId": None, "runId": None, "execution": None, "verdict": None, "responseEnded": False},
        "pendingQuestions": [], "pendingApprovals": [], "pendingReviews": [], "pendingDraft": None, "verification": None, "criteria": [], "fileRead": None, "rollback": None,
        # G04: the session-rewind column is a SEPARATE object from `rollback` above; a file
        # rollback must never be rendered as a rewind or the reverse (plan §6:289).
        "rewind": None,
        "timeline": {"rows": [], "droppedCount": 0, "total": 0, "canPageBack": False},
        "artifacts": [], "availability": {"state": "unavailable", "reason": reason},
    }


class DesktopService:
    def __init__(self, *, state_root: Path, backend: Backend | None = None, settings_store=None):
        self.root = Path(state_root).resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self._mutex = threading.RLock()
        self._closed = False
        self.shutdown_requested = False
        self.backend = backend
        self.settings_store = settings_store
        self._lock_file = (self.root / "host.lock").open("a+b")
        try:
            self._acquire_lock()
        except OSError as exc:
            self._lock_file.close()
            raise ServiceError("STATE_IN_USE") from exc
        try:
            self.db = sqlite3.connect(self.root / "desktop.sqlite3", check_same_thread=False)
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=FULL")
            self.db.execute("CREATE TABLE IF NOT EXISTS requests (id TEXT PRIMARY KEY, digest TEXT NOT NULL, state TEXT NOT NULL, response TEXT, request_json TEXT)")
            columns = {row[1] for row in self.db.execute("PRAGMA table_info(requests)")}
            if "request_json" not in columns:
                # Existing receipts remain readable; missing historical input is
                # not reconstructed from a digest or silently invented.
                self.db.execute("ALTER TABLE requests ADD COLUMN request_json TEXT")
            self.db.execute("CREATE TABLE IF NOT EXISTS events (seq INTEGER PRIMARY KEY AUTOINCREMENT, body TEXT NOT NULL)")
            self.db.commit()
        except BaseException:
            self._release_lock()
            raise

    def _acquire_lock(self) -> None:
        self._lock_file.seek(0)
        if os.name == "nt":
            import msvcrt
            if not self._lock_file.read(1):
                self._lock_file.write(b"0")
                self._lock_file.flush()
            self._lock_file.seek(0)
            msvcrt.locking(self._lock_file.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(self._lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)

    def _release_lock(self) -> None:
        if self._lock_file.closed:
            return
        self._lock_file.seek(0)
        if os.name == "nt":
            import msvcrt
            msvcrt.locking(self._lock_file.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl
            fcntl.flock(self._lock_file.fileno(), fcntl.LOCK_UN)
        self._lock_file.close()

    def handle(self, value: Any) -> dict[str, Any]:
        with self._mutex:
            return self._handle(value)

    def _handle(self, value: Any) -> dict[str, Any]:
        request_id = value.get("requestId") if type(value) is dict else None
        request_id = request_id if type(request_id) is str and len(request_id) <= 128 else None
        try:
            req = validate_request(value)
        except RequestError as exc:
            return error_reply(request_id, exc.code)
        if self._closed:
            return error_reply(request_id, "SERVICE_CLOSED")
        if req.method in {"workbench.start", "workbench.startDiscovery", "workbench.startVerification"}:
            try:
                if state_root_overlaps_workspace(self.root, req.payload["workspacePath"]):
                    return error_reply(req.request_id, "STATE_ROOT_OVERLAPS_WORKSPACE")
            except (OSError, RuntimeError, ValueError):
                return error_reply(req.request_id, "WORKSPACE_PATH_INVALID")
        settings_method = req.method in _SETTINGS_METHODS
        if settings_method and self.settings_store is None:
            return error_reply(req.request_id, "SETTINGS_UNAVAILABLE")
        # Imported after normal module initialization to avoid backend cycles.
        if settings_method:
            from .native_settings import SettingsError
        if req.method == "app.shutdown":
            self.shutdown_requested = True
            try:
                if self.backend is not None:self.backend.close()
            except Exception:
                return error_reply(req.request_id,"SHUTDOWN_OUTCOME_UNKNOWN")
            return {"requestId": req.request_id, "ok": True, "result": {"accepted": True,"closed":True}}
        if req.method in {"workbench.stageImages", "workbench.releaseImages"}:
            try:
                result = self.backend.handle(req) if self.backend is not None else self._unconfigured(req)
                return {"requestId": req.request_id, "ok": True, "result": result}
            except ServiceError as exc:
                return error_reply(req.request_id, exc.code)
            except Exception:
                return error_reply(req.request_id, "IMAGE_STAGING_UNAVAILABLE")
        offline_preflight = req.method == "settings.preflight" and req.payload["live"] is False
        mutation = req.method not in READ_METHODS and not offline_preflight
        if mutation:
            previous = self.db.execute("SELECT digest,state,response,request_json FROM requests WHERE id=?", (req.request_id,)).fetchone()
            identity = req.payload
            attachment_facts = None
            if "imageAttachmentsV1" in req.payload:
                prior = json.loads(previous[3]).get("attachments") if previous and previous[3] else None
                try:
                    attachment_facts = self.backend.attachment_receipt_metadata(req, prior)
                except ServiceError as exc:
                    return error_reply(req.request_id, "REQUEST_CONFLICT" if previous else exc.code)
                except AttributeError:
                    return error_reply(req.request_id, "IMAGE_STAGING_UNAVAILABLE")
                identity = dict(req.payload, imageAttachmentsV1=[
                    (row["sha256"], row["mimeType"]) for row in attachment_facts])
            encoded = json.dumps({"method": req.method, "payload": identity}, sort_keys=True, ensure_ascii=False).encode("utf-8")
            digest = hashlib.sha256(encoded).hexdigest()
            if previous:
                if previous[0] != digest:
                    return error_reply(req.request_id, "REQUEST_CONFLICT")
                pending_retry = False
                if previous[1] == "APPROVAL_PENDING":
                    # The requestId stayed fenced by the digest check above; its intent is
                    # waiting on a human approval, so the same request re-enters (and only
                    # the same request -- a different method or payload already conflicted).
                    with self.db:
                        self.db.execute("DELETE FROM requests WHERE id=?", (req.request_id,))
                    pending_retry = True
                elif previous[1] != "SETTLED" and req.method == "settings.save":
                    try:
                        recorded = json.loads(previous[3])
                        assignment = recorded["settingsAssignment"]
                        result = self.settings_store.reconcile(assignment["expectedRevision"], assignment["desiredRevision"])
                        return {"requestId": req.request_id, "ok": True, "result": result}
                    except SettingsError as exc:
                        return error_reply(req.request_id, exc.code)
                    except Exception:
                        return error_reply(req.request_id, "OUTCOME_UNKNOWN")
                elif previous[1] == "PENDING" and req.method in _AUTONOMY_RECEIPT_METHODS:
                    # The exact request was already admitted to the ledger. Only read a
                    # proven committed backend receipt; never repeat its mutation.
                    read_receipt = getattr(self.backend, "read_autonomy_command_receipt", None)
                    try:
                        result = read_receipt(req) if callable(read_receipt) else None
                        if type(result) is dict:
                            reply = {"requestId": req.request_id, "ok": True, "result": result}
                            with self.db:
                                self.db.execute("UPDATE requests SET state='SETTLED', response=? WHERE id=?",
                                                (json.dumps(reply, ensure_ascii=False), req.request_id))
                            return reply
                    except Exception:
                        return error_reply(req.request_id, "OUTCOME_UNKNOWN")
                if not pending_retry:
                    return json.loads(previous[2]) if previous[1] == "SETTLED" else error_reply(req.request_id, "OUTCOME_UNKNOWN")
            recorded = value
            if attachment_facts is not None:
                recorded = dict(value, payload={k: v for k, v in req.payload.items() if k != "imageAttachmentsV1"},
                                attachments=attachment_facts)
            if req.method == "settings.save":
                try:
                    assignment = self.settings_store.prepare_save(req.payload["intent"], req.payload["expectedRevision"], req.payload["confirmedScopeDigest"])
                except SettingsError as exc:
                    return error_reply(req.request_id, exc.code)
                recorded = dict(value, settingsAssignment=assignment)
            with self.db:
                self.db.execute("INSERT INTO requests(id,digest,state,request_json) VALUES(?,?,'PENDING',?)",
                                (req.request_id, digest, json.dumps(recorded, ensure_ascii=False, sort_keys=True)))
        try:
            if settings_method:
                try:
                    if req.method == "settings.context":
                        result = self.settings_store.context()
                    elif req.method == "settings.read":
                        result = self.settings_store.read()
                    elif req.method == "settings.validate":
                        result = self.settings_store.validate(req.payload["intent"])
                    elif req.method == "settings.providerOptions":
                        result = self.settings_store.provider_options()
                    elif req.method == "settings.preflight":
                        result = self.settings_store.preflight(
                            live=req.payload["live"], expected_revision=req.payload.get("expectedRevision"),
                            idle=self._preflight_idle,
                        )
                    else:
                        result = self.settings_store.save(req.payload["intent"], req.payload["expectedRevision"], req.payload["confirmedScopeDigest"])
                except SettingsError as exc:
                    raise ServiceError(exc.code) from None
            else:
                result = self.backend.handle(req) if self.backend is not None else self._unconfigured(req)
                project_extensions = getattr(self.backend, "extension_ecosystem", None)
                if req.method == "workbench.snapshot" and self.settings_store is not None and callable(project_extensions):
                    settings = self.settings_store.read()
                    result["extensionEcosystem"] = project_extensions(
                        revision=settings["effectiveRevision"], pending=settings["restartRequired"],
                    )
            if req.method in {"settings.read", "workbench.snapshot", "workbench.taskStatus"}:
                from .contracts import advisory_state_view

                settings = result if req.method == "settings.read" else (
                    self.settings_store.read() if self.settings_store is not None else {})
                revisions = dict(effective_revision=settings.get("effectiveRevision"),
                                 pending_revision=settings.get("currentRevision") if settings.get("restartRequired") else None)
                project = getattr(self.backend, "advisory_state", None)
                if callable(project):
                    if req.method == "workbench.snapshot":
                        selected = result.get("activeSessionId") or ""
                    else:
                        selected = req.payload.get("sessionId", "")
                    result["advisoryState"] = project(selected, **revisions)
                else:
                    result["advisoryState"] = advisory_state_view(**revisions)
            reply = {"requestId": req.request_id, "ok": True, "result": result}
        except ServiceError as exc:
            reply = error_reply(req.request_id, exc.code)
        except Exception:
            # The operation may already have taken effect. Preserve PENDING; do not retry.
            return error_reply(req.request_id, "OUTCOME_UNKNOWN" if mutation else "BACKEND_UNAVAILABLE")
        if mutation:
            result = reply.get("result") if isinstance(reply, dict) else None
            if isinstance(result, dict) and result.get("errorCode") == "APPROVAL_REQUIRED":
                # A Core-minted approval request is an INTERMEDIATE state of one intent, not a
                # settled result. Caching it would make the documented retry (the same
                # requestId after the user approves) replay the pre-approval body forever, so
                # the pending row is dropped and the retry re-enters. The invocation binding
                # (task/run/requestId) and Core's own prepared-intent binding still fence it.
                with self.db:
                    self.db.execute("UPDATE requests SET state='APPROVAL_PENDING', response=? WHERE id=?",
                                    (json.dumps(reply, ensure_ascii=False), req.request_id))
                return reply
            stored_reply = reply
            if req.method == "workbench.fileAction":
                # A durable command receipt is never a reusable body capability.
                # Only the initiating live response receives the authorized text.
                stored_reply = deepcopy(reply)
                stored_reply.get("result", {}).get("fileRead", {}).pop("content", None)
            if req.method in {"workbench.captureReview", "workbench.presentReview"}:
                stored_reply = deepcopy(reply)
                captured = stored_reply.get("result", {})
                for document in captured.get("documents", []): document.pop("content", None)
                captured.update(presentation=None, reviewRef=None, canAcceptModelResponse=False, canAcceptFileVersion=False)
                if captured.get("state") == "VERIFIED":
                    captured.update(state="REFUSED", reasonCode="REVIEW_CAPTURE_REVALIDATION_REQUIRED",
                        fileBindingStatus="REVALIDATION_REQUIRED", registeredBodiesStatus="REVALIDATION_REQUIRED")
            with self.db:
                self.db.execute("UPDATE requests SET state='SETTLED', response=? WHERE id=?", (json.dumps(stored_reply, ensure_ascii=False), req.request_id))
        return reply

    def _preflight_idle(self):
        # Called under the service mutex after the committed revision is pinned.
        # CLI and Electron task admissions share that same mutex.
        if self.backend is None:
            return True
        idle = getattr(self.backend, "ensure_preflight_idle", None)
        return callable(idle) and idle() is True

    def _unconfigured(self, req: DesktopRequest) -> Any:
        profile_failure = getattr(self.settings_store, "profile_startup_failure", None)
        if (req.method in {"workbench.start", "workbench.startDiscovery", "workbench.startVerification"}
                and profile_failure in {"PERMISSION_PROFILE_MISSING", "PERMISSION_PROFILE_UNREADABLE"}):
            raise ServiceError(profile_failure)
        if req.method == "workbench.snapshot":
            return empty_snapshot("模型服务尚未配置。")
        if req.method == "settings.providers":
            return {"available": True, "items": [], "reason": None}
        if req.method == "settings.capabilities":
            return {"available": True, "items": [{"id": "execution", "name": "任务执行", "available": False, "reason": "PROVIDER_UNAVAILABLE"}]}
        if req.method == "workbench.timeline":
            return {"rows": [], "cursor": req.payload.get("cursor", 0), "nextCursor": None, "hasMore": False}
        if req.method in {"workbench.files","workbench.changes"}:
            result={"available":False,"reason":"NO_SESSION","items":[]}
            if req.method=="workbench.files":result["truncated"]=False
            return result
        if req.method=="workbench.rollbackPreview":
            return {"available":False,"reason":"NO_SESSION","paths":[],"conflicts":[],"state":"UNAVAILABLE"}
        raise ServiceError("PROVIDER_UNAVAILABLE" if req.method == "workbench.start" else "NO_SESSION")

    def close(self) -> None:
        with self._mutex:
            if self._closed:
                return
            try:
                if self.backend is not None:
                    self.backend.close()
            finally:
                self.db.close()
                self._release_lock()
                self._closed = True

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()
