"""Host inspector commands use the ordinary Broker and Core lifecycle."""
from __future__ import annotations

import hashlib
import json
import os
from dataclasses import replace, asdict
from pathlib import Path
import time

from ..abi import ABIRefusal, RuntimeEventKind, SettleEffectRequest
from .action import ActionAttempt, ActionProposal
from .log import Actor, core_settlement_ref
from .native_paths import NativeFileCapture, NativeReadFileAdapter, NativeTreeAdapter, NativeWriteAdapter, verified_read
from .raw_artifacts import TypedRawArtifactStorage
from .real_core_client_v05 import ReadResult
from .tool_args import ToolCallArgs
from .tool_wiring import core_action_for


PREVIEW_ARTIFACT_PREFIX = "preview-file:"
REVIEW_ARTIFACT_PREFIX = "review-file:"


def native_file_identity(state):
    return dict(device=str(state.st_dev), fileId=str(state.st_ino),
                size=state.st_size, mtimeNs=state.st_mtime_ns)


class WorkbenchRefused(ValueError):
    def __init__(self, code):
        self.code=code
        super().__init__(code)


class NativeWorkbenchDispatcher:
    MAX_CHECKPOINT_BYTES=16 << 20

    def __init__(self, session):
        session._require_owner_thread()
        if getattr(session.core,"protocol",None)!="ZR-ABI/0.5":
            raise WorkbenchRefused("NATIVE_INSPECTOR_UNAVAILABLE")
        self.session=session
        self.root=Path(session.run_home)/"native-workbench"
        self.root.mkdir(parents=True,exist_ok=True)
        self.raw=TypedRawArtifactStorage(root=Path(session.run_home)/"artifacts"/"raw")

    def _path(self, request_id):
        if type(request_id) is not str or not 1<=len(request_id)<=128:
            raise WorkbenchRefused("WORKBENCH_REQUEST_INVALID")
        return self.root/(hashlib.sha256(request_id.encode()).hexdigest()+".json")

    def _binding(self):
        core=self.session.core
        return dict(run_id=self.session.run_id,revision=core.authority_revision,
                    owner_epoch=core.owner_epoch,generation=core.engine_generation)

    def delivery_view(self):
        """Join the committed producer records; a saved display cache grants nothing."""
        session = self.session
        session._require_owner_thread()
        journal = session.edit_journal
        if journal is None:
            return dict(changes=[], bindings={}, coverage="UNAVAILABLE", reasonCodes=["EDIT_JOURNAL_UNAVAILABLE"])
        session.core.verify_owner()
        log = session.log
        log.verify_chain()
        view = journal.delivery_view()
        if view.get("available") is not True:
            raise WorkbenchRefused(view.get("reason") or "FILE_SOURCE_UNAVAILABLE")
        if (view.get("taskId") != session.core.task_id or view.get("runId") != session.run_id
                or (view.get("workspace") != str(session.workspace) and not
                    (view.get("workspace") is None and not view.get("items") and view.get("journalSource") is None))):
            raise WorkbenchRefused("FILE_SOURCE_IDENTITY_MISMATCH")
        started, settled, effects = {}, {}, []
        for linked in getattr(log, "committed_entries", ()):
            entry = linked.entry; attempt = entry.attempt
            if attempt is None: continue
            if attempt.phase == "STARTED": started[attempt.invocation_id] = (attempt, entry.authority_epoch)
            if attempt.core_settlement is not None:
                settled[attempt.invocation_id] = (attempt, entry, linked.chain_digest)
                effects.append(attempt.core_settlement)
        changes, bindings, covered = [], {}, set()
        policy = session._current_native_path_policy()
        for row in view.get("items", []):
            path = row["path"]
            # The path originates in journal's guarded write target, never in model prose.
            relative = policy._candidate(path).relative_to(policy.workspace_root).as_posix()
            ids = row.get("invocationIds", [])
            trusted = bool(row.get("lineageComplete") and row.get("confirmed") and ids
                and row.get("pendingInvocationId") is None)
            refs = []
            for identifier in ids:
                quote = settled.get(identifier); begin = started.get(identifier)
                if quote is None or begin is None:
                    trusted = False; continue
                attempt, entry, digest = quote; source = attempt.core_settlement
                initial, epoch = begin
                if not (source.origin == "TASK_EXECUTION" and source.tool_id == "apply_patch"
                    and source.core_action == "apply_patch" and source.effect_class == "RECONCILABLE_WRITE"
                    and source.invocation_id == identifier == source.core_invocation_id
                    and initial.tool_id == attempt.tool_id and initial.args_digest == attempt.args_digest
                    and initial.effect_class == attempt.effect_class and epoch == entry.authority_epoch == source.core_epoch
                    and source.core_settlement_state == "SETTLED" and source.core_outcome == "applied"
                    and source.observation_known and source.observation_outcome == "SUCCEEDED"
                    and source.usage_outcome_certainty == "known" and source.usage_reservation_id
                    and relative in source.affected_paths):
                    trusted = False; continue
                refs.append("runtime-source-" + digest)
            known_absence = type(row.get("beforeExists")) is bool and type(row.get("afterExists")) is bool
            trusted = trusted and known_absence and len(refs) == len(ids)
            if trusted:
                covered.update(ids)
                before, after = row["beforeExists"], row["afterExists"]
                operation = ("CREATE" if not before and after else "DELETE" if before and not after
                    else "UNCHANGED" if row["beforeSha"] == row["afterSha"] else "MODIFY")
            else: operation = "UNKNOWN"
            current = row.get("currentObservation", "UNAVAILABLE")
            reasons = [] if trusted else ["FILE_SOURCE_CHAIN_INCOMPLETE"]
            if row.get("reason"): reasons.append(row["reason"])
            try:
                policy.check(relative)
                can_read = True
            except Exception as exc:
                can_read = False; reasons.append(getattr(exc, "code", "READ_SCOPE_UNAVAILABLE"))
            if view.get("workspaceIdentityMatches") is not True:
                current = "UNAVAILABLE"; reasons.append("WORKSPACE_IDENTITY_CHANGED")
            preview = bool(trusted and row["afterExists"] and current == "MATCHES_SETTLED" and can_read)
            change_id = "file-change-" + hashlib.sha256((session.run_id+"\0"+relative).encode()).hexdigest()
            changes.append(dict(changeId=change_id, granularity="NET_PATH_CHANGE", displayName=Path(relative).name,
                relativePath=relative, displayPath=str(policy.workspace_root / relative), operation=operation,
                state="UNKNOWN" if not trusted else "CONFLICT" if current in {"CHANGED", "MISSING"} else "UNCHANGED" if operation == "UNCHANGED" else "APPLIED",
                settlement="SETTLED_KNOWN" if trusted else "UNAVAILABLE",
                beforeSha256=row.get("beforeSha"), afterSha256=row.get("afterSha"), currentSha256=row.get("currentSha"),
                currentObservation=current if current in {"MATCHES_SETTLED", "CHANGED", "MISSING", "UNAVAILABLE"} else "UNAVAILABLE",
                invocationIds=ids, settlementRefs=refs if trusted else [],
                sourceRefs=(["journal-source-" + view["journalSource"]] if view.get("journalSource") else []) + refs,
                fileRef=None, folderRef=None, capabilities=dict(preview=preview, reveal=False, openInViewer=False),
                reasonCodes=list(dict.fromkeys(reasons + ["REVEAL_REQUIRES_OS_QUALIFICATION", "OPEN_MODE_UNSUPPORTED"]))))
            if preview:
                bindings[change_id] = dict(taskId=session.core.task_id, runId=session.run_id, nativeBinding=self._binding(),
                    workspace=str(policy.workspace_root), workspaceIdentity=view.get("workspaceIdentity"),
                    path=relative, sha256=row["afterSha"], fileIdentity=row.get("settledFileIdentity"),
                    journalSource=view.get("journalSource"), invocationIds=ids, sourceRefs=refs,
                    readScopes=list(policy.read_scopes), privatePaths=list(policy.host_private_paths))
        uncovered = (any(s.effect_class not in {"PURE_READ", "IDEMPOTENT_READ"} and s.invocation_id not in covered for s in effects)
            or any(a.effect_class not in {"PURE_READ", "IDEMPOTENT_READ"} and identifier not in covered
                for identifier, (a, _) in started.items()))
        return dict(changes=changes, bindings=bindings,
            coverage="PARTIAL" if uncovered else "JOURNAL_TRACKED_PATHS" if changes else "UNAVAILABLE",
            reasonCodes=["FILE_EFFECT_COVERAGE_INCOMPLETE"] if uncovered else [])

    def _preview_guard(self, binding):
        if binding.get("nativeBinding") != self._binding(): raise WorkbenchRefused("FILE_REF_STALE")
        view = self.delivery_view()
        if not any(value == binding for value in view["bindings"].values()):
            policy = self.session._current_native_path_policy()
            # Preserve a concrete current denial instead of presenting it as a byte conflict.
            policy.check(binding["path"])
            raise WorkbenchRefused("FILE_REF_STALE")

    def preview(self, request_id, binding):
        """One current, owner-guarded text read. Never an OS open or a write retry."""
        try:
            self._preview_guard(binding)
            state = self.run(request_id, "preview", {"path": binding["path"], "binding": binding})
            row = (state.get("rows") or [{}])[0]
            if state["state"] != "READABLE":
                reason = state.get("reason") or "FILE_PREVIEW_UNAVAILABLE"
                status = row.get("previewStatus", "UNAVAILABLE")
                return dict(state="REFUSED" if status in {"STALE", "DENIED", "BINARY"} else "UNKNOWN",
                    reasonCode=reason, fileRead=dict(previewStatus=status, state="UNAVAILABLE"))
            self._preview_guard(binding)
            page = self.raw.read_page(row["artifact_id"], limit=65536)
            import base64
            raw = base64.b64decode(page.content_base64, validate=True)
            if page.more or page.partial or hashlib.sha256(raw).hexdigest() != binding["sha256"]:
                raise WorkbenchRefused("FILE_REF_STALE")
            self._preview_guard(binding)
            return dict(state="READABLE", reasonCode=None, fileRead=dict(state="READABLE", previewStatus="COMPLETE",
                artifactId=row["artifact_id"], content=raw.decode("utf-8", errors="strict"),
                sha256=binding["sha256"], sizeBytes=len(raw), complete=True))
        except Exception as exc:
            code = getattr(exc, "code", "FILE_PREVIEW_UNAVAILABLE")
            denied = code in {"READ_SCOPE", "SENSITIVE_PATH", "PRIVATE_HOST_PATH", "REPARSE_PATH", "HARDLINK_PATH", "CORE_SCOPE_UNAVAILABLE"}
            return dict(state="REFUSED", reasonCode=code,
                fileRead=dict(state="UNAVAILABLE", previewStatus="DENIED" if denied else "STALE" if code == "FILE_REF_STALE" else "UNAVAILABLE"))

    def _persist(self, state):
        data=json.dumps(state,ensure_ascii=False,allow_nan=False,sort_keys=True).encode("utf-8")
        if len(data)>self.MAX_CHECKPOINT_BYTES:raise WorkbenchRefused("WORKBENCH_CHECKPOINT_LIMIT")
        target=self._path(state["request_id"]);temporary=target.with_suffix(".tmp")
        with temporary.open("wb") as stream:
            stream.write(data);stream.flush();os.fsync(stream.fileno())
        temporary.replace(target)

    def _prepare(self, request_id, kind, payload):
        path=self._path(request_id)
        if path.exists():
            if path.stat().st_size>self.MAX_CHECKPOINT_BYTES:raise WorkbenchRefused("WORKBENCH_CHECKPOINT_LIMIT")
            state=json.loads(path.read_bytes())
            if state["binding"]!=self._binding() or state["kind"]!=kind or state["payload"]!=payload:
                raise WorkbenchRefused("WORKBENCH_BINDING_STALE")
            return state
        state=dict(request_id=request_id,kind=kind,payload=payload,binding=self._binding(),state="PREPARED",rows=[])
        operations=[]
        if kind=="catalogue":
            policy=self.session._current_native_path_policy()
            scopes=tuple(dict.fromkeys(policy.read_scopes))
            if not scopes or len(scopes)>128:raise WorkbenchRefused("FINITE_READ_SCOPE_REQUIRED")
            operations=[("list_tree",dict(path=scope,depth=4),None) for scope in scopes]
        elif kind in {"read", "preview"}:operations=[("read_file",dict(path=payload["path"]),None)]
        elif kind=="rollback":
            journal=self.session.edit_journal
            if journal is None:raise WorkbenchRefused("EDIT_JOURNAL_UNAVAILABLE")
            for path,before,expected in journal.rollback_operations(payload["planId"],payload["digest"]):
                if before is None:args=dict(op="delete",path=path)
                else:
                    try:content=before.decode("utf-8",errors="strict")
                    except UnicodeError:raise WorkbenchRefused("RESTORE_PREIMAGE_NOT_UTF8") from None
                    args=dict(op="create" if expected is None else "replace",path=path,content=content)
                operations.append(("apply_patch",args,expected))
            if not operations:raise WorkbenchRefused("ROLLBACK_PLAN_EMPTY")
        else:raise WorkbenchRefused("WORKBENCH_OPERATION_UNKNOWN")
        for index,(tool,args,expected) in enumerate(operations):
            identifier="inspector-"+hashlib.sha256((self.session.run_id+"\0"+request_id+"\0"+str(index)).encode()).hexdigest()
            state["rows"].append(dict(tool=tool,args=args,expected_sha=expected,
                                      invocation_id=identifier,state="PREPARED"))
        self._persist(state)
        return state

    def _matches_preimage(self, row):
        policy=self.session._current_native_path_policy()
        path=policy.check(row["args"]["path"],write=True)
        if not path.exists():current=None
        else:
            with verified_read(path,lambda value:policy.check(value.as_posix(),write=True)) as stream:
                raw=stream.read(policy.max_file_bytes+1)
            if len(raw)>policy.max_file_bytes:return False
            current=hashlib.sha256(raw).hexdigest()
        return current==row["expected_sha"]

    def _settle(self, dispatch, identifier, row=None):
        session=self.session;core=session.core
        if dispatch.refused_before_start:return False,False
        observation=dispatch.observation
        if observation is None:
            session.broker.settle_budget_usage(dispatch,invocation_id=identifier)
            return False,False
        attempt=dispatch.attempt
        # Same translated name the authorize step used: Core's binding digest is computed over
        # the tool name, so a settlement naming the model-facing id after an authorization
        # under the Core action is refused SETTLEMENT_CONFLICT.
        core_action=core_action_for(attempt.proposal.tool_id)
        request=SettleEffectRequest(invocation_id=identifier,tool=core_action,
            effect_class=attempt.effect_class.value,args_digest=attempt.proposal.args_digest,
            binding_digest=attempt.authorized_identity.body_digest(),
            outcome=observation.verdict.value if dispatch.known else "OUTCOME_UNKNOWN",
            affected_paths=observation.affected_paths)
        kwargs={}
        if request.effect_class=="PURE_READ" and dispatch.read_result is not None:
            kwargs["read_result"]=ReadResult.model_validate(dispatch.read_result)
        fact=core.settle_effect(request,authority_epoch=session.authority_epoch,**kwargs)
        usage=session.broker.settle_budget_usage(dispatch,invocation_id=identifier)
        source = core_settlement_ref(dispatch, invocation_id=identifier,
            core_action=core_action, answer=fact, usage=usage, origin="INSPECTOR",
            epoch=session.authority_epoch)
        session.log.append(actor=Actor.RUNTIME, kind=RuntimeEventKind.SETTLEMENT_RECORDED,
            authority_epoch=session.authority_epoch, wall_time=time.time(),
            detail="INSPECTOR_CORE_SETTLEMENT", attempt=source)
        if row is not None:
            row["core_settlement"] = source.core_settlement.to_payload()
        known=(not isinstance(fact,ABIRefusal) and fact.settlement_state=="SETTLED"
                and fact.outcome in {"applied","not_applied"} and usage is not None
                and usage.outcome_certainty=="known")
        return known,bool(known and usage.overrun)

    def run(self, request_id, kind, payload, *, private_capture=False):
        if private_capture and kind != "read": raise WorkbenchRefused("PRIVATE_CAPTURE_KIND_INVALID")
        state=self._prepare(request_id,kind,payload)
        if state["state"] in {"APPLIED","READABLE","REFUSED","UNKNOWN","PARTIAL"}:return state
        session=self.session;core=session.core
        for row in state["rows"]:
            if row["state"]=="SETTLED":continue
            if row["state"] not in {"PREPARED","WAITING_FOR_APPROVAL"}:
                state.update(state="UNKNOWN",reason="AMBIGUOUS_WORKBENCH_DISPATCH")
                self._persist(state);return state
            try:
                core.verify_owner()
                if kind == "preview": self._preview_guard(payload["binding"])
                if kind=="rollback" and not self._matches_preimage(row):
                    raise WorkbenchRefused("ROLLBACK_PREIMAGE_CHANGED")
                call=ToolCallArgs(args=row["args"])
                proposal=ActionProposal(tool_id=row["tool"],args_digest=call.digest,call=call)
                identifier=row["invocation_id"]
                if kind=="rollback":
                    reservation=core.prepare_tool_budget(identifier,bounds=session.tool_call_bounds,actual_args=row["args"])
                    effect=session.registry.get(row["tool"]).effect_class
                    attempt=ActionAttempt(proposal=proposal,effect_class=effect,attempt_id=identifier)
                    core.host_prepare_invocation(idempotency_key="restore:"+identifier,
                        reservation_id=reservation.reservation_id,invocation_id=identifier,action=row["tool"],
                        actual_args=row["args"],args_digest=call.digest,binding_digest=attempt.identity.body_digest(),
                        effect_class=effect.value,require_exact_approval=True)
                row["state"]="DISPATCHING";self._persist(state)
                adapter=session.broker.adapters[row["tool"]]
                old_journal=getattr(adapter,"journal",None)
                old_guard=getattr(adapter,"preimage_check",None)
                try:
                    if kind=="rollback":
                        if not isinstance(adapter,NativeWriteAdapter):raise WorkbenchRefused("NATIVE_RESTORE_ADAPTER_REQUIRED")
                        adapter.journal=None
                        adapter.preimage_check=lambda:self._matches_preimage(row)
                    dispatch=session.broker.dispatch(proposal=proposal,attempt_id=identifier,invocation_id=identifier,
                        authority_epoch=session.authority_epoch,log=session.log,wall_time=time.monotonic())
                finally:
                    if kind=="rollback":adapter.journal=old_journal;adapter.preimage_check=old_guard
                if dispatch.refused_before_start:
                    approval=core.pending_approval_for(identifier)
                    waiting=approval is not None and approval.status in {"PENDING","ALLOWED"}
                    row["state"]=state["state"]="WAITING_FOR_APPROVAL" if waiting else "REFUSED"
                    state["reason"]="APPROVAL_REQUIRED" if waiting else "CORE_DISPATCH_REFUSED"
                    self._persist(state);return state
                known,overrun=self._settle(dispatch,identifier,row)
                if kind == "preview":
                    capture = getattr(adapter, "last_capture", None)
                    binding = payload["binding"]
                    self._preview_guard(binding)
                    status = ("UNAVAILABLE" if not isinstance(capture, NativeFileCapture) else
                        "TRUNCATED" if not capture.capture_complete else
                        "STALE" if hashlib.sha256(capture.data).hexdigest() != binding["sha256"]
                            or getattr(adapter, "last_file_identity", None) != binding["fileIdentity"] else
                        "BINARY" if b"\0" in capture.data else "COMPLETE")
                    if status == "COMPLETE":
                        try: capture.data.decode("utf-8", errors="strict")
                        except UnicodeError: status = "BINARY"
                    if status != "COMPLETE":
                        row["previewStatus"] = status
                        state.update(state="REFUSED", reason="FILE_PREVIEW_" + status)
                        self._persist(state); return state
                if (kind=="catalogue" and not known and dispatch.known and dispatch.observation is not None
                        and dispatch.observation.verdict.value=="SUCCEEDED" and isinstance(adapter,NativeTreeAdapter)
                        and (dispatch.read_result or {}).get("capture_complete") is False):
                    document=json.loads(dispatch.observation.payload)
                    entries=document.get("entries")
                    if document.get("partial") is not True or type(entries) is not list or len(entries)>2048:
                        raise WorkbenchRefused("CATALOGUE_PARTIAL_RECORD_INVALID")
                    policy=session._current_native_path_policy()
                    for path in entries:
                        if type(path) is not str:raise WorkbenchRefused("CATALOGUE_PARTIAL_RECORD_INVALID")
                        policy.check(path.rstrip("/"),navigate=path.endswith("/"))
                    row.update(entries=entries,partial=True,state="OBSERVED_PARTIAL")
                    # This is a readable prefix. Core's incomplete effect/usage stays
                    # UNKNOWN; no subsequent scope or goal is declared complete.
                    state.update(state="PARTIAL",reason="PARTIAL_WORKSPACE_LIST")
                    self._persist(state);return state
                if not known or not dispatch.known or dispatch.observation is None or dispatch.observation.verdict.value!="SUCCEEDED":
                    row["state"]=state["state"]="UNKNOWN";state["reason"]="CORE_EFFECT_NOT_KNOWN"
                    self._persist(state);return state
                if kind in {"read", "preview"}:
                    capture=getattr(adapter,"last_capture",None)
                    if not isinstance(adapter,NativeReadFileAdapter) or not isinstance(capture,NativeFileCapture) or capture.attempt_id!=identifier or not capture.capture_complete:
                        raise WorkbenchRefused("FILE_CAPTURE_UNAVAILABLE")
                    prefix = REVIEW_ARTIFACT_PREFIX if private_capture else PREVIEW_ARTIFACT_PREFIX if kind == "preview" else ""
                    pointer=self.raw.save(artifact_id=prefix+identifier+":file",stream="stdout",data=capture.data,capture_complete=True)
                    if pointer is None:raise WorkbenchRefused("FILE_ARTIFACT_SAVE_FAILED")
                    row["artifact_id"]=pointer.artifact_id
                elif kind=="catalogue":
                    document=json.loads(dispatch.observation.payload)
                    row["entries"]=document["entries"]
                    row["partial"]=bool(document["partial"])
                elif kind=="rollback":session.edit_journal.mark_restored(row["args"]["path"])
                row["state"]="SETTLED";self._persist(state)
                if overrun:
                    finished=all(item["state"]=="SETTLED" for item in state["rows"])
                    state["state"]=("READABLE" if kind in {"read", "preview"} else "APPLIED") if finished else "PARTIAL"
                    state["reason"]="MEASURED_BUDGET_OVERRUN"
                    self._persist(state);return state
            except Exception as exc:
                if kind == "preview":
                    code = getattr(exc, "code", "FILE_PREVIEW_UNAVAILABLE")
                    row["previewStatus"] = "STALE" if code == "FILE_REF_STALE" else "DENIED" if code in {"READ_SCOPE", "REPARSE_PATH", "HARDLINK_PATH", "SENSITIVE_PATH", "PRIVATE_HOST_PATH"} else "UNAVAILABLE"
                state["state"]="UNKNOWN" if row["state"]=="DISPATCHING" else "REFUSED"
                state["reason"]=getattr(exc,"code","WORKBENCH_OPERATION_UNAVAILABLE")
                self._persist(state);return state
        state["state"]="READABLE" if kind in {"read", "preview"} else "APPLIED"
        state["reason"]=None;self._persist(state)
        return state

    def catalogue_view(self, state):
        if state["state"] not in {"APPLIED","PARTIAL"}:
            return dict(available=False,reason=state.get("reason") or state["state"],items=[],truncated=False)
        paths=[];truncated=state["state"]=="PARTIAL"
        for row in state["rows"]:
            truncated|=row.get("partial",False)
            paths.extend(path for path in row.get("entries",[]) if not path.endswith("/"))
        paths=list(dict.fromkeys(paths));truncated|=len(paths)>2048
        return dict(available=True,reason="PARTIAL_WORKSPACE_LIST" if truncated else None,
                    items=[dict(path=path,readable=True,source="workspace") for path in paths[:2048]],truncated=truncated)
