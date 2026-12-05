"""Native read-only delegation and staged coding cohorts."""
from dataclasses import dataclass
from concurrent.futures import Future
from datetime import datetime, timedelta, timezone
import json,time,hashlib,threading
import math
import os
import re
import stat
import tempfile
from pathlib import Path
from queue import Empty, Queue
from .real_core_client_v05 import ResourceBounds
from .tools import ToolOutcome,ToolRegistry
from .tool_args import args_digest_of
from .delegation import DelegationScope
from .tool_catalog import build_catalog
from .tool_contracts import ToolManifest
from .context import ContextBudget
from .scheduler import SchedulerConfig
from .durability import DurableExecutionLog, safe_run_component
from .log import Actor,RuntimeEventKind
from .broker import Broker,ActionAuthorizer
from .budgeted_model import BudgetedTransport
from .loop import RuntimeLoop,RunOutcome
from .native_paths import NativePathRefused, reject_reparse_segments, sensitive_path, verified_read
from .parallel_scope import scopes_conflict

# The frozen contract: ONE level, at most THREE children per parent task.
# Core fixes the level (durable_authority.py DEPTH_EXCEEDED, depth != 1 is refused) but has NO
# cap on how many children a parent may open -- allocate_child bounds only the SUM of the slices
# against parent capacity. So the count is enforced here, and it is counted against the durable
# child log directory rather than an in-memory counter: a restarted session, a retried request or
# a second adapter instance must not be able to re-earn an allowance it already spent.
MAX_CHILDREN_PER_TASK=3

#: The **whole** child tool surface, as a closed set, once. A child may be granted
#: `read_file`; the Foundation round the user approved (2026-10-20) additionally allows the two
#: local retrieval tools `grep` and `list_dir`. Nothing else is expressible: this tuple is the
#: ceiling and every grant is an ordered subsequence of it.
#:
#: Why a ceiling rather than an open list. A child's tools are chosen by the **trusted Host /
#: Runtime** (`native_config.NativeChildCapabilityConfig.allowed_tools` -> `NativeChildConfig`),
#: never by the child model, a brief or a sub-task: `invoke()` reads `config.allowed_tool_ids`
#: only, and the child never receives the parent's catalogue. Bounding the *names* here means a
#: host document that typed a write or a command id fails at construction instead of relying on a
#: later layer to notice.
#:
#: Each id must be a `PURE_READ` descriptor in the trusted catalogue; the pair check in
#: `allowed_tool_scope()` is what keeps "read-only child" an effect-class fact rather than a
#: naming convention.
CHILD_TOOL_UNIVERSE:tuple[str,...]=("read_file","grep","list_dir")

#: The default **new-admission** grant. Kept at the single tool the frozen contract pinned so a
#: Host that says nothing gets no more than before -- widening is an explicit Host decision, and an
#: existing child record or a resumed task keeps the tools it was admitted with (see
#: `NativeChildConfig` docstring: the config is host state, the child log is not re-pointed).
DEFAULT_CHILD_TOOL_IDS:tuple[str,...]=("read_file",)


def allowed_tool_scope(tool_ids) -> tuple[str,...]:
    """Validate and normalise a child tool grant against :data:`CHILD_TOOL_UNIVERSE`.

    Returns an ordered, duplicate-free tuple in declaration order. Refuses, by raising
    `ValueError`, anything that is not a list/tuple of distinct strings drawn from the universe.
    Order is normalised rather than preserved so two hosts that name the same set produce the same
    `DelegationScope.digest()` and therefore the same child identity.
    """
    if type(tool_ids) not in (tuple,list):raise ValueError("explicit child tool ids required")
    if not tool_ids:raise ValueError("a child needs at least one read tool")
    for tool_id in tool_ids:
        if type(tool_id) is not str or tool_id not in CHILD_TOOL_UNIVERSE:
            raise ValueError("child tool scope is limited to "+", ".join(CHILD_TOOL_UNIVERSE))
    if len(set(tool_ids))!=len(tool_ids):raise ValueError("duplicate child tool id")
    return tuple(tool_id for tool_id in CHILD_TOOL_UNIVERSE if tool_id in set(tool_ids))


def child_scope_resource(proposal,manifest) -> str:
    """The resource path a child's `DelegationScope` must be asked about for this proposal.

    **An omitted `path` is not "no resource".** Both `native_paths.NativeTreeAdapter` /
    `NativeGrepAdapter` and Core's `resource_admission.derive` (`args.get('path', '.')`)
    substitute the workspace root for a missing path, so a child whose Host grant names a
    *subdirectory* could otherwise walk the whole workspace through an omission alone -- the
    grant silently widening itself. Returning `""` here would skip the scope's path check
    entirely (that is what `DelegationScope.permits` reads as "no resource named"), so the
    effective default is resolved **once, here**, and then checked like any other path.

    For a tool that takes no `path` argument this returns `""` unchanged, so the scope's other
    two checks (effect class, tool id) are still applied and no fake resource is invented.

    The behaviour is unchanged for the pre-extension wildcard grant: `"*"` matches `"."`, so a
    child granted `("*",)` sees exactly the dispatch it saw before.
    """
    if getattr(proposal,"call",None) is None:return ""
    args=proposal.call.args
    if "path" in args:
        value=args.get("path")
        return "" if value is None else str(value)
    descriptor=manifest.get(proposal.tool_id)
    takes_path=descriptor is not None and any(spec.name=="path" for spec in descriptor.arguments)
    return "." if takes_path else ""


def _is_pure_read(tool_id:str) -> bool:
    """Whether the trusted catalogue declares this tool a pure read.

    `CHILD_TOOL_UNIVERSE` already names only reads, so this is a second, independent lock on the
    same door: a future edit that added a write-shaped id to the universe would be refused here
    instead of quietly widening what a child may run.
    """
    from .tool_contracts import ToolEffectClass
    descriptor=build_catalog().get(tool_id)
    return getattr(descriptor,"effect_class",None) is ToolEffectClass.PURE_READ


@dataclass(frozen=True)
class NativeChildConfig:
    """The **trusted Host's** declaration of what a new child may be.

    **Who chooses the tools.** This object is built by the Host/Runtime
    (`desktop/native_config.load_native_backend`) from the host document, or by a test/qualification
    rig that stands in for one. It is never built from a model turn, a delegation brief or a
    sub-task: `NativeChildAdapter.invoke()` reads `allowed_tool_ids` from `self.config` and
    nowhere else, and the brief the model supplies is checked to be exactly
    `{"objective": <str>}` (`BRIEF_MUST_NOT_NAME_AUTHORITY`) before anything is granted. So
    "the model asked for another capability" has no representation at all.

    **What widening this field does and does not do.** It widens the tools a **newly admitted**
    child receives, within `CHILD_TOOL_UNIVERSE` (local PURE_READ retrieval only). It does not:
      - re-open a child that already ran: the child's own durable log is the record of what it was
        issued with, and a replayed `invoke()` for an issued child id returns UNKNOWN without
        constructing a model or a registry (`test_reentry_repeated_request_id_and_retry_cannot_beat_the_cap`);
      - re-appoint a resumed task's sealed scope: the scope is rebuilt from *this* config for *new*
        children only, and a new child is a new Core `allocate_child` identity;
      - grant anything by itself: every call still goes `Broker.dispatch -> authorize_action ->
        resource_admission.derive -> adapter`, and the `DelegationScope` here can only refuse.

    **The intersection rule.** A child's effective tool set is
    `host_grant ∩ parent catalogue ∩ PURE_READ ∩ CHILD_TOOL_UNIVERSE`. The first two are checked
    below and at registry construction (a tool the parent session does not actually have raises),
    the third by `_is_pure_read`, the fourth by `allowed_tool_scope`. There is no union operation
    anywhere in this file.
    """

    model_factory:object
    aggregate_bounds:ResourceBounds
    model_request_bounds:ResourceBounds
    tool_call_bounds:ResourceBounds
    max_model_requests:int=2
    max_actions:int=2
    context_chars:int=12000
    allowed_paths:tuple[str,...]=("*",)
    allowed_tool_ids:tuple[str,...]=DEFAULT_CHILD_TOOL_IDS
    provider_id:str|None=None
    depth:int=1
    max_children:int=MAX_CHILDREN_PER_TASK
    def __post_init__(self):
        if not callable(self.model_factory):raise ValueError("explicit child model factory required")
        if any(not isinstance(x,ResourceBounds) for x in (self.aggregate_bounds,self.model_request_bounds,self.tool_call_bounds)):raise ValueError("trusted child bounds required")
        if type(self.max_model_requests) is not int or not 1<=self.max_model_requests<=4:raise ValueError("finite child request limit")
        if type(self.max_actions) is not int or not 1<=self.max_actions<=4:raise ValueError("finite child action limit")
        if type(self.depth) is not int or self.depth!=1:raise ValueError("child delegation depth is fixed at one")
        if type(self.max_children) is not int or not 1<=self.max_children<=MAX_CHILDREN_PER_TASK:raise ValueError("at most three children per parent task")
        scope=allowed_tool_scope(self.allowed_tool_ids)
        if not all(_is_pure_read(tool_id) for tool_id in scope):raise ValueError("child tools must be pure reads")
        object.__setattr__(self,"allowed_tool_ids",scope)
        if self.provider_id is not None and (type(self.provider_id) is not str or not self.provider_id):raise ValueError("explicit child provider id required")
        if not 1<=self.aggregate_bounds.requests<=self.max_model_requests or not 1<=self.aggregate_bounds.tool_calls<=self.max_actions:raise ValueError("Core slice must enforce child limits")
        if self.model_request_bounds.requests!=1 or self.tool_call_bounds.tool_calls!=1:raise ValueError("one request/action per child reservation")
        if type(self.context_chars) is not int or not 4096<=self.context_chars<=16000:raise ValueError("finite small child context required")

class NativeChildAdapter:
    def __init__(self,*,session,config):
        self.session=session;self.config=config;self.invocations=[];self.last_loop=None;self.last_child_log=None
        self.last_parent_reservation_id=None;self.last_child_session_id=None
        self.last_child_close_result=None;self.last_child_close_error="";self.last_parent_settlement=None
        self.current_model=None;self.cancelled=threading.Event();self.active=False
    def _children_dir(self):
        """Where the durable one-file-per-child marker lives, for this parent run only."""
        return self.session.run_home/"children"
    def issued_child_count(self):
        """How many children THIS parent run has already spent, counted from durable state.

        **One marker per child identity, claimed before Core is asked (Foundation, 2026-10-20).**
        Counting the markers rather than an in-memory list is what makes the cap survive a
        restart, a re-entry, a repeated requestId and a second adapter instance: the allowance is
        spent on disk at the moment a child is issued, not remembered by an object that can be
        rebuilt. A marker whose log is empty would mean a crashed issue; it still counts, because
        the budget slice was already reserved against the parent.

        **Two markers count**, because two things can spend the allowance and neither may be
        collapsible into the other:
          * ``<digest>.sqlite`` -- the child durable log itself (a child that got as far as a log);
          * ``<digest>.issue.json`` -- the claim this file writes *before* calling Core, carrying
            the phase the issue reached (``RESERVED``/``ALLOCATED``/``STARTED``/``ABANDONED``).
        The second exists because the first is created *after* ``core.allocate_child_budget``
        succeeds: between the two there used to be a window where Core held a real child
        allocation and the local record showed nothing spent. ``ABANDONED`` means "Core may or may
        not have issued the slice"; unknown is never free.

        **Returns ``None`` when the durable record cannot be read.** An unreadable directory is
        "unknown", not "no children spent": returning 0 there re-armed the whole allowance, which
        is exactly the fail-open this method used to have (``except OSError: return 0``). Callers
        must refuse on ``None``; see :meth:`invoke`.
        """
        directory=self._children_dir()
        try:
            if not directory.is_dir():return 0
            # Count IDENTITIES, not files: the log and the claim of one child share a digest and
            # are one spent allowance, not two.
            identities=set()
            for path in directory.iterdir():
                name=path.name
                if name.endswith(".issue.json"):identities.add(name[:-len(".issue.json")])
                elif name.endswith(".sqlite"):identities.add(name[:-len(".sqlite")])
            return len(identities)
        except OSError:return None
    def _issue_marker(self,child_id):
        """The path of the durable claim for this child identity (not yet created)."""
        return self._children_dir()/(hashlib.sha256(child_id.encode()).hexdigest()+".issue.json")
    def _claim_issue(self,child_id,phase,detail=None):
        """Durably record that this child identity has spent an allowance. Raises on failure.

        **This is written before Core is asked, deliberately.** A marker that exists before the
        reservation means a crash between here and Core leaves a record, and that record still
        counts; a marker written afterwards -- which is what the child log was -- leaves nothing
        to count.

        The write goes through `Path.open`, so a caller (and a control) can inject a real write
        failure: if the durable claim cannot be made, nothing is issued at all. A marker that
        already exists is never overwritten: the first attempt owns it, and a later attempt may
        only append an observation to its history.
        """
        path=self._issue_marker(child_id)
        path.parent.mkdir(parents=True,exist_ok=True)
        if path.exists():
            # Already spent by an earlier attempt: keep the FIRST phase, add the observation.
            self._observe_issue(child_id,phase,detail)
            return path
        record=dict(event="CHILD_ISSUE",child_id=child_id,phase=phase,run_id=self.session.run_id,detail=detail or {})
        with path.open("x",encoding="utf-8") as handle:handle.write(json.dumps(record,sort_keys=True,ensure_ascii=False))
        return path
    def _observe_issue(self,child_id,phase,detail=None):
        """Advance the phase of a marker this adapter already claimed. Never invents a marker."""
        path=self._issue_marker(child_id)
        try:
            if not path.exists():return
            current=json.loads(path.read_text(encoding="utf-8"))
        except OSError:return
        history=list(current.get("history") or [])
        history.append(dict(phase=phase,detail=detail or {}))
        current["phase"]=phase
        current["history"]=history
        try:path.write_text(json.dumps(current,sort_keys=True,ensure_ascii=False),encoding="utf-8")
        except OSError:pass
    def cancel(self):
        self.cancelled.set()
        if self.current_model is not None:self.current_model.cancel()
    def _release_model(self):
        model=self.current_model
        if model is None:return True
        failed=False
        for owner,name in ((model,"cancel"),(model,"close")):
            method=getattr(owner,name,None)
            if callable(method):
                try:method()
                except Exception:failed=True
        transport=getattr(model,"_transport",None)
        owner=getattr(transport,"transport",transport)
        close=getattr(owner,"close",None)
        if callable(close):
            try:close()
            except Exception:failed=True
        return not failed
    def invoke(self,invocation):
        self.invocations.append(invocation)
        brief=invocation.args.get("brief")
        def result(status,material="",reason="",unknown=False):
            body=json.dumps(dict(child_session_id=child_id,status=status,UNTRUSTED_CLAIM=material,reason=reason),sort_keys=True,ensure_ascii=False)
            raw=body.encode("utf-8")
            return ToolOutcome(attempt_id=invocation.attempt_id,payload=body,payload_digest=hashlib.sha256(raw).hexdigest(),
                effect_receipt="child:"+child_id,outcome_unknown=unknown,capture_complete=not unknown,
                output_bytes=len(raw),output_digest=hashlib.sha256(raw).hexdigest())
        child_id=self.session.run_id+":child:"+hashlib.sha256(invocation.attempt_id.encode()).hexdigest()[:20]
        if type(brief) is not dict or set(brief)!={"objective"} or type(brief.get("objective")) is not str or not brief["objective"].strip() or len(brief["objective"].encode())>8192:
            return result("REFUSED",reason="BRIEF_MUST_NOT_NAME_AUTHORITY")
        if self.active:return result("REFUSED",reason="SERIAL_CHILD_ALREADY_ACTIVE")
        if self.cancelled.is_set():return result("CANCELLED",reason="USER_CANCEL")
        # The count is checked BEFORE any Core reservation, so a refused child costs the parent
        # nothing and leaves no slice to unwind. Counted from durable markers, so a restart, a
        # repeated requestId or a second adapter cannot re-earn the allowance.
        #
        # **`None` is not a number.** An unreadable durable record means "how much is spent" is
        # unknown, and an unknown is REFUSED here rather than assumed to be zero: assuming zero
        # on a read error is exactly the fail-open this round closes.
        spent=self.issued_child_count()
        if spent is None:return result("REFUSED",reason="CHILD_QUOTA_UNKNOWN")
        if spent>=self.config.max_children:
            return result("REFUSED",reason="CHILD_LIMIT:"+str(self.config.max_children))
        # **The allowance is spent on disk BEFORE Core is asked.** This is the ordering the
        # crash window needs: if anything between here and the child log fails, the marker is
        # still there and still counts, so the allowance cannot be re-earned by retrying. If the
        # marker cannot be written, nothing is issued at all -- an unrecorded child is never
        # created.
        try:self._claim_issue(child_id,"RESERVED",dict(attempt_id=invocation.attempt_id))
        except OSError as exc:return result("UNKNOWN",reason="CHILD_QUOTA_UNWRITABLE:"+type(exc).__name__,unknown=True)
        session=self.session;config=self.config;core=session.core
        self.active=True
        parent=None;child_allocated=False;child_close_attempted=False;child_closed=False;parent_close_attempted=False
        log=None;final=None;cleanup_failed=False;child_loop_completed=False;issue_abandoned=False;log_created=False
        try:
            parent=core.reserve_budget(idempotency_key="child-parent:"+child_id,action_class="subagent",bounds=config.aggregate_bounds)
            self.last_parent_reservation_id=parent.reservation_id;self.last_child_session_id=child_id
            self._observe_issue(child_id,"RESERVED",dict(reservation_id=parent.reservation_id))
            core.allocate_child_budget(reservation_id=parent.reservation_id,child_session_id=child_id,bounds=config.aggregate_bounds,capabilities=["read"],depth=config.depth)
            child_allocated=True
            self._observe_issue(child_id,"ALLOCATED")
            # **The child's tool set is exactly the Host grant, resolved against the parent's own
            # registry -- never the parent's catalogue.** Three things happen here and none of them
            # can add a tool:
            #
            #   1. `config.allowed_tool_ids` is already a validated subsequence of
            #      `CHILD_TOOL_UNIVERSE` (all PURE_READ local reads), fixed at config construction;
            #   2. every id must exist in the PARENT session's registry, which is the intersection
            #      with what the parent task actually has. A host grant naming a tool this session
            #      does not carry raises instead of being silently dropped -- a typo must not become
            #      a quietly narrower child, and it must never become a wider one;
            #   3. the descriptor comes from the trusted catalogue, so the effect class offered to the
            #      child model is the manifest's, not the grant's.
            #
            # The parent's full tool table is deliberately NOT passed: `session.broker.adapters` is
            # indexed per granted id only, and `adapters=` below is that same small dict, so a tool
            # outside the grant has no adapter entry at all -- a model that names it fails the
            # registry lookup before any authorization is even asked for.
            child_tools=tuple(config.allowed_tool_ids)
            session_adapters=session.broker.adapters or {}
            missing=[tool_id for tool_id in child_tools if tool_id not in session_adapters or tool_id not in session.registry.declared_ids()]
            if missing:raise ValueError("child tool not present in the parent task: "+", ".join(sorted(missing)))
            catalog=build_catalog()
            descriptors=[catalog.get(tool_id) for tool_id in child_tools]
            if any(descriptor is None for descriptor in descriptors):raise ValueError("child tool has no reviewed descriptor")
            manifest=ToolManifest(descriptors)
            registry=ToolRegistry(tuple(session.registry.get(tool_id) for tool_id in child_tools))
            child_adapters={tool_id:session_adapters[tool_id] for tool_id in child_tools}
            broker=Broker(registry=registry,authorizer=ActionAuthorizer(core=core),adapter=child_adapters[child_tools[0]],
                adapters=child_adapters,workspace_root=session.workspace)
            broker.budget_core=core;broker.tool_call_bounds=config.tool_call_bounds
            broker.parent_reservation_id=parent.reservation_id;broker.child_session_id=child_id
            scope=DelegationScope(config.allowed_tool_ids,allowed_paths=config.allowed_paths,max_actions=config.max_actions,max_model_requests=config.max_model_requests)
            # The scope is asked about the resource that will actually be walked, so an omitted
            # `path` cannot widen the grant (see `child_scope_resource`).
            broker.local_veto=lambda proposal: not scope.permits(tool_id=proposal.tool_id,effect_class=registry.get(proposal.tool_id).effect_class,
                resource=child_scope_resource(proposal,manifest))[0]
            path=session.run_home/"children"/(hashlib.sha256(child_id.encode()).hexdigest()+".sqlite")
            log=DurableExecutionLog(run_id=child_id,start_wall_time=time.time(),path=path);self.last_child_log=log;log_created=True
            # **The child model is built only after the durable log exists.** The model factory is
            # the most expensive and least reversible step of an issue, so it must sit on the far
            # side of the last fallible local write: a crash before this line leaves the claimed
            # marker (counted, ABANDONED) and constructs no child at all.
            model=config.model_factory(child_id=child_id,objective=brief["objective"])
            self.current_model=model
            if getattr(model,"contract_version",None)!=2 or isinstance(getattr(model,"_transport",None),BudgetedTransport):raise ValueError("fresh explicit native V2 child model required")
            # A child may stop and ask the owner; it receives no other Runtime controls and cannot
            # call delegate_subagent or propose_finish.
            model.bind_tools(lambda:registry,lambda:manifest,runtime_control_ids=("request_input",))
            model._transport=BudgetedTransport(transport=model._transport,core=core,bounds=config.model_request_bounds,
                parent_reservation_id=parent.reservation_id,child_session_id=child_id)
            self._observe_issue(child_id,"STARTED")
            if log.entries:
                final=result("UNKNOWN",reason="CHILD_ALREADY_ISSUED_REQUIRES_REVIEW",unknown=True)
            else:
                log.append(actor=Actor.RUNTIME,kind=RuntimeEventKind.OBSERVATION_RECORDED,authority_epoch=session._epoch,wall_time=time.time(),
                    detail=json.dumps(dict(event="CHILD_BRIEF",objective=brief["objective"],role="READ_ONLY",source_invocation=invocation.attempt_id,parent_run_id=session.run_id,depth=1)))
                loop=RuntimeLoop(core=core,adapter=model,broker=broker,config=SchedulerConfig(max_turns=config.max_model_requests),
                    task_authority=session._recovery.task_authority_snapshot,context_budget=ContextBudget(chars=config.context_chars,source="TRUSTED_CHILD_SLICE"),
                    instruction_roots=tuple(session.instruction_roots),artifacts=session.artifacts,durable=True,writer_heartbeat=session._heartbeat_writer,
                    drain_inbox=session._drain_session_boundary,control_state=lambda:"cancel" if self.cancelled.is_set() else session.execution_control)
                self.last_loop=loop
                returned=loop.run_opened(spec_ref=session._spec_ref,run_id=child_id,log=log,authority_epoch=session._epoch)
                child_loop_completed=True
                child_close_attempted=True
                child_receipt=core.close_child_budget(child_id);self.last_child_close_result=child_receipt;child_closed=child_receipt.closed
                if not child_closed:
                    final=result("UNKNOWN",returned.public_text,"CHILD_USAGE_UNKNOWN",True)
                else:
                    parent_close_attempted=True
                    parent_receipt=core.close_parent_budget(parent.reservation_id);self.last_parent_settlement=parent_receipt
                    if parent_receipt.outcome_certainty!="known" or parent_receipt.actual is None:
                        final=result("UNKNOWN",returned.public_text,"PARENT_USAGE_UNKNOWN",True)
                    elif returned.outcome is RunOutcome.RESPONSE_ENDED:
                        final=result("RETURNED",returned.public_text,returned.termination_reason)
                    else:
                        status="ASK_REQUIRED" if returned.outcome is RunOutcome.ASKED_HUMAN else "BLOCKED"
                        final=result(status,returned.public_text,returned.termination_reason,True)
        except Exception as exc:
            issue_abandoned=True
            final=result("UNKNOWN",reason="CHILD_UNKNOWN:"+getattr(exc,"code",type(exc).__name__),unknown=True)
            # **The failed issue keeps its allowance and says so.** ABANDONED means "Core may or
            # may not have issued a slice for this child": the slice is never released here, and
            # the marker stays countable, so a retry cannot re-earn it. This is a phase update on
            # the marker claimed before Core was called, never a second claim.
            try:self._observe_issue(child_id,"ABANDONED",dict(reason=getattr(exc,"code",type(exc).__name__)))
            except Exception:pass
        finally:
            if child_allocated and not child_close_attempted:
                child_close_attempted=True
                try:
                    child_receipt=core.close_child_budget(child_id);self.last_child_close_result=child_receipt;child_closed=child_receipt.closed
                except Exception as exc:
                    self.last_child_close_error=getattr(exc,"code",type(exc).__name__);cleanup_failed=True
            # **The parent slot is released only when the issue is durably identified locally.**
            # `child_closed` alone is not enough: Core answers `closed=True` for a child identity that
            # never made a reservation, so an unwind keyed on `child_closed` would hand the allowance
            # straight back after the very crash this round closes. Two states may unwind:
            #
            #   * `child_loop_completed` -- the child really ran; the normal path above already
            #     settled the parent, so this is only a belt-and-braces path for a settled run;
            #   * `issue_abandoned and log_created` -- the child's durable log EXISTS, so the issue is
            #     fully recorded and the child is identified by more than the claim marker. A failure
            #     after that point is an ordinary recorded failure of a zero-work child and may be
            #     unwound.
            #
            # A failure *inside* the allocate->log window (`log_created` False) deliberately keeps the
            # parent slot HELD: "Core may or may not have issued this slice" must stay unsettleable
            # rather than be refunded. The claim marker still counts, so the allowance is not
            # re-earned either way.
            if (child_loop_completed or (issue_abandoned and log_created)) and child_closed and parent is not None and not parent_close_attempted and not cleanup_failed:
                parent_close_attempted=True
                try:
                    parent_receipt=core.close_parent_budget(parent.reservation_id);self.last_parent_settlement=parent_receipt
                    if parent_receipt.outcome_certainty!="known" or parent_receipt.actual is None:cleanup_failed=True
                except Exception:cleanup_failed=True
            try:
                if not self._release_model():cleanup_failed=True
            except Exception:cleanup_failed=True
            try:
                if log is not None:log.close()
            except Exception:cleanup_failed=True
            if cleanup_failed and final is not None and not final.outcome_unknown:
                final=result("UNKNOWN",final.payload,"CHILD_CLEANUP_UNKNOWN",True)
            self.active=False;self.current_model=None
        return final or result("UNKNOWN",reason="CHILD_NO_TERMINAL_RESULT",unknown=True)


_CODING_FILE_BYTES = 256 * 1024
_CODING_TOTAL_BYTES = 8 * 1024 * 1024
_CODING_TREE_ENTRIES = 1024


def _coding_digest(value):
    data = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def _coding_path(value):
    if (type(value) is not str or not value or len(value) > 4096
            or any(ch in value for ch in '\\:*?[]<>"|~')
            or any(ord(ch) < 32 for ch in value)
            or any(part in {"", ".", ".."} or part.endswith((" ", ".")) or re.fullmatch(
                r"(?i:CON|PRN|AUX|NUL|COM[1-9¹²³]|LPT[1-9¹²³])", part.split(".")[0])
                for part in value.split("/"))):
        raise NativePathRefused("CHILD_SCOPE_INVALID")
    if sensitive_path(value):
        raise NativePathRefused("CHILD_SCOPE_PROTECTED")
    return value


def _coding_contains(root, path):
    root, path = root.casefold(), path.casefold()
    return root == "." or path == root or path.startswith(root + "/")


def _coding_identity(state):
    return state.st_dev, state.st_ino


def _coding_file_facts(state):
    return (*_coding_identity(state), state.st_mode, state.st_nlink, state.st_size, state.st_mtime_ns)


def _coding_stat(path):
    try:
        state = path.lstat()
    except FileNotFoundError:
        return None
    if (stat.S_ISLNK(state.st_mode) or getattr(state, "st_file_attributes", 0) & 1024
            or stat.S_ISREG(state.st_mode) and state.st_nlink != 1):
        raise NativePathRefused("CHILD_SCOPE_LINK_REFUSED")
    if not (stat.S_ISDIR(state.st_mode) or stat.S_ISREG(state.st_mode)):
        raise NativePathRefused("CHILD_SCOPE_FILE_TYPE_REFUSED")
    return state


@dataclass(frozen=True)
class _CodingSnapshot:
    tree: dict
    contents: dict
    directories: dict

    def materialize(self, root):
        reject_reparse_segments(root)
        root.mkdir(parents=True, exist_ok=False)
        reject_reparse_segments(root)
        for relative in sorted(self.directories):
            if relative != ".":
                (root / relative).mkdir(parents=True, exist_ok=True)
        for relative, body in self.contents.items():
            with (root / relative).open("xb") as output:
                output.write(body)
                output.flush()
                os.fsync(output.fileno())


def _coding_snapshot(root, paths, *, policy=None, protected=()):
    """Bounded independent filesystem observation of one explicit logical slice."""
    root = reject_reparse_segments(Path(root))
    state = _coding_stat(root)
    if state is None or not stat.S_ISDIR(state.st_mode):
        raise NativePathRefused("CHILD_STAGE_BINDING_REQUIRED")
    directories = {".": _coding_identity(state)}
    tree, contents, folded = {}, {}, set()
    total = 0
    stack = list(reversed(sorted(paths)))
    while stack:
        relative = _coding_path(stack.pop())
        key = relative.casefold()
        if len(tree) >= _CODING_TREE_ENTRIES or key in folded:
            raise NativePathRefused("CHILD_SCOPE_TREE_LIMIT_OR_ALIAS")
        folded.add(key)
        path = root / relative
        for parent in reversed(tuple(parent for parent in path.parents if parent.is_relative_to(root) and parent != root)):
            ancestor = _coding_stat(parent)
            if ancestor is None or not stat.S_ISDIR(ancestor.st_mode):
                raise NativePathRefused("CHILD_SCOPE_PARENT_DIRECTORY_REQUIRED")
            directories[parent.relative_to(root).as_posix()] = _coding_identity(ancestor)
        state = _coding_stat(path)
        if policy is not None:
            boundaries = (*policy.must_not_modify, *policy.host_private_paths, *protected)
            if any(_coding_contains(part.replace("\\", "/"), relative)
                   or _coding_contains(relative, part.replace("\\", "/")) for part in boundaries):
                raise NativePathRefused("CHILD_SCOPE_PROTECTED")
            try:
                policy.check(relative, write=True)
                policy.check(relative)
            except NativePathRefused as exc:
                codes = {"WRITE_SCOPE": "CHILD_SCOPE_OUTSIDE_PARENT", "READ_SCOPE": "CHILD_SCOPE_OUTSIDE_PARENT",
                         "HARDLINK_PATH": "CHILD_SCOPE_LINK_REFUSED", "REPARSE_PATH": "CHILD_SCOPE_LINK_REFUSED"}
                raise NativePathRefused(codes.get(exc.code, "CHILD_SCOPE_PATH_CHANGED")) from None
        if state is None:
            tree[relative] = "ABSENT"
            continue
        actual = path.resolve(strict=True).relative_to(root).as_posix()
        if actual != relative:
            raise NativePathRefused("CHILD_SCOPE_PATH_CHANGED")
        if stat.S_ISDIR(state.st_mode):
            directories[relative] = _coding_identity(state)
            tree[relative] = "DIRECTORY"
            children = []
            for child in path.iterdir():
                if len(children) + len(stack) + len(tree) >= _CODING_TREE_ENTRIES:
                    raise NativePathRefused("CHILD_SCOPE_TREE_LIMIT_OR_ALIAS")
                children.append(f"{relative}/{child.name}")
            stack.extend(reversed(sorted(children)))
            continue
        total += state.st_size
        if state.st_size > _CODING_FILE_BYTES or total > _CODING_TOTAL_BYTES:
            raise NativePathRefused("CHILD_SCOPE_TREE_LIMIT_OR_ALIAS")
        with verified_read(path, reject_reparse_segments) as source:
            if _coding_file_facts(os.fstat(source.fileno())) != _coding_file_facts(state):
                raise NativePathRefused("CHILD_SCOPE_PATH_CHANGED")
            body = source.read(state.st_size + 1)
            if (len(body) != state.st_size or _coding_file_facts(os.fstat(source.fileno())) != _coding_file_facts(state)
                    or _coding_file_facts(path.stat(follow_symlinks=False)) != _coding_file_facts(state)):
                raise NativePathRefused("CHILD_SCOPE_PATH_CHANGED")
        contents[relative] = body
        tree[relative] = hashlib.sha256(body).hexdigest()
    for relative, identity in directories.items():
        current = _coding_stat(root / relative)
        if current is None or _coding_identity(current) != identity:
            raise NativePathRefused("CHILD_SCOPE_PATH_CHANGED")
    return _CodingSnapshot(tree, contents, directories)


def _coding_changes(root, baseline, expected):
    """Seal the whole staged tree, including paths the child never claimed to touch."""
    paths = []
    for child in root.iterdir():
        paths.append(child.name)
        if len(paths) > _CODING_TREE_ENTRIES:
            raise NativePathRefused("CHILD_SCOPE_TREE_LIMIT_OR_ALIAS")
    final = _coding_snapshot(root, paths)
    before = {**{p: "DIRECTORY" for p in baseline.directories if p != "."}, **baseline.tree}
    changes = []
    for path in sorted(before.keys() | final.tree.keys()):
        preimage = before.get(path, "ABSENT")
        postimage = final.tree.get(path, "ABSENT")
        if preimage == postimage:
            continue
        if "DIRECTORY" in (preimage, postimage) or path not in expected:
            raise NativePathRefused("CHILD_STAGE_LOG_MISMATCH")
        content = final.contents.get(path)
        if content is not None:
            content.decode("utf-8", errors="strict")
        action = "create" if preimage == "ABSENT" else "delete" if postimage == "ABSENT" else "update"
        changes.append(dict(path=path, action=action, preimage_sha256=preimage,
                            postimage_sha256=postimage, content=content))
    if any(final.tree.get(path, "ABSENT") != value for path, value in expected.items()):
        raise NativePathRefused("CHILD_STAGE_LOG_MISMATCH")
    return tuple(changes)


_CODING_TOOLS = ("read_file", "list_files", "list_tree", "search", "apply_patch")
_CODING_PUBLISH_MODES = ("service_managed", "local_owner_handle_lock")
_ADVISORY_RECIPE_PATH = "__zonghe_coding_advisory__/check.py"
_CODING_REQUESTS = frozenset(("task_authority", "view", "prepare_tool_budget", "authorize_action",
    "tool_budget_binding", "pending_approval_for", "settle_effect", "settle_tool_usage", "reserve_budget",
    "dispatch_started", "settle_usage"))


@dataclass(frozen=True)
class _CodingRequest:
    child_id: str
    method: str
    args: tuple
    kwargs: dict
    future: Future


class _CodingCoreProxy:
    """A worker receives a mailbox and identity. The Core owner drains the mailbox."""

    protocol = "ZR-ABI/0.5"

    def __init__(self, inbox, child_id, retired):
        self._inbox = inbox
        self._child_id = child_id
        self._retired = retired

    def __getattr__(self, method):
        if method not in _CODING_REQUESTS:
            raise AttributeError(method)

        def exchange(*args, **kwargs):
            if self._retired.is_set():
                raise NativePathRefused("CHILD_OWNER_UNAVAILABLE")
            future = Future()
            self._inbox.put(_CodingRequest(self._child_id, method, args, kwargs, future), timeout=1)
            while True:
                try:
                    return future.result(timeout=0.1)
                except TimeoutError:
                    if future.done():
                        raise
                    if self._retired.is_set():
                        raise NativePathRefused("CHILD_OWNER_UNAVAILABLE") from None

        return exchange


@dataclass(frozen=True)
class NativeCodingBatchConfig:
    model_factory: object
    model_request_bounds: ResourceBounds
    tool_call_bounds: ResourceBounds
    max_workers: int = 2
    context_chars: int = 12000
    publisher_sid: str | None = None
    publisher_anchor: Path | None = None
    publish_mode: str = "service_managed"
    child_check: dict | None = None

    def __post_init__(self):
        model, tool = self.model_request_bounds, self.tool_call_bounds
        if (not callable(self.model_factory) or not isinstance(model, ResourceBounds)
                or not isinstance(tool, ResourceBounds) or model.requests != 1 or model.tool_calls != 0
                or tool.requests != 0 or tool.tool_calls != 1 or tool.output_bytes < 1
                or model.wall_seconds < 1 or tool.wall_seconds < 1
                or type(self.max_workers) is not int or not 1 <= self.max_workers <= 3
                or type(self.context_chars) is not int or not 4000 <= self.context_chars <= 65536
                or self.publish_mode not in _CODING_PUBLISH_MODES):
            raise ValueError("CHILD_TRUSTED_CONFIG_INVALID")
        check = self.child_check
        if check is not None:
            if (type(check) is not dict or set(check) != {"source", "sha256", "timeout_s"}
                    or type(check["source"]) is not str or not Path(check["source"]).is_absolute()
                    or Path(check["source"]).suffix.lower() != ".py"
                    or type(check["sha256"]) is not str or not re.fullmatch(r"[a-f0-9]{64}", check["sha256"])
                    or type(check["timeout_s"]) is not int or not 1 <= check["timeout_s"] <= min(3600, tool.wall_seconds)):
                raise ValueError("CHILD_TRUSTED_CONFIG_INVALID")
            object.__setattr__(self, "child_check", dict(check))


@dataclass(frozen=True)
class _CodingCheckPlan:
    """One approved script, an exclusive supply use, and the child-local isolation boundary."""

    script: bytes
    sha256: str
    timeout_s: int
    isolation: object
    supply: object
    lock: object

    def stage_inputs(self, stage, paths, destination):
        snapshot = _coding_snapshot(stage, paths)
        inputs = {path: snapshot.tree[path] for path in snapshot.contents}
        if len(inputs) >= 64 or len(self.script) + sum(map(len, snapshot.contents.values())) > _CODING_TOTAL_BYTES:
            raise NativePathRefused("CHILD_CHECK_INPUT_LIMIT")
        reserved = _ADVISORY_RECIPE_PATH.split("/")[0]
        if any(_coding_contains(reserved, name) or _coding_contains("results", name) for name in snapshot.tree):
            raise NativePathRefused("CHILD_CHECK_RESERVED_INPUT")
        snapshot.materialize(destination)
        executable = destination / _ADVISORY_RECIPE_PATH
        executable.parent.mkdir()
        with executable.open("xb") as output:
            output.write(self.script)
        return {**inputs, _ADVISORY_RECIPE_PATH: self.sha256}

    def run(self, *, source, inputs, private, child_id, invocation_id, binding_digest,
            reservation, deadline, cancelled, output_limit):
        from .process_isolation import IsolationBinding, IsolationUnavailable, ProcessIsolation

        runner = ProcessIsolation(self.isolation)
        interpreter = self.isolation.runtime_root / "python.exe"
        expected = [str(interpreter), "-I", "-B", _ADVISORY_RECIPE_PATH]

        def admit(cwd, argv):
            # G03 gets an invocation-specific assertion from the Host, after Core granted
            # the advisory action. This private identity is separate from acceptance demands.
            if argv != expected or cwd.parent != self.isolation.staging_parent:
                raise IsolationUnavailable("CHILD_CHECK_EXECUTION_BINDING_REFUSED")
            identity = _coding_digest([child_id, invocation_id, binding_digest, reservation.reservation_id])
            return dict(admission_id="coding-check-" + identity, run_id=child_id, task_id=child_id,
                        workspace_id="coding-stage-" + child_id, reservation_id=reservation.reservation_id,
                        expires_at=reservation.expires_at, execution_cwd=str(cwd))

        return runner.run(source, [["python", _ADVISORY_RECIPE_PATH]], ".", self.timeout_s,
            cancel=cancelled, max_output_bytes=output_limit, admit=admit,
            binding_factory=lambda grant: IsolationBinding.from_core_admission(grant, private, supply=self.supply),
            admitted_inputs=inputs, absolute_deadline=deadline, apply_writeback=False)


class _CodingWorker:
    def __init__(self, *, child_id, paths, stage, private, reservation_id, bounds,
                 model, model_bounds, tool_bounds, context_chars, epoch, objective, inbox, check=None):
        self.child_id, self.paths, self.stage, self.private = child_id, paths, stage, private
        self.reservation_id, self.bounds = reservation_id, bounds
        self.model, self.model_bounds, self.tool_bounds = model, model_bounds, tool_bounds
        self.context_chars, self.epoch, self.objective = context_chars, epoch, objective
        self.check = check
        self.check_invocation = child_id + ":advisory-check"
        self.check_active = threading.Event()
        self.check_refs = []
        self.check_unknown = False
        self.cancelled = threading.Event()
        self.retired = threading.Event()
        self.proxy = _CodingCoreProxy(inbox, child_id, self.retired)
        self.thread = None
        self.deadline = None
        self.cancel_time = None
        self.cancel_reason = None
        self.interrupt = None
        self.result = None
        self.log_digest = None
        self.cleanup_known = False
        self.interrupt_known = True
        self.identity = _coding_identity(_coding_stat(stage))

    def start(self, deadline):
        self.deadline = deadline
        self.thread = threading.Thread(target=self.run, name="native-coding-child", daemon=True)
        self.thread.start()

    def _interrupt(self):
        try:
            self.model.cancel()
        except Exception:
            self.interrupt_known = False

    def interrupt_on_owner(self, reason):
        if self.cancel_time is None:
            self.cancel_time = time.monotonic()
            self.cancel_reason = reason
            self.cancelled.set()
            # Native transport cancellation can wait for its lock while the worker is
            # awaiting an Owner response. Keep draining that queue on the Owner thread.
            if self.thread is not None:
                self.interrupt = threading.Thread(target=self._interrupt,
                                                  name="native-coding-cancel", daemon=True)
                self.interrupt.start()

    def _run_check(self):
        from ..abi import AuthorizationOutcome, AuthorizeActionRequest, SettleEffectRequest
        from .action import ActionIdentity
        from .real_core_client_v05 import CoreV05Refused

        # The same dedicated runtime receives temporary per-profile ACLs. Keep its
        # use exclusive within a cohort. Model/tool loops still run independently.
        check = self.check
        while not self.cancelled.is_set() and time.monotonic() < self.deadline:
            if check.lock.acquire(timeout=0.05):
                break
        else:
            return dict(status="REFUSED", reason="CHILD_CHECK_CANCELLED_OR_EXPIRED")
        try:
            source = self.private / "advisory-input"
            try:
                inputs = check.stage_inputs(self.stage, self.paths, source)
            except (OSError, NativePathRefused) as exc:
                return dict(status="REFUSED", reason=_coding_reason(exc, "CHILD_CHECK_INPUT_UNAVAILABLE"))
            arguments = {"coding_child_check": {"recipe_sha256": check.sha256}}
            args_digest = args_digest_of(arguments)
            identity = ActionIdentity(self.check_invocation, "run_tests", args_digest)
            deadline = min(self.deadline, time.monotonic() + self.tool_bounds.wall_seconds)
            try:
                reservation = self.proxy.prepare_tool_budget(self.check_invocation,
                    bounds=self.tool_bounds, action_class="tool_call", actual_args=arguments,
                    parent_reservation_id=self.reservation_id, child_session_id=self.child_id)
            except CoreV05Refused as exc:
                return dict(status="REFUSED", reason=_coding_reason(exc, "CHILD_CHECK_BUDGET_REFUSED"))
            decision = self.proxy.authorize_action(AuthorizeActionRequest(invocation_id=self.check_invocation,
                action="run_tests", args_digest=args_digest, binding_digest=identity.body_digest(),
                effect_class="NON_IDEMPOTENT_COMMAND"), authority_epoch=self.epoch)
            if getattr(decision, "outcome", None) is not AuthorizationOutcome.ALLOW:
                code = getattr(getattr(decision, "scope_refusal", None), "code", "CHILD_CHECK_AUTHORIZATION_REFUSED")
                return dict(status="REFUSED", reason=code)
            if (decision.invocation_id != self.check_invocation or decision.binding_digest != identity.body_digest()
                    or decision.decided_under_authority_epoch != self.epoch):
                self.check_unknown = True
                return dict(status="UNKNOWN", reason="CHILD_CHECK_AUTHORIZATION_BINDING_REFUSED")

            started = time.monotonic()
            self.check_active.set()
            report = dict(status="UNKNOWN", reason="CHILD_CHECK_EXECUTION_UNKNOWN")
            try:
                run = check.run(source=source, inputs=inputs, private=self.private, child_id=self.child_id,
                    invocation_id=self.check_invocation, binding_digest=decision.binding_digest,
                    reservation=reservation, deadline=deadline, cancelled=self.cancelled,
                    output_limit=min(self.tool_bounds.output_bytes, 65536))
                raw = run.stdout + run.stderr
                report.update(output_bytes=len(raw), output_sha256=hashlib.sha256(raw).hexdigest())
                if (run.reclaimed and run.survivors == 0 and run.process_id > 0 and type(run.exit_code) is int
                        and not (run.cancelled or run.timed_out or run.output_truncated or run.execution_error)):
                    report.update(status="PASS" if run.exit_code == 0 else "FAIL", reason=None,
                                  exit_code=run.exit_code, reclaimed=True)
                elif run.cancelled:
                    report["reason"] = "CHILD_CHECK_CANCELLED"
                elif run.timed_out:
                    report["reason"] = "CHILD_CHECK_TIMEOUT"
            except Exception as exc:
                report["reason"] = _coding_reason(exc, "CHILD_CHECK_EXECUTION_UNKNOWN")

            known = report["status"] in ("PASS", "FAIL")
            outcome = ("SUCCEEDED" if report["status"] == "PASS" else "FAILED") if known else "OUTCOME_UNKNOWN"
            try:
                effect = self.proxy.settle_effect(SettleEffectRequest(invocation_id=self.check_invocation,
                    tool="run_tests", effect_class="NON_IDEMPOTENT_COMMAND", args_digest=args_digest,
                    binding_digest=identity.body_digest(), outcome=outcome, affected_paths=()), authority_epoch=self.epoch)
                actual = (ResourceBounds(requests=0, tool_calls=1, tokens=0, output_bytes=report["output_bytes"],
                          wall_seconds=math.ceil(time.monotonic() - started)) if known else None)
                usage = self.proxy.settle_tool_usage(self.check_invocation, actual=actual, source="coding_child_advisory")
                if (known and getattr(effect, "settlement_state", None) == "SETTLED"
                        and effect.outcome == "not_applied" and not effect.locators and usage is not None
                        and usage.outcome_certainty == "known" and not usage.overrun):
                    return report
            except Exception:
                pass
            self.check_unknown = True
            return dict(status="UNKNOWN", reason=report["reason"] or "CHILD_CHECK_SETTLEMENT_UNKNOWN")
        finally:
            self.check_active.clear()
            check.lock.release()

    def run(self):
        from .context import TaskAuthoritySnapshot
        from .delegation import CodingDelegationRole, child_log_digest
        from .native_paths import (NativeReadFileAdapter, NativeTreeAdapter, NativeGrepAdapter,
                                   NativePathPolicy, NativeWriteAdapter)
        from .tool_wiring import registry_from_manifest

        def veto(proposal):
            if self.cancelled.is_set() or time.monotonic() >= self.deadline:
                return True
            try:
                relative = _coding_path(proposal.call.args.get("path"))
            except NativePathRefused:
                return True
            return not any(_coding_contains(path, relative) for path in self.paths)

        model = self.model
        transport = model._transport
        log = None
        cleaned = True
        try:
            catalog = build_catalog()
            manifest = ToolManifest([catalog.get(tool_id) for tool_id in _CODING_TOOLS])
            registry = registry_from_manifest(manifest)
            policy = NativePathPolicy(self.stage, self.paths, self.paths, max_file_bytes=_CODING_FILE_BYTES,
                                      max_output_bytes=min(self.tool_bounds.output_bytes, 65536))
            readers = {"read_file": NativeReadFileAdapter, "list_files": NativeTreeAdapter,
                       "list_tree": NativeTreeAdapter, "search": NativeGrepAdapter}
            adapters = {name: adapter(workspace_root=self.stage, policy=policy) for name, adapter in readers.items()}
            adapters["apply_patch"] = NativeWriteAdapter(workspace_root=self.stage, policy=policy, wrapped=None)
            broker = Broker(registry=registry, authorizer=ActionAuthorizer(core=self.proxy),
                            adapter=adapters["read_file"], adapters=adapters, workspace_root=self.stage)
            broker.budget_core, broker.tool_call_bounds = self.proxy, self.tool_bounds
            broker.parent_reservation_id, broker.child_session_id = self.reservation_id, self.child_id
            broker.local_veto = veto
            model.bind_tools(lambda: registry, lambda: manifest, runtime_control_ids=())
            model._transport = BudgetedTransport(transport=transport, core=self.proxy, bounds=self.model_bounds,
                parent_reservation_id=self.reservation_id, child_session_id=self.child_id)
            log = DurableExecutionLog(run_id=self.child_id, start_wall_time=time.time(), path=self.private / "execution.sqlite")
            if log.entries:
                raise NativePathRefused("CHILD_ALREADY_ISSUED_REQUIRES_REVIEW")
            log.append(actor=Actor.RUNTIME, kind=RuntimeEventKind.OBSERVATION_RECORDED, authority_epoch=self.epoch,
                       wall_time=time.time(), detail=json.dumps(dict(event="CODING_CHILD_STARTED",
                            role=CodingDelegationRole.SCOPED_EXECUTION.value)))
            task = TaskAuthoritySnapshot(spec_ref=self.child_id, spec_version=1,
                authority_revision=str(self.epoch), allowed_paths=self.paths, request=self.objective)
            loop = RuntimeLoop(core=self.proxy, adapter=model, broker=broker,
                config=SchedulerConfig(max_turns=self.bounds.requests), task_authority=task,
                context_budget=ContextBudget(chars=self.context_chars, source="TRUSTED_CHILD_SLICE"),
                durable=True, control_state=lambda: "cancel" if self.cancelled.is_set() else "running",
                writer_heartbeat=lambda: not self.retired.is_set() and time.monotonic() < self.deadline)
            self.result = loop.run_opened(spec_ref=self.child_id, run_id=self.child_id, log=log,
                                          authority_epoch=self.epoch)
            if self.check is not None and self.result.outcome is RunOutcome.RESPONSE_ENDED:
                advisory = self._run_check()
                record = dict(advisory, kind="CODING_CHILD_ADVISORY", child_id=self.child_id,
                              invocation_id=self.check_invocation, recipe_sha256=self.check.sha256)
                _persist_coding_record(self.private / "advisory-check.json", record)
                if advisory["status"] in ("PASS", "FAIL"):
                    self.check_refs.append("advisory-check:" + _coding_digest(record))
                log.append(actor=Actor.RUNTIME, kind=RuntimeEventKind.OBSERVATION_RECORDED,
                           authority_epoch=self.epoch, wall_time=time.time(), detail=json.dumps(record))
            log.write_checkpoint(wall_time=time.time())
            self.log_digest = child_log_digest(log)
        except Exception:
            # A failure after worker ownership began can leave an unconfirmed
            # reservation or patch. Preserve the log and let the Owner classify it.
            self.result = None
        finally:
            for obj, method in ((model, "cancel"), (model, "close"), (transport, "close"), (log, "close")):
                close = getattr(obj, method, None)
                if callable(close):
                    try:
                        close()
                    except Exception:
                        cleaned = False
            self.cleanup_known = cleaned


@dataclass
class _CodingMemberRun:
    worker: _CodingWorker
    baseline: _CodingSnapshot
    reservations: set
    dispatch_claims: set
    calls: dict
    postimages: dict


def _persist_coding_record(path, data):
    reject_reparse_segments(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    reject_reparse_segments(path)
    descriptor, temporary = tempfile.mkstemp(prefix=".coding-", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as output:
            json.dump(data, output, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
            output.flush()
            os.fsync(output.fileno())
        reject_reparse_segments(path)
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)


def _coding_reason(exc, default):
    value = getattr(exc, "code", None)
    return value if isinstance(value, str) and re.fullmatch(r"[A-Z0-9_]{1,100}", value) else default


def _coding_history(directory, run_id):
    batches = {}
    reject_reparse_segments(directory)
    if not directory.exists():
        return batches
    for path in directory.glob("coding-*.json"):
        with verified_read(path, reject_reparse_segments) as content:
            raw = content.read(128 * 1024 + 1)
        if len(raw) > 128 * 1024:
            raise ValueError
        rows = json.loads(raw)
        if type(rows) is not list or not 2 <= len(rows) <= 3:
            raise ValueError
        batch_id = path.stem
        if not re.fullmatch(r"coding-[a-f0-9]{64}", batch_id):
            raise ValueError
        fields = {"batchId", "childId", "runId", "writePaths", "status", "budgetLimit", "usage", "mergeState", "reason"}
        for index, row in enumerate(rows):
            if (set(row) not in (fields, fields | {"publishIsolationMode"})
                    or row.get("publishIsolationMode", "service_managed") not in _CODING_PUBLISH_MODES
                    or row["batchId"] != batch_id or row["runId"] != run_id
                    or row["childId"] != f"{batch_id}-{index}" or not 1 <= len(row["writePaths"]) <= 16
                    or row["status"] not in {"queued", "running", "returned", "failed", "cancelled", "unknown"}
                    or row["mergeState"] not in {"pending", "merged", "rejected", "unknown"}
                    or row["reason"] is not None and not re.fullmatch(r"[A-Z0-9_]{1,100}", row["reason"])):
                raise ValueError
            row.setdefault("publishIsolationMode", "service_managed")
            for relative in row["writePaths"]:
                _coding_path(relative)
            ResourceBounds.model_validate(row["budgetLimit"])
            if row["usage"] is not None:
                ResourceBounds.model_validate(row["usage"])
            if row["status"] in ("queued", "running") or row["mergeState"] == "pending":
                row.update(status="unknown", usage=None, mergeState="unknown", reason="CHILD_RECOVERY_REQUIRED")
        batches[batch_id] = rows
        if sum(map(len, batches.values())) > MAX_CHILDREN_PER_TASK:
            raise ValueError
    return batches


def coding_children_snapshot(run_home, run_id):
    """Read only committed redacted rows for a run with no active coordinator."""
    try:
        records = _coding_history(Path(run_home) / safe_run_component(run_id) / "coding-children", run_id)
        return [row for rows in records.values() for row in rows]
    except (OSError, ValueError, KeyError, TypeError):
        return []


class NativeCodingBatchAdapter:
    """Owner-side admission, work scheduling, settlement, and candidate handoff."""

    def __init__(self, *, session, config, publish, preflight=None):
        if not isinstance(config, NativeCodingBatchConfig) or not callable(publish):
            raise ValueError("CHILD_TRUSTED_CONFIG_INVALID")
        self._session, self._config = session, config
        self._owner = threading.get_ident()
        self._publish, self._preflight = publish, preflight
        self._directory = None
        self._lock = threading.RLock()
        self._cancel_all = threading.Event()
        self._cancel_ids = set()
        self._rows = {}
        self._history_ok = True
        self._running = False

    def _restore(self):
        try:
            run_id = self._session.run_id
            if not run_id:
                raise ValueError
            self._directory = Path(self._session.run_home) / safe_run_component(run_id) / "coding-children"
            rows = _coding_history(self._directory, run_id)
            with self._lock:
                self._rows = rows
        except (OSError, ValueError, KeyError, TypeError):
            self._history_ok = False

    def snapshot(self):
        """Redacted copy for status readers on any thread."""
        with self._lock:
            return json.loads(json.dumps([row for rows in self._rows.values() for row in rows]))

    def cancel(self, child_id=None):
        """Thread-safe signal. The Owner remains responsible for cleanup and accounting."""
        if child_id is None:
            self._cancel_all.set()
        else:
            with self._lock:
                self._cancel_ids.add(child_id)

    def _cancel_requested(self, child_id):
        with self._lock:
            return self._cancel_all.is_set() or child_id in self._cancel_ids

    def _record(self, batch_id, rows):
        _persist_coding_record(self._directory / (batch_id + ".json"), rows)
        with self._lock:
            self._rows[batch_id] = [dict(row) for row in rows]

    def _policy(self):
        session = self._session
        policy = session._current_native_path_policy()
        authority = session.core.task_authority(authority_epoch=session._epoch)
        if not authority.available or authority.projection is None:
            raise NativePathRefused("CHILD_PARENT_SCOPE_UNAVAILABLE")
        checks = (getattr(session, "autonomy", None) or {}).get("check_input_paths", {})
        protected = tuple(path for criterion in authority.projection.criteria
                          if criterion.evidence_method != "run_tests" for path in criterion.evidence_paths)
        protected += tuple(path for check in checks.values() for path in check["oracle_paths"])
        return policy, protected

    def _check_plan(self, cohort):
        from .process_isolation import IsolationConfig, SupplyManifest

        recipe = self._config.child_check
        if any(member.get("check") != recipe for member in cohort["children"]):
            raise NativePathRefused("CHILD_CHECK_POLICY_MISMATCH")
        if recipe is None:
            return None
        isolation = getattr(self._session, "process_isolation", None)
        config = getattr(isolation, "config", None)
        policy = getattr(self._session, "_isolation_policy", None)
        if (not isinstance(config, IsolationConfig) or not config.enabled or not isinstance(policy, dict)
                or recipe["timeout_s"] > policy["max_timeout_s"] or not self._session.autonomy_supply_manifest):
            raise NativePathRefused("CHILD_CHECK_ISOLATION_UNAVAILABLE")
        source = reject_reparse_segments(Path(recipe["source"]))
        workspace = Path(self._session.workspace)
        runtime = reject_reparse_segments(config.runtime_root)
        staging = reject_reparse_segments(config.staging_parent)
        if (source.is_relative_to(workspace) or source.is_relative_to(runtime) or source.is_relative_to(staging)
                or sensitive_path(source) or not stat.S_ISREG(source.lstat().st_mode)
                or runtime / "python.exe" != Path(policy["interpreter_path"])
                or not staging.is_relative_to(Path(policy["staging_root"]))
                or any(root.is_relative_to(workspace) or workspace.is_relative_to(root) for root in (runtime, staging))):
            raise NativePathRefused("CHILD_CHECK_ISOLATION_UNAVAILABLE")
        with verified_read(source, reject_reparse_segments) as stream:
            script = stream.read(_CODING_FILE_BYTES + 1)
        if len(script) > _CODING_FILE_BYTES or hashlib.sha256(script).hexdigest() != recipe["sha256"]:
            raise NativePathRefused("CHILD_CHECK_RECIPE_CHANGED")
        entries = dict(self._session.autonomy_supply_manifest)
        interpreter_sha256 = policy["interpreter_sha256"]
        if entries.pop("python.exe", None) != interpreter_sha256:
            raise NativePathRefused("CHILD_CHECK_ISOLATION_UNAVAILABLE")
        supply = SupplyManifest(interpreter_sha256, entries, str(runtime), closed=True)
        return _CodingCheckPlan(script, recipe["sha256"], recipe["timeout_s"], config, supply, threading.Lock())

    def _prepare(self, invocation, invocation_id, cohort):
        session = self._session
        members = cohort["children"]
        proposals = invocation.args.get("children")
        batch_id = cohort["batch_id"]
        if (invocation.tool_id != "delegate_coding_batch" or set(invocation.args) != {"children"}
                or cohort["parent_run_id"] != session.run_id or cohort["authority_revision"] != session._epoch
                or cohort["owner_epoch"] != session.core.owner_epoch or cohort["invocation_id"] != invocation_id
                or not re.fullmatch(r"coding-[a-f0-9]{64}", batch_id)
                or type(proposals) is not list or type(members) is not list
                or len(proposals) != len(members) or not 2 <= len(members) <= 3):
            raise NativePathRefused("CHILD_COHORT_BINDING_REQUIRED")
        if batch_id in self._rows:
            raise NativePathRefused("CHILD_ALREADY_ISSUED_REQUIRES_REVIEW")
        if sum(map(len, self._rows.values())) + len(members) > MAX_CHILDREN_PER_TASK:
            raise NativePathRefused("CHILD_LIMIT")
        policy, protected = self._policy()
        seen = set()
        baselines, bounds = [], []
        for index, (proposal, member) in enumerate(zip(proposals, members)):
            child_id = f"{batch_id}-{index}"
            if (type(proposal) is not dict or set(proposal) != {"objective", "writePaths"}
                    or type(proposal["objective"]) is not str or not proposal["objective"].strip()
                    or len(proposal["objective"]) > 4096 or type(proposal["writePaths"]) is not list
                    or not 1 <= len(proposal["writePaths"]) <= 16 or member["child_id"] != child_id
                    or member["parent_key"] != "coding-parent:" + child_id):
                raise NativePathRefused("CHILD_COHORT_BINDING_REQUIRED")
            paths = sorted(_coding_path(path) for path in proposal["writePaths"])
            for path in paths:
                if scopes_conflict({path}, seen):
                    raise NativePathRefused("CHILD_SCOPE_OVERLAP")
                seen.add(path)
            if member["paths"] != paths or member["scope_digest"] != _coding_digest(paths):
                raise NativePathRefused("CHILD_COHORT_BINDING_REQUIRED")
            baseline = _coding_snapshot(policy.workspace_root, paths, policy=policy, protected=protected)
            if member["tree"] != baseline.tree or member["base_tree_sha256"] != _coding_digest(baseline.tree):
                raise NativePathRefused("CHILD_FORK_BASE_CHANGED")
            child_bounds = ResourceBounds.model_validate(member["bounds"])
            if child_bounds.requests < 1 or child_bounds.tool_calls < 1:
                raise NativePathRefused("CHILD_BOUNDS_REFUSED")
            for limits in (self._config.model_request_bounds, self._config.tool_call_bounds):
                if any(getattr(limits, key) > value for key, value in child_bounds.model_dump().items()):
                    raise NativePathRefused("CHILD_BOUNDS_REFUSED")
            bounds.append(child_bounds)
            baselines.append(baseline)
        return baselines, bounds

    def _request(self, message, member):
        from ..abi import ViewName

        worker = member.worker
        core, method, args, kwargs = self._session.core, message.method, message.args, dict(message.kwargs)
        if method not in _CODING_REQUESTS or worker.retired.is_set():
            raise NativePathRefused("CHILD_CORE_REQUEST_REFUSED")
        if method in ("prepare_tool_budget", "reserve_budget", "dispatch_started", "authorize_action") and (
                worker.cancelled.is_set() or self._cancel_requested(worker.child_id) or time.monotonic() >= worker.deadline):
            raise NativePathRefused("CHILD_DEADLINE_OR_CANCELLED")
        if method in ("reserve_budget", "prepare_tool_budget"):
            expected = worker.model_bounds if method == "reserve_budget" else worker.tool_bounds
            if (kwargs.get("parent_reservation_id") != worker.reservation_id or kwargs.get("child_session_id") != worker.child_id
                    or kwargs.get("bounds") != expected
                    or kwargs.get("action_class") != ("model_request" if method == "reserve_budget" else "tool_call")):
                raise NativePathRefused("CHILD_CORE_BUDGET_REFUSED")
            if method == "prepare_tool_budget":
                identifier = args[0]
                actual = kwargs["actual_args"]
                if identifier == worker.check_invocation and worker.check is not None:
                    if actual != {"coding_child_check": {"recipe_sha256": worker.check.sha256}}:
                        raise NativePathRefused("CHILD_CHECK_CORE_BINDING_REFUSED")
                else:
                    relative = _coding_path(actual.get("path"))
                    if (not identifier.startswith(worker.child_id + ":v2:")
                            or not any(_coding_contains(root, relative) for root in worker.paths)):
                        raise NativePathRefused("CHILD_SCOPE_OUTSIDE_SLICE")
            operation_end = min(worker.deadline, time.monotonic() + expected.wall_seconds)
            expiry = datetime.now(timezone.utc) + timedelta(seconds=max(0, operation_end - time.monotonic()))
            kwargs["expires_at"] = expiry.strftime("%Y-%m-%dT%H:%M:%SZ")
            answer = getattr(core, method)(*args, **kwargs)
            member.reservations.add(answer.reservation_id)
            if method == "prepare_tool_budget":
                member.calls[identifier] = (kwargs["actual_args"], answer.reservation_id)
            return answer
        if method in ("dispatch_started", "settle_usage"):
            if not args or args[0] not in member.reservations:
                raise NativePathRefused("CHILD_CORE_BUDGET_REFUSED")
            if method == "dispatch_started":
                member.dispatch_claims.add(args[0])
        if method in ("authorize_action", "settle_effect"):
            request = args[0]
            action = request.action if method == "authorize_action" else request.tool
            advisory = request.invocation_id == worker.check_invocation and worker.check is not None
            if advisory:
                if (action != "run_tests" or request.effect_class != "NON_IDEMPOTENT_COMMAND"
                        or method == "settle_effect" and request.affected_paths):
                    raise NativePathRefused("CHILD_CHECK_CORE_BINDING_REFUSED")
            if (request.invocation_id not in member.calls or not advisory and action not in _CODING_TOOLS
                    or kwargs.get("authority_epoch") != worker.epoch):
                raise NativePathRefused("CHILD_CORE_TOOL_REFUSED")
            if method == "authorize_action":
                member.dispatch_claims.add(member.calls[request.invocation_id][1])
        if method in ("pending_approval_for", "tool_budget_binding", "settle_tool_usage"):
            if not args or args[0] not in member.calls:
                if method == "pending_approval_for" and args and args[0].startswith(worker.child_id + ":v2:"):
                    return None
                raise NativePathRefused("CHILD_CORE_TOOL_REFUSED")
        if method == "view" and (args[0].what is not ViewName.OBLIGATIONS or kwargs.get("authority_epoch") != worker.epoch):
            raise NativePathRefused("CHILD_CORE_VIEW_REFUSED")
        if method == "task_authority" and kwargs.get("authority_epoch") != worker.epoch:
            raise NativePathRefused("CHILD_CORE_VIEW_REFUSED")
        answer = getattr(core, method)(*args, **kwargs)
        if method == "view" and getattr(answer, "available", False):
            return answer.model_copy(update={"projection": {}})
        if method == "task_authority" and getattr(answer, "available", False):
            return answer.model_copy(update={"projection": answer.projection.model_copy(update={
                "spec_ref": worker.child_id, "criteria": (), "allowed_paths": worker.paths,
                "must_not_modify": (), "request": worker.objective})})
        if method == "settle_effect" and action == "apply_patch" and getattr(answer, "outcome", None) == "applied":
            relative = member.calls[request.invocation_id][0]["path"]
            image = _coding_snapshot(worker.stage, (relative,)).tree[relative]
            if image == "DIRECTORY":
                raise NativePathRefused("CHILD_STAGE_LOG_MISMATCH")
            member.postimages[relative] = image
        return answer

    def _pump(self, batch_id, rows, members, inbox, deadline):
        from .real_core_client_v05 import CoreV05Refused

        pending = list(members.values())
        active = {}
        rows_by_id = {row["childId"]: row for row in rows}
        next_heartbeat = 0.0
        while pending or active:
            now = time.monotonic()
            if now >= next_heartbeat:
                self._session._drain_session_boundary()
                if (self._session.execution_control in ("cancel", "pause")
                        or not self._session._heartbeat_writer()):
                    self.cancel()
                next_heartbeat = now + 0.2
            for child_id, member in tuple(active.items()):
                worker = member.worker
                if self._cancel_requested(child_id):
                    worker.interrupt_on_owner("CHILD_CANCELLED")
                elif now >= worker.deadline:
                    worker.interrupt_on_owner("CHILD_DEADLINE_EXCEEDED")
                thread_ended = not worker.thread.is_alive()
                interrupt_ended = worker.interrupt is None or not worker.interrupt.is_alive()
                cleanup_grace = 8 if worker.check_active.is_set() else 1
                if (thread_ended and interrupt_ended
                        or worker.cancel_time is not None and now >= worker.cancel_time + cleanup_grace):
                    worker.retired.set()
                    active.pop(child_id)
            while pending and len(active) < self._config.max_workers:
                member = pending.pop(0)
                worker = member.worker
                if self._cancel_requested(worker.child_id) or now >= deadline:
                    reason = "CHILD_DEADLINE_EXCEEDED" if now >= deadline else "CHILD_CANCELLED"
                    worker.interrupt_on_owner(reason)
                    worker.retired.set()
                    continue
                rows_by_id[worker.child_id]["status"] = "running"
                self._record(batch_id, rows)
                worker.start(min(deadline, now + worker.bounds.wall_seconds))
                active[worker.child_id] = member
            if active:
                try:
                    message = inbox.get(timeout=0.04)
                except Empty:
                    continue
                try:
                    member = active.get(message.child_id)
                    if member is None:
                        raise NativePathRefused("CHILD_OWNER_UNAVAILABLE")
                    message.future.set_result(self._request(message, member))
                except Exception as exc:
                    # A traceback includes Owner stack locals and could cross the
                    # mailbox with a direct reference to the Client or Session.
                    message.future.set_exception(CoreV05Refused(_coding_reason(exc, "CHILD_CORE_REQUEST_UNAVAILABLE")))

    def _close_slot(self, child_id, reservation_id):
        core = self._session.core
        closed = core.close_child_budget(child_id)
        if not closed.closed or closed.child_session_id != child_id:
            raise NativePathRefused("CHILD_USAGE_UNKNOWN")
        usage = core.close_parent_budget(reservation_id)
        if usage.outcome_certainty != "known" or usage.actual != closed.actual or usage.overrun or usage.released:
            raise NativePathRefused("CHILD_USAGE_UNKNOWN")
        return usage.actual.model_dump()

    def _finish_member(self, invocation, cohort, member, row, rows):
        worker = member.worker
        if (worker.thread is not None and (worker.thread.is_alive() or not worker.cleanup_known)
                or worker.interrupt is not None and worker.interrupt.is_alive() or not worker.interrupt_known):
            row.update(status="unknown", mergeState="unknown", reason="CHILD_CLEANUP_UNKNOWN")
            return
        try:
            # No call to Core authorize/start was entered for these reservations.
            # Core still proves their non-dispatch before their capacity is released.
            for reservation in member.reservations - member.dispatch_claims:
                zero = ResourceBounds(requests=0, tool_calls=0, tokens=0, output_bytes=0, wall_seconds=0)
                release = self._session.core.settle_usage(reservation, actual=zero, outcome_certainty="known", release=True)
                if not release.released or release.outcome_certainty != "known" or release.actual != zero:
                    raise NativePathRefused("CHILD_USAGE_UNKNOWN")
            row["usage"] = self._close_slot(worker.child_id, worker.reservation_id)
        except Exception as exc:
            row.update(status="unknown", mergeState="unknown", reason=_coding_reason(exc, "CHILD_USAGE_UNKNOWN"))
            return
        if worker.check_unknown:
            row.update(status="unknown", mergeState="unknown", reason="CHILD_CHECK_SETTLEMENT_UNKNOWN")
            return
        if worker.cancelled.is_set() or self._cancel_requested(worker.child_id):
            reason = worker.cancel_reason or "CHILD_CANCELLED"
            state = "cancelled" if reason == "CHILD_CANCELLED" else "failed"
            row.update(status=state, mergeState="rejected", reason=reason)
            return
        if worker.result is None or worker.result.outcome is not RunOutcome.RESPONSE_ENDED or not worker.log_digest:
            row.update(status="failed", mergeState="rejected", reason="CHILD_EXECUTION_FAILED")
            return
        try:
            if _coding_identity(_coding_stat(worker.stage)) != worker.identity:
                raise NativePathRefused("CHILD_STAGE_BINDING_REQUIRED")
            changes = _coding_changes(worker.stage, member.baseline, member.postimages)
            change_refs = [{**{key: value for key, value in change.items() if key != "content"},
                            "content_ref": change["path"] if change["content"] is not None else None}
                           for change in changes]
            fixed = next(value for value in cohort["children"] if value["child_id"] == worker.child_id)
            receipt = dict(**{key: cohort[key] for key in ("batch_id", "parent_run_id", "owner_epoch",
                                                          "authority_revision", "fork_seq")},
                           child_id=worker.child_id, scope_digest=fixed["scope_digest"],
                           base_tree_sha256=fixed["base_tree_sha256"], changes=change_refs,
                           diff_sha256=_coding_digest(change_refs), check_refs=list(worker.check_refs), usage=row["usage"],
                           unknown=False, child_log_digest=worker.log_digest)
            _persist_coding_record(worker.private / "receipt.json", receipt)
        except Exception as exc:
            row.update(status="failed", mergeState="rejected", reason=_coding_reason(exc, "CHILD_STAGE_UNAVAILABLE"))
            return
        row.update(status="returned", mergeState="pending", reason=None)
        self._record(cohort["batch_id"], rows)
        try:
            policy, protected = self._policy()
            current = _coding_snapshot(policy.workspace_root, worker.paths, policy=policy, protected=protected)
        except Exception:
            row.update(mergeState="rejected", reason="CHILD_MERGE_SCOPE_CHANGED")
            return
        if current.tree != member.baseline.tree or current.directories != member.baseline.directories:
            row.update(mergeState="rejected", reason="CHILD_MERGE_BASE_CHANGED")
            return
        try:
            result = self._publish(invocation=invocation, cohort=cohort, receipt=receipt, changes=changes)
            if result["status"] not in ("merged", "rejected", "unknown"):
                raise ValueError
            reason = result.get("reason")
            if reason is not None and not re.fullmatch(r"[A-Z0-9_]{1,100}", reason):
                raise ValueError
            row.update(mergeState=result["status"], reason=reason)
        except Exception:
            row.update(mergeState="unknown", reason="MERGE_RECOVERY_REQUIRED")

    def invoke(self, invocation):
        return self._outcome(invocation, [], reason="CHILD_COHORT_BINDING_REQUIRED", failed=True)

    @staticmethod
    def _outcome(invocation, rows, *, reason=None, unknown=False, failed=False, claims=None):
        public_rows = [dict(childId=row["childId"], status=row["status"], mergeState=row["mergeState"],
                            publishIsolationMode=row["publishIsolationMode"],
                            reason=row["reason"]) for row in rows]
        body = json.dumps(dict(children=public_rows, reason=reason, UNTRUSTED_CLAIM=claims or {}),
                          sort_keys=True, ensure_ascii=False)
        raw = body.encode("utf-8")
        digest = hashlib.sha256(raw).hexdigest()
        return ToolOutcome(attempt_id=invocation.attempt_id, payload=body, payload_digest=digest,
            effect_receipt="coding-batch:" + invocation.attempt_id, outcome_unknown=unknown, failed=failed,
            capture_complete=not unknown, output_bytes=len(raw), output_digest=digest)

    def invoke_authorized(self, invocation, *, invocation_id):
        from .real_core_client_v05 import CoreV05Refused

        if threading.get_ident() != self._owner or self._running or not self._history_ok:
            return self._outcome(invocation, [], reason="CHILD_OWNER_OR_HISTORY_UNAVAILABLE", failed=True)
        if not invocation_id or self._cancel_all.is_set():
            return self._outcome(invocation, [], reason="CHILD_CANCELLED" if invocation_id else "CHILD_COHORT_BINDING_REQUIRED",
                                 failed=True)
        if self._directory is None:
            self._restore()
        if not self._history_ok:
            return self._outcome(invocation, [], reason="CHILD_OWNER_OR_HISTORY_UNAVAILABLE", failed=True)
        self._running = True
        core, epoch = self._session.core, self._session._epoch
        batch_id, rows, members, slots = None, [], {}, {}
        uncertain = False
        try:
            cohort = core.coding_batch(invocation_id)
            baselines, bounds = self._prepare(invocation, invocation_id, cohort)
            batch_id = cohort["batch_id"]
            expiry = cohort.get("expires_at")
            seconds = sum(bound.wall_seconds for bound in bounds)
            if expiry:
                valid_until = datetime.fromisoformat(expiry.replace("Z", "+00:00"))
                seconds = min(seconds, (valid_until - datetime.now(timezone.utc)).total_seconds())
            deadline = time.monotonic() + seconds
            rows = [dict(runId=cohort["parent_run_id"], batchId=batch_id, childId=member["child_id"],
                         writePaths=member["paths"], status="queued", budgetLimit=bound.model_dump(),
                         usage=None, mergeState="pending", reason=None, publishIsolationMode=self._config.publish_mode)
                    for member, bound in zip(cohort["children"], bounds)]
            self._record(batch_id, rows)
            if self._preflight is not None:
                self._preflight()
            check_plan = self._check_plan(cohort)
            artifact_root = reject_reparse_segments(Path(self._session.autonomy_artifact_root))
            workspace = reject_reparse_segments(Path(self._session.workspace))
            if (not artifact_root.is_dir() or artifact_root.is_relative_to(workspace)
                    or workspace.is_relative_to(artifact_root)):
                raise NativePathRefused("CHILD_STAGE_BINDING_REQUIRED")
            scoped = cohort["children"]
            inbox = Queue(maxsize=MAX_CHILDREN_PER_TASK)
            seen_models, seen_transports = set(), set()
            for member, bound in zip(scoped, bounds):
                child_id = member["child_id"]
                if time.monotonic() >= deadline or self._cancel_all.is_set():
                    raise NativePathRefused("CHILD_CANCELLED" if self._cancel_all.is_set() else "CHILD_DEADLINE_EXCEEDED")
                uncertain = True
                slot_expiry = datetime.now(timezone.utc) + timedelta(seconds=deadline - time.monotonic())
                parent = core.reserve_budget(idempotency_key=member["parent_key"], action_class="subagent", bounds=bound,
                                             expires_at=slot_expiry.strftime("%Y-%m-%dT%H:%M:%SZ"))
                slots[child_id] = (parent.reservation_id, False)
                capabilities = ["read", "write"] if check_plan is None else ["read", "write", "command"]
                core.allocate_child_budget(reservation_id=parent.reservation_id, child_session_id=child_id,
                                           bounds=bound, capabilities=capabilities, depth=1)
                slots[child_id] = (parent.reservation_id, True)
                uncertain = False
            for member, bound, baseline, proposal in zip(scoped, bounds, baselines, invocation.args["children"]):
                child_id = member["child_id"]
                stage = artifact_root / "coding-staging" / child_id
                baseline.materialize(stage)
                private = self._directory / child_id
                reject_reparse_segments(private)
                private.mkdir(exist_ok=False)
                model = self._config.model_factory(child_id=child_id, objective=proposal["objective"])
                transport = getattr(model, "_transport", None)
                if (getattr(model, "contract_version", None) != 2 or transport is None
                        or isinstance(transport, BudgetedTransport) or model is self._session.model
                        or id(model) in seen_models or id(transport) in seen_transports
                        or transport is getattr(self._session.model, "_transport", None)):
                    raise NativePathRefused("CHILD_MODEL_ISOLATION_REQUIRED")
                seen_models.add(id(model))
                seen_transports.add(id(transport))
                worker = _CodingWorker(child_id=child_id, paths=tuple(member["paths"]), stage=stage, private=private,
                    reservation_id=slots[child_id][0], bounds=bound, model=model, model_bounds=self._config.model_request_bounds,
                    tool_bounds=self._config.tool_call_bounds, context_chars=self._config.context_chars,
                    epoch=epoch, objective=proposal["objective"], inbox=inbox, check=check_plan)
                members[child_id] = _CodingMemberRun(worker, baseline, set(), set(), {}, {})
            self._pump(batch_id, rows, members, inbox, deadline)
            claims = {}
            for row, member in zip(rows, members.values()):
                self._finish_member(invocation, cohort, member, row, rows)
                if row["status"] == "returned" and member.worker.result.public_text:
                    claims[member.worker.child_id] = member.worker.result.public_text[:1024]
                self._record(batch_id, rows)
            unknown = any(row["status"] == "unknown" or row["mergeState"] == "unknown" for row in rows)
            return self._outcome(invocation, rows, unknown=unknown, claims=claims)
        except Exception as exc:
            reason = _coding_reason(exc, "CHILD_BATCH_UNAVAILABLE")
            for row in rows:
                child_id = row["childId"]
                if row["status"] in ("running", "returned"):
                    member = members[child_id]
                    member.worker.interrupt_on_owner("CHILD_CANCELLED")
                    member.worker.retired.set()
                    uncertain = True
                    row.update(status="unknown", usage=None, mergeState="unknown", reason=reason)
                    continue
                if row["status"] != "queued":
                    continue
                usage = {key: 0 for key in ResourceBounds.model_fields}
                if child_id in slots:
                    reservation_id, allocated = slots[child_id]
                    try:
                        if allocated:
                            usage = self._close_slot(child_id, reservation_id)
                        elif isinstance(exc, CoreV05Refused):
                            core.settle_usage(reservation_id, actual=ResourceBounds(**usage), outcome_certainty="known", release=True)
                        else:
                            raise NativePathRefused("CHILD_USAGE_UNKNOWN")
                    except Exception:
                        uncertain = True
                        row.update(status="unknown", usage=None, mergeState="unknown", reason=reason)
                        continue
                row.update(status="cancelled" if reason == "CHILD_CANCELLED" else "failed", usage=usage,
                           mergeState="rejected", reason=reason)
            if batch_id is not None:
                try:
                    self._record(batch_id, rows)
                except Exception:
                    uncertain = True
            return self._outcome(invocation, rows, reason=reason, unknown=uncertain, failed=True)
        finally:
            self._running = False
