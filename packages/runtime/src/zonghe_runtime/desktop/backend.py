"""Native host composition. All Core calls belong to the single worker thread."""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass, asdict, field
from pathlib import Path
import copy
import hashlib
import json
import os
import queue
import sqlite3
import threading
import time
from datetime import datetime, timedelta, timezone
from uuid import uuid4
from typing import Any

from .contracts import DesktopRequest
from .facade import IntegratedDesktopFacade
from .service import ServiceError, empty_snapshot
from ..runtime.real_core_client_v05 import ResourceBounds


#: Bounded retries for the atomic state-file replace (see `_atomic_json`).
_REPLACE_ATTEMPTS = 5

#: The MCP operation queue is bounded for the same reason every other queue is: an unbounded
#: owner queue is an unbounded memory of unexecuted intents, and a restart would then have to
#: decide what each of them meant. Refusing at the boundary keeps that decision from existing.
_MCP_QUEUE_LIMIT = 16

#: Durable start kinds. A persisted record names the entry that created it, so a repeated
#: requestId can only ever replay the SAME intent. Historical records written before this field
#: existed have no value; they are treated as the ordinary workbench start (see
#: `_start_kind`), which is what every such record actually was.
START_KIND_WORKBENCH = "workbench.start"
START_KIND_VERIFICATION = "workbench.startVerification"

#: G04 rewind: how many workspace files an anchor may capture. Bounded so a large tree cannot
#: turn a named anchor into a snapshot library (D1 = R1 retention).
REWIND_MAX_FILES = 512
#: G02.1 -- the read-only exploration start. Same payload as `workbench.start`; the draft is a
#: discovery draft (whole-workspace read, no write capability, no checks) and the run gets the
#: `propose_scope` tool through a host.json SIBLING sidecar, never a Core HostConfig field.
START_KIND_DISCOVERY = "workbench.startDiscovery"
DISCOVERY_SIDECAR_NAME = "discovery-draft.json"


def repair_write_is_proven(session, verification, declared_check, target):
    """A stale failed check can lead to a new check after a confirmed repair."""
    from ..runtime.native_workbench import NativeWorkbenchDispatcher

    if not verification or verification.get("state") != "EVIDENCE_RECORDED":
        return False
    failed = [row for row in verification.get("checks", ()) if row.get("satisfied") is False and row.get("evidence_id")]
    if len(failed) != 1 or len(verification["checks"]) != 1:
        return False
    evidence_id = failed[0]["evidence_id"]
    previous_demand = failed[0].get("demand") or {}
    core = session.core
    try:
        receipt = core.read_native_check_feedback_v1(evidence_id=evidence_id)
        binding = receipt.reader_binding.model_dump()
        if (receipt.reader_binding != receipt.recorded_binding
                or binding["task_id"] != core.task_id or binding["run_id"] != session.run_id
                or any(binding.get(key) != value for key, value in verification["binding"].items())
                or receipt.current_policy_digest != receipt.admitted_policy_digest
                or receipt.freshness != "STALE" or receipt.finality != "FINAL_KNOWN"
                or receipt.reason != "CHECK_EVIDENCE_STALE"
                or receipt.evidence.evidence_id != evidence_id or receipt.evidence.satisfied is not False
                or receipt.demand.demand_id != previous_demand.get("demand_id")
                or receipt.demand.invocation_id != previous_demand.get("invocation_id")
                or receipt.demand.invocation_id != receipt.evidence.invocation_id
                or receipt.demand.check != previous_demand.get("check")
                or receipt.demand.check != declared_check
                or target not in {item.path for item in receipt.demand.snapshot}):
            return False
        session._current_native_path_policy().check(target, write=True)
        # This view verifies the chain, live Core owner and path scope, typed Core
        # applied settlement, known budget settlement, journal lineage and on-disk bytes.
        view = NativeWorkbenchDispatcher(session).delivery_view()
        if view["coverage"] not in {"JOURNAL_TRACKED_PATHS", "PARTIAL"}:
            return False
        log = session.log.committed_entries
        epoch = core.authority_revision
        feedback_seq = []
        for linked in log:
            entry = linked.entry
            if entry.authority_epoch != epoch or '"NATIVE_REPAIR_FEEDBACK"' not in entry.detail:
                continue
            detail = json.loads(entry.detail)
            if detail.get("event") == "NATIVE_REPAIR_FEEDBACK" and detail.get("evidence_id") == evidence_id:
                feedback_seq.append(entry.seq)
        if len(feedback_seq) != 1:
            return False
        proven = {("runtime-source-" + linked.chain_digest, linked.entry.attempt.invocation_id)
                  for linked in log if linked.entry.seq > feedback_seq[0] and linked.entry.authority_epoch == epoch
                  and linked.entry.attempt is not None and linked.entry.attempt.core_settlement is not None}
        native = dict(run_id=session.run_id, revision=epoch,
                      owner_epoch=core.owner_epoch, generation=core.engine_generation)
        for row in view["changes"]:
            change = view["bindings"].get(row["changeId"], {})
            ids, refs = row["invocationIds"], row["settlementRefs"]
            if (row["operation"] == "MODIFY" and row["state"] == "APPLIED"
                    and row["settlement"] == "SETTLED_KNOWN" and row["currentObservation"] == "MATCHES_SETTLED"
                    and change.get("taskId") == core.task_id and change.get("runId") == session.run_id
                    and change.get("nativeBinding") == native and change.get("invocationIds") == ids and change.get("path") == target
                    and ids and len(refs) == len(ids) and all(pair in proven for pair in zip(refs, ids))):
                if view["coverage"] == "JOURNAL_TRACKED_PATHS":
                    return True
                # Delivery covers file writes and may omit the original check
                # process. Only the live Core receipt can prove that one effect.
                uncovered = [linked.entry for linked in log if linked.entry.attempt is not None
                    and linked.entry.attempt.invocation_id not in ids
                    and linked.entry.attempt.effect_class not in {"PURE_READ", "IDEMPOTENT_READ"}
                    and (linked.entry.attempt.core_settlement is not None or linked.entry.attempt.phase == "STARTED")]
                if uncovered and all(entry.seq < feedback_seq[0] and entry.authority_epoch == epoch
                        and entry.attempt.invocation_id == receipt.evidence.invocation_id
                        and entry.attempt.tool_id == "run_tests"
                        and entry.attempt.effect_class == "NON_IDEMPOTENT_COMMAND" for entry in uncovered):
                    return True
    except Exception:  # Missing or inconclusive evidence cannot trigger another check.
        return False
    return False


@dataclass(frozen=True)
class TrustedRepairFixture:
    workspace: Path
    request_id: str
    prompt_sha256: str
    policy: dict

    def binds(self, request_id, payload):
        return (request_id == self.request_id
                and Path(payload["workspacePath"]).resolve() == self.workspace
                and hashlib.sha256(payload["prompt"].encode("utf-8")).hexdigest() == self.prompt_sha256)


@dataclass(frozen=True)
class NativeBackendConfig:
    core_root: Path
    runtime_root: Path
    state_root: Path
    workspace_allowlist: tuple[Path, ...]
    task_budget: ResourceBounds
    model_request_bounds: ResourceBounds
    tool_call_bounds: ResourceBounds
    capabilities: tuple[str, ...] = ("read",)
    tool_effects: tuple[tuple[str, str], ...] = ()
    tool_descriptors: dict[str, dict] = field(default_factory=dict)
    extension_packages: tuple[dict, ...] = ()
    enabled_extensions: tuple[str, ...] = ()
    test_profile: bool = False
    permission_profile: Path | None = None
    provider_service: Any = None
    native_command_config: object | None = None
    task_max_turns: int = 10
    sdk_config: object | None = None
    native_child_config: object | None = None
    native_coding_config: object | None = None
    coding_budget_policy: dict | None = None
    native_git_config: object | None = None
    native_job_config: object | None = None
    mcp_contracts: tuple = ()
    mcp_environment_recipes: dict = field(default_factory=dict,repr=False)
    mcp_credential_recipes: dict = field(default_factory=dict,repr=False)
    tool_search: bool = False
    extension_registration_revision: int = 1
    toolbridge_snapshot: dict | None = field(default=None,repr=False)
    catalog_registrations: tuple[dict, ...] = ()
    mcp_resource_settings: tuple[dict, ...] = ()
    advisory_hooks: bool = False
    advisory: Any = field(default=None, repr=False)
    #: G03.4 S3-a: the Host's Core-visible isolated-check policy, or None (OFF).
    isolated_check: dict | None = None
    repair_fixture: TrustedRepairFixture | None = None
    autonomy_mode: str | None = None
    autonomous_checks: tuple[dict, ...] = ()
    autonomy_supply_manifest: dict[str, str] = field(default_factory=dict, repr=False)
    native_file_max_bytes: int | None = None

    def __post_init__(self):
        from ..runtime.native_paths import validate_native_file_limit
        validate_native_file_limit(self.native_file_max_bytes)
        if self.autonomy_mode not in (None, 'plan', 'auto_edit', 'full_auto'):
            raise ValueError('Invalid autonomy mode')
        from ..runtime.real_core_client_v05 import HostMcpContract
        if self.repair_fixture is not None and (not self.test_profile
                or not isinstance(self.repair_fixture, TrustedRepairFixture)
                or self.repair_fixture.workspace not in tuple(Path(p).resolve() for p in self.workspace_allowlist)):
            raise ValueError("repair fixture requires an authorized test workspace")
        if any(not isinstance(c,HostMcpContract) for c in self.mcp_contracts):raise ValueError('typed MCP contracts required')
        if not self.workspace_allowlist or self.provider_service is None:
            raise ValueError("explicit workspace and provider configuration required")
        for bounds in (self.task_budget, self.model_request_bounds, self.tool_call_bounds):
            if not isinstance(bounds, ResourceBounds):
                raise ValueError("explicit finite ResourceBounds required")
        if type(self.task_max_turns) is not int or not 1 <= self.task_max_turns <= 256:
            raise ValueError("bounded task turns required")
        if self.model_request_bounds.requests != 1 or self.tool_call_bounds.tool_calls != 1:
            raise ValueError("one dispatch per explicit reservation required")
        if any(not Path(p).is_dir() for p in self.workspace_allowlist):
            raise ValueError("workspace allowlist must name existing directories")
        from ..runtime.sdk import SDKCallbackConfig
        from ..runtime.native_child import NativeChildConfig
        if self.sdk_config is not None and not isinstance(self.sdk_config,SDKCallbackConfig):
            raise ValueError("trusted SDK capability config required")
        if self.native_child_config is not None and not isinstance(self.native_child_config,NativeChildConfig):
            raise ValueError("trusted child capability config required")
        if self.native_coding_config is not None:
            from ..runtime.native_child import NativeCodingBatchConfig
            if not isinstance(self.native_coding_config, NativeCodingBatchConfig) or not self.coding_budget_policy:
                raise ValueError("trusted coding delegation capability required")
        from ..runtime.native_git import NativeGitConfig
        from ..runtime.native_jobs import NativeJobConfig
        if self.native_git_config is not None and not isinstance(self.native_git_config, NativeGitConfig):
            raise ValueError("trusted Git capability config required")
        if self.native_job_config is not None and not isinstance(self.native_job_config, NativeJobConfig):
            raise ValueError("trusted job capability config required")


def host_package_skills(extension_tools, host):
    """D4a -- the package-skill map to write into host.json, or None to leave it absent.

    The approved map is Core's read binding (identity, absolute body source, reviewed digest).
    With an extension surface the loader's enabled answer is written -- even when EMPTY, so a
    rebind after disabling every package clears an earlier map instead of inheriting it. With
    no extension surface at all, an earlier map is cleared too; a run that never had one keeps
    the field absent, so pre-D4a host.json bytes are unchanged.
    """
    if extension_tools is not None:
        return extension_tools.enabled_skill_paths()
    return {} if "package_skills" in host else None


class NativeDesktopBackend:
    def _snapshot_import(self):
        from ..runtime.extension_tool_bridge import SnapshotImport, load_registry_snapshot

        pin = self.config.toolbridge_snapshot
        if pin is None:
            return SnapshotImport("OFF")
        expiry = datetime.fromisoformat(pin["expires_at"]) if pin.get("expires_at") is not None else None
        return load_registry_snapshot(
            pin["registration_root"], pin["path"], snapshot_digest=pin["snapshot_digest"],
            versions=pin["versions"], registered_revision=pin["revision"],
            effective_revision=self.config.extension_registration_revision, expires_at=expiry,
        )

    def _catalog_review(self, contracts):
        from ..runtime.extension_tool_bridge import sanitize_catalog_schema

        rows = self.config.catalog_registrations
        if not rows:
            return ()
        snapshot = self._snapshot_import()
        index = {tool.tool_id: tool for tool in snapshot.tools}
        reviewed = {tool.action: (contract, tool) for contract in contracts for tool in contract.reviewed_tools}
        admitted = []
        for row in rows:
            evidence = index.get(row["snapshot_tool_id"])
            match = reviewed.get(row["action"])
            if evidence is None or match is None:
                continue
            contract, tool = match
            try:
                schema = sanitize_catalog_schema(tool.input_schema)
            except (ValueError, OverflowError):
                continue
            if (evidence.source_type == "mcp" and evidence.source_id == contract.resource_id
                    and evidence.canonical_name == tool.name and evidence.input_schema == schema):
                admitted.append((row["alias"], contract, tool, schema))
        return tuple(admitted)

    def _reviewed_daily_mcp(self, *, enabled):
        if not enabled:
            return ()
        contracts = tuple(c for c in self.config.mcp_contracts
                          if self._mcp_resource_enabled(c)
                          and "mcp_review" in c.startup_descriptor and not c.enable_roots
                          and (self.config.test_profile or c.endpoint_policy == "reviewed_https"
                               or c.transport == "stdio" and os.name == "nt"
                               and self.config.isolated_check and self.config.autonomy_supply_manifest))
        deferred = {row["action"] for row in self.config.catalog_registrations}
        admitted = {tool.action for _, _, tool, _ in self._catalog_review(contracts)}
        return tuple(contract.model_copy(update={"reviewed_tools": [
            tool for tool in contract.reviewed_tools if tool.action not in deferred or tool.action in admitted
        ]}) for contract in contracts)

    def _mcp_resource_enabled(self, contract):
        selected = next((row for row in self.config.mcp_resource_settings
                         if (row["extension_id"],row["resource_id"]) == (contract.extension_id,contract.resource_id)), None)
        return (contract.extension_id in self.config.enabled_extensions if selected is None
                else selected["version_id"] == contract.package_digest and selected["enabled"] is True)

    def advisory_state(self, session_id=None, *, effective_revision=None, pending_revision=None):
        from .contracts import advisory_state_view
        from ..runtime.skill_routing import advisory_components

        with self._lock:
            selected = self._snapshot.get("activeSessionId") if session_id is None else session_id
            record = self._tasks.get(selected)
            session = getattr(self._facade, "_session", None) if record and selected == self._facade_task else None
            consumer = getattr(session, "advisory_consumer", None)
            workspace = Path(record["payload"]["workspacePath"]) if record else None
            outcome = consumer.last_outcome if consumer else None
            components, turn, metrics = outcome or (advisory_components(self.config.advisory, workspace), None, None)
            return advisory_state_view(
                components, effective_revision=effective_revision, pending_revision=pending_revision,
                session_id=selected if record else None, run_id=record.get("run_id") if record else None,
                turn=turn, metrics=metrics,
            )

    def extension_ecosystem(self, *, revision, pending):
        from .contracts import extension_ecosystem_view

        facade = self._facade
        producers = {} if facade is None else {
            (producer.contract.extension_id,producer.contract.resource_id): producer
            for producer in facade.native_mcp_producers()
        }
        rows = []
        for contract in self.config.mcp_contracts:
            enabled = self._mcp_resource_enabled(contract)
            producer = producers.get((contract.extension_id,contract.resource_id))
            health = "OFF" if not enabled else "UNKNOWN"
            reason = "MCP_DISABLED" if not enabled else "UNKNOWN"
            if enabled and producer is not None and producer.review is not None:
                health, reason = producer.health, producer.health_reason
            rows.append(dict(extensionId=contract.extension_id,resourceId=contract.resource_id,
                transport=contract.transport,enabled=enabled,versionId=contract.package_digest,
                health=health,reason=reason,provenance="HOST_REVIEWED" if health in ("OFF","UNKNOWN") else "CORE_MCP"))
        session = getattr(facade, "_session", None)
        extensions = getattr(session, "extension_tools", None)
        return extension_ecosystem_view(revision=revision,pending=pending,tool_search=self.config.tool_search,
                                        snapshot=self._snapshot_import(),resources=rows,
                                        advisory_hooks=self.config.advisory_hooks,
                                        advisory_status=getattr(extensions, "last_advisory_status", "UNKNOWN"))

    def __init__(self, config: NativeBackendConfig):
        self.config = config
        self.root = Path(config.state_root).resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._snapshot = empty_snapshot("NO_SESSION")
        self._rows: list[dict] = []
        self._activity_journals = {}
        self._activity_projectors = {}
        self._activity_observer_stop = None
        self._activity_errors = {}
        self._projection = self.root / "projection.json"
        self._outcome_views = {}
        self._file_refs = {}  # Host membership, never restored from a display cache.
        self._file_action_waiters = {}  # Request-directed completion; ordinary snapshots carry no body.
        self._outcome_historical = self._projection.exists()
        self._history_root = self.root / "session-views"
        self._history_root.mkdir(exist_ok=True)
        self._control_root = self.root / "recovery-queue"
        self._control_root.mkdir(exist_ok=True)
        self._review_root = self.root / "review-queue"
        self._review_root.mkdir(exist_ok=True)
        self._review_commands = {}
        self._review_presentations = {}  # Live Host membership; never restored from disk.
        self._delivery_refs = {}
        self._review_capture_deadlines = {}
        for path in self._review_root.glob("*.json"):
            if path.stat().st_size > (1 << 20): raise ServiceError("REVIEW_RECORD_LIMIT")
            command = json.loads(path.read_bytes())
            if path.stem != hashlib.sha256(command["request_id"].encode()).hexdigest():
                raise ServiceError("REVIEW_RECORD_INVALID")
            if command.get("state") in {"QUEUED", "CLAIMED"}:
                command.update(state="UNKNOWN", code="UNKNOWN_DECISION_RESULT")
            self._review_commands[command["request_id"]] = command
        self._review_sources_root = self.root / "review-sources"
        self._review_sources_root.mkdir(exist_ok=True)
        self._queue_root = self.root / "start-queue"
        self._queue_root.mkdir(exist_ok=True)
        self._approval_root = self.root / "approval-queue"
        self._approval_root.mkdir(exist_ok=True)
        self._approval_commands = {}
        for path in self._approval_root.glob("*.json"):
            record = json.loads(path.read_text(encoding="utf-8"))
            self._approval_commands[record["request_id"]] = record
            # A crashed decision/resume is not a reason to dispatch the action again.
            # The original command and Core record remain available for diagnosis.
        if self._projection.exists():
            try:
                prior = json.loads(self._projection.read_text(encoding="utf-8"))
                self._snapshot = prior["snapshot"]
                self._rows = prior["rows"]
                self._snapshot["availability"] = dict(state="available", reason="HISTORY_READ_ONLY")
                self._snapshot["header"].update(verdict="UNKNOWN", recoveryRequired=True)
                if self._snapshot["header"].get("execution") in {"RUNNING", "STARTING"}:
                    self._snapshot["header"]["execution"] = "UNKNOWN"
            except (OSError, ValueError, KeyError):
                self._snapshot = empty_snapshot("PROJECTION_CORRUPT")
        # Accepted starts survive even a crash before the owner claims its job.
        # No recovery path dispatches them: admission/effects may be unknown.
        self._starts = {}
        for path in sorted(self._queue_root.glob("*.json")):
            record = json.loads(path.read_text(encoding="utf-8"))
            expected = "desktop-" + hashlib.sha256(record["request_id"].encode("utf-8")).hexdigest()[:24]
            if record["task_id"] != expected or record["host"]["task_id"] != expected or path.name != expected + ".json":
                raise ServiceError("TASK_RECORD_INVALID")
            self._starts[record["request_id"]] = record
            if not any(s["taskId"] == record["task_id"] for s in self._snapshot["sessions"]):
                self._snapshot["sessions"].append(dict(sessionId=record["task_id"], taskId=record["task_id"],
                    runId=None, title=record["payload"]["prompt"][:120], state="UNKNOWN", updatedAt=None))
            if self._snapshot["activeSessionId"] == record["task_id"] and not any(r["eventId"] == "intent-" + record["task_id"] for r in self._rows):
                self._rows.append(dict(eventId="intent-" + record["task_id"], kind="USER_INTENT",
                    summary=record["payload"]["prompt"], source="runtime", timestamp=None))
        if self._starts:
            self._snapshot["availability"] = dict(state="available", reason="HISTORY_READ_ONLY")
            self._snapshot["header"].update(verdict="UNKNOWN", recoveryRequired=True)
            self._update_timeline_locked()
        self._snapshot.setdefault("pendingReviews", [])
        self._snapshot.setdefault("criteria", [])
        self._snapshot.setdefault("pendingDraft", None)
        self._snapshot.setdefault("verification", None)
        self._snapshot.setdefault("fileRead",None)
        self._snapshot.pop("fileAction", None)  # No persisted preview body or action authority.
        self._snapshot.setdefault("rollback",None)
        self._tasks = {record["task_id"]: record for record in self._starts.values()}
        for record in self._tasks.values():
            state = record.get('autonomy', {})
            candidate = self._tasks.get(state.get('brief_task_id'))
            if candidate and candidate.get('confirmed_autonomy_request') and state.get('phase') == 'BRIEF_READY':
                state.update(phase='BRIEF_ACCEPTED', next_session_id=candidate['task_id'], terminal_reason=None)
                self._write_start_locked(record)
        self._workbench_root=self.root/"workbench-queue"
        self._workbench_root.mkdir(exist_ok=True)
        self._workbench_commands={}
        for path in self._workbench_root.glob("*.json"):
            if path.stat().st_size>65536:raise ServiceError("WORKBENCH_RECORD_LIMIT")
            record=json.loads(path.read_bytes())
            self._workbench_commands[record["request_id"]]=record
        # A durable MCP operation is history after a crash, exactly like every other durable
        # record here: it is loaded so its state can be shown, and never re-dispatched. An
        # operation whose effect may be unknown must not be re-driven by a restart.
        self._mcp_root=self.root/"mcp-queue"
        self._mcp_root.mkdir(exist_ok=True)
        self._mcp_commands={}
        for path in self._mcp_root.glob("*.json"):
            if path.stat().st_size>65536:raise ServiceError("MCP_RECORD_LIMIT")
            record=json.loads(path.read_bytes())
            self._mcp_commands[record["request_id"]]=record
        self._inspector_cache={}
        self._inspector_pending={}
        self._inspector_results={}
        self._inspector_version=0
        selected = self._tasks.get(self._snapshot.get("activeSessionId"))
        if selected and selected.get('autonomy'):
            self._project_autonomy_locked(selected)
        if selected and selected.get("state") == "WAITING_DRAFT":
            self._snapshot["header"].update(execution="WAITING_FOR_CONFIRMATION", recoveryRequired=False)
            self._snapshot["pendingDraft"] = self._pending_draft_locked(selected)
        self._facade = None
        self._facade_task = None
        self._busy = False
        self._closed = False
        self._close_done = threading.Event()
        self._close_error = None
        self._closing_session = None
        self._closing_owned_refs = ()
        self._stream_row = None
        self._stream_persisted_at = 0.0
        self._holder = "native-desktop-" + uuid4().hex
        self._runtime_instance_id=uuid4().hex
        self._staged_images = {}
        self._task_images = {}
        self._jobs = queue.Queue()
        # Start records commit before the display cache. A crash between those
        # writes must still restore the newer failure, without Core or any replay.
        selected = self._tasks.get(self._snapshot.get("activeSessionId"))
        if selected and selected.get("outcome_version") == 1:
            self._outcome_historical = True
            if selected.get("review_sample"):
                self._project_review_batch_locked(selected, selected["review_sample"], historical=True)
            termination = selected.get("termination", {})
            if termination:
                self._snapshot["header"].update(execution="UNKNOWN", verdict="UNKNOWN",
                    terminationReason=termination.get("reason"), responseEnded=selected.get("response_ended", False))
                for row in self._rows:
                    if row.get("kind") == "assistant_stream" and not row.get("summary"):
                        row.update(summary="未取得可显示的模型回复；请求结果未知，未自动重试。", responseState="UNAVAILABLE")
            for summary in self._snapshot["sessions"]:
                if summary.get("taskId") == selected["task_id"]:
                    summary["state"] = self._snapshot["header"].get("execution") or "UNKNOWN"
            self._refresh_outcome_locked()
            self._update_timeline_locked()
        self._worker = threading.Thread(target=self._work, name="zonghe-native-owner", daemon=True)
        self._worker.start()

    def ensure_preflight_idle(self):
        with self._lock:
            return not self._closed and not self._busy

    def handle(self, request: DesktopRequest):
        if request.method in {"workbench.captureReview", "workbench.presentReview"}:
            return self._queue_review_capture(request)
        if request.method == "workbench.fileAction":
            # This operation waits for the owner; its own queue method owns the
            # short lock section. Holding the outer lock would starve completion.
            return self._queue_file_action(request)
        with self._lock:
            if self._closed and request.method not in {"workbench.snapshot", "workbench.timeline"}:
                raise ServiceError("HOST_CLOSED")
            return self._handle(request)

    def read_autonomy_command_receipt(self, request: DesktopRequest):
        """Read a committed Host receipt without queuing work or reapplying a decision."""
        with self._lock:
            if request.method == 'workbench.acknowledgeDelivery':
                record = self._tasks.get(request.payload['sessionId'], {})
                receipt = record.get('delivery_acknowledgement')
                if receipt == dict(request_id=request.request_id, payload=request.payload):
                    return dict(accepted=True, requestId=request.request_id,
                                deliveryId=request.payload['deliveryId'], acknowledged=True)
            elif request.method in {'workbench.setDraftAutonomy', 'workbench.confirmDraft'}:
                record = self._tasks.get(request.payload['draftId'], {})
                if request.method == 'workbench.setDraftAutonomy':
                    receipt = record.get('set_autonomy_request')
                    if receipt and (receipt['id'], receipt['payload']) == (request.request_id, request.payload):
                        return copy.deepcopy(receipt['result'])
                elif record.get('autonomy_decision') == dict(id=request.request_id, payload=request.payload):
                    return dict(accepted=True, requestId=request.request_id, applied=False)
        return None

    def _image_target(self, payload):
        target = payload.get("sessionId")
        if target is None:
            raw = Path(payload["workspacePath"])
            from ..runtime.native_paths import NativePathRefused, reject_reparse_segments
            try:
                if not raw.is_absolute():
                    raise ValueError()
                workspace = reject_reparse_segments(raw)
            except (ValueError, OSError, NativePathRefused):
                raise ServiceError("IMAGE_PATH_REFUSED") from None
        else:
            record = self._tasks.get(target)
            if record is None:
                raise ServiceError("UNKNOWN_SESSION")
            workspace = Path(record["payload"]["workspacePath"])
        if workspace not in tuple(Path(root).resolve() for root in self.config.workspace_allowlist):
            raise ServiceError("WORKSPACE_NOT_AUTHORIZED")
        return workspace, target

    def _require_vision_provider(self):
        capability = getattr(getattr(self.config.provider_service, "config", None), "vision_deployment", None)
        if not callable(capability) or capability() is None:
            raise ServiceError("PROVIDER_VISION_UNSUPPORTED")

    def _expire_images(self):
        now = time.monotonic()
        self._staged_images = {key: row for key, row in self._staged_images.items() if row[0] > now}
        self._task_images = {key: row for key, row in self._task_images.items() if row[0] > now}

    def _stage_images(self, payload):
        from ..runtime.native_paths import ImageRefused, stage_local_images

        self._require_vision_provider()
        workspace, target = self._image_target(payload)
        self._expire_images()
        staged_bytes = sum(len(row[3].data) for row in self._staged_images.values())
        waiting_bytes = sum(len(image.data) for _, images in self._task_images.values() for image in images)
        if (len(self._staged_images) + len(payload["paths"]) > 32 or staged_bytes + waiting_bytes >= 8 << 20):
            raise ServiceError("IMAGE_STAGING_LIMIT")
        try:
            batch = stage_local_images(workspace, payload["paths"], payload["sourceKind"],
                                       thumbnail=payload["sourceKind"] == "desktop")
        except ImageRefused as exc:
            raise ServiceError(str(exc)) from None
        if staged_bytes + waiting_bytes + sum(len(image.data) for image, _ in batch) > 8 << 20:
            raise ServiceError("IMAGE_STAGING_LIMIT")
        deadline = time.monotonic() + 600
        result = []
        for image, thumbnail in batch:
            self._staged_images[image.metadata["attachmentId"]] = (deadline, workspace, target, image)
            result.append(dict(metadata=copy.deepcopy(image.metadata),
                               **({"thumbnail": list(thumbnail)} if thumbnail is not None else {})))
        return dict(images=result)

    def _image_submission(self, request):
        handles = request.payload.get("imageAttachmentsV1")
        if handles is None:
            return (), None
        self._require_vision_provider()
        self._expire_images()
        workspace, target = self._image_target(request.payload if request.method == START_KIND_WORKBENCH
                                               else request.payload["payload"])
        rows = [self._staged_images.get(handle) for handle in handles]
        if any(row is None or row[1:3] != (workspace, target) for row in rows):
            raise ServiceError("ATTACHMENT_RESELECT_REQUIRED")
        images = tuple(row[3] for row in rows)
        if sum(len(image.data) for image in images) > 1 << 20:
            raise ServiceError("IMAGE_BYTE_LIMIT")
        return images, min(row[0] for row in rows)

    def attachment_receipt_metadata(self, request, previous):
        """Resolve replay identity without consuming any Host handle."""
        with self._lock:
            handles = request.payload["imageAttachmentsV1"]
            if previous and handles == [row["attachmentId"] for row in previous]:
                return previous
            images, _ = self._image_submission(request)
            return [image.metadata for image in images]

    def _consume_image_handles(self, images):
        for image in images:
            self._staged_images.pop(image.metadata["attachmentId"], None)

    def _remember_initial_images(self, record, images, expires):
        if images:
            record["attachments"] = [copy.deepcopy(image.metadata) for image in images]
            record["initial_attachments"] = [image.metadata["attachmentId"] for image in images]
            self._task_images[record["task_id"]] = expires, images
            self._consume_image_handles(images)

    def _pending_initial_images(self, record):
        if not record.get("initial_attachments") or record.get("run_id"):
            return None
        self._expire_images()
        batch = self._task_images.get(record["task_id"])
        if batch is None:
            raise ServiceError("ATTACHMENT_RESELECT_REQUIRED")
        return batch

    def _handle(self, request: DesktopRequest):
        if request.method.startswith("workbench.activity"):
            p = request.payload
            journal, projection = self._activity_for(p["sessionId"])
            if p["sessionId"] == self._snapshot.get("activeSessionId"):
                projection.legacy(self._rows)
            try:
                if request.method == "workbench.activitySnapshot":
                    return journal.snapshot(before_sequence=p.get("beforeSequence"), limit=p.get("limit", 100))
                if request.method == "workbench.activityEvents":
                    page = journal.events(p["afterSequence"], limit=p.get("limit", 100))
                    page["active"] = self._snapshot.get("activeSessionId") == p["sessionId"] and self._snapshot["header"].get("execution") in {"RUNNING", "STARTING", "WAITING_FOR_APPROVAL", "WAITING_FOR_INPUT"}
                    if journal.persistence_error:
                        page["error"] = journal.persistence_error
                    return page
                return dict(item=journal.preference(p["itemId"], p["expanded"]))
            except ValueError as exc:
                raise ServiceError(str(exc)) from None
        p, method = request.payload, request.method
        if method == "workbench.stageImages":
            return self._stage_images(p)
        if method == "workbench.releaseImages":
            for handle in p["imageAttachmentsV1"]:
                self._staged_images.pop(handle, None)
            return dict(released=True)
        if method == "workbench.snapshot":
            with self._lock:
                self._expire_review_batch_locked()
                result=copy.deepcopy(self._snapshot)
                task=result.get("activeSessionId")
                selected = self._tasks.get(task)
                if selected and selected.get("attachments"):
                    result["attachments"] = copy.deepcopy(selected["attachments"])
                if selected and (telemetry := self._cache_telemetry_locked(task)) is not None:
                    result["cacheTelemetry"] = telemetry
                if selected and selected.get("state") == "WAITING_DRAFT":
                    result["pendingDraft"] = self._pending_draft_locked(selected)
                if selected and selected.get('delivery_review'):
                    result['deliveryReview'] = self._delivery_summary(selected, verify_current=True)
                    if result['deliveryReview']['currentValidity'] != 'CURRENT':
                        result['header']['verdict'] = 'UNKNOWN'
                result["inspectionQueries"]=[copy.deepcopy(value) for key,value in self._inspector_results.items() if key[0]==task]
                # The refs are computed on READ, not only on publish: while a transfer is in
                # flight the owner thread is inside the dispatch and cannot publish anything,
                # and that in-flight window is exactly when a consumer needs the ref in order to
                # cancel. This is a read of the producer's own in-memory state -- no Core call,
                # no authority, and it cannot start or change anything.
                result["mcpRefs"]=self._mcp_refs()
                if selected is not None and selected.get('run_id') == result['header'].get('runId'):
                    children = self._coding_children_locked(selected)
                    if children:
                        result["codingChildren"] = children
                result["pendingApprovals"] = self._actionable_approvals_locked(result["pendingApprovals"], task)
                result["approvalDecisions"] = self._approval_decisions_locked(task)
                self._outcome_page_locked(result, p.get("outcomeCursor"))
                self._filter_file_refs_locked(result)
                return result
        if method == "workbench.timeline":
            cursor, limit = p.get("cursor", 0), p.get("limit", 100)
            with self._lock:
                rows = copy.deepcopy(self._rows[cursor:cursor + limit])
                more = cursor + len(rows) < len(self._rows)
            return dict(rows=rows, cursor=cursor, nextCursor=cursor + len(rows) if more else None, hasMore=more)
        if method == "settings.providers":
            items = [dict(providerId=o.provider_id, name=o.name, model=o.model, protocol=getattr(o, "protocol", None),
                          configured=o.configured, selected=o.selected) for o in self.config.provider_service.catalogue()]
            declaration = getattr(getattr(self.config.provider_service, "config", None), "vision_deployment", None)
            enabled = callable(declaration) and declaration() is not None
            return dict(available=True, items=items, reason=None, vision=dict(available=enabled,
                        reason=None if enabled else "PROVIDER_VISION_UNSUPPORTED"))
        if method == "settings.capabilities":
            configured = {
                "execution": ("任务执行", True), "inbox": ("运行中补充", True),
                "activity_stream_v1": ("活动时间线", True),
                "approval": ("操作审批", True), "fork": ("会话分叉", True),
                "artifact": ("输出读回", True), "read": ("工作区读取", "read" in self.config.capabilities),
                "write": ("文件修改", "write" in self.config.capabilities),
                "command": ("受信命令", self.config.native_command_config is not None),
                "verification": ("验收检查", self.config.native_command_config is not None),
                "sdk": ("代码与工具回调", self.config.sdk_config is not None),
                "subagent": ("受限子代理", self.config.native_child_config is not None),
                "extensions": ("扩展包", bool(self.config.extension_packages)),
                "git": ("Git 查询", getattr(self.config, "native_git_config", None) is not None),
                "jobs": ("后台进程", getattr(self.config, "native_job_config", None) is not None),
            }
            return dict(available=True, items=[dict(id=key, name=name, available=present,
                reason=None if present else "此能力尚未配置") for key, (name, present) in configured.items()])
        if method == "workbench.select":
            return self._select(p["sessionId"])
        if method == "workbench.updateDraftFileReview":
            return self._update_draft_file_review(request)
        if method == "workbench.confirmDraft":
            return self._confirm_draft(request)
        if method == 'workbench.taskStatus':
            with self._lock:
                return self._task_status_locked(p['sessionId'])
        if method == 'workbench.setDraftAutonomy':
            return self._set_draft_autonomy(request)
        if method == 'workbench.presentDeliveryReview':
            return self._present_delivery(p)
        if method == 'workbench.acknowledgeDelivery':
            return self._acknowledge_delivery(request)
        if method == "workbench.ingestProposal":
            return self._ingest_discovery_proposal(request)
        if method == "workbench.verify":
            return self._queue_verification(request)
        if method == "workbench.fork" or (method == "workbench.control" and p["verb"] == "fork"):
            return self._create_related_task(request, "fork")
        if method == "workbench.submitMessage" and p["kind"] == "follow_up":
            return self._create_related_task(request, "follow_up")
        if method == "workbench.submitMessage" and "imageAttachmentsV1" in p and (
                self._facade_task != p["payload"]["sessionId"] or self._snapshot["header"].get("recoveryRequired")):
            raise ServiceError("ATTACHMENT_RESELECT_REQUIRED")
        if method in {"workbench.start", "workbench.startVerification", "workbench.startDiscovery"}:
            verification_only = method == "workbench.startVerification"
            discovery = method == "workbench.startDiscovery"
            start_kind = (START_KIND_VERIFICATION if verification_only
                          else START_KIND_DISCOVERY if discovery else START_KIND_WORKBENCH)
            workspace = Path(p["workspacePath"]).resolve()
            if workspace not in tuple(Path(x).resolve() for x in self.config.workspace_allowlist):
                raise ServiceError("WORKSPACE_NOT_AUTHORIZED")
            if verification_only and self.config.native_command_config is None:
                # A verification-only task is a run with no model and exactly one declared
                # check. Without a trusted command configuration there is nothing that could
                # ever satisfy it, and starting it would be an admission nobody can close.
                raise ServiceError("COMMAND_NOT_CONFIGURED")
            with self._lock:
                previous = self._starts.get(request.request_id)
                if previous is not None:
                    # Same requestId must mean the same INTENT: same start method and same
                    # payload. Answering a `start` with a verification task receipt (or the
                    # reverse) would alias two different tasks under one id.
                    if previous["payload"] != p or previous.get('entry_method', self._start_kind(previous)) != start_kind:
                        raise ServiceError("REQUEST_CONFLICT")
                    return self._start_reply(previous)
                if self._has_native_live_jobs():raise ServiceError('NATIVE_JOBS_ACTIVE')
                if self._busy:
                    raise ServiceError("SESSION_IN_USE")
                self._preflight_target_locked(request)
                images, expires = self._image_submission(request)
                mode = p.get('autonomyMode', self.config.autonomy_mode) if method == START_KIND_WORKBENCH else None
                record = self._make_start_record(request, discovery=discovery,
                                                 natural_request=not verification_only and not discovery, autonomy_mode=mode)
                record["start_kind"] = start_kind
                if mode is not None:
                    record['entry_method'] = method
                if verification_only:
                    # The v1 policy can only be minted while this record has no run id
                    # (`_bind_facade` refuses READMIT_REQUIRED afterwards), and it must be
                    # minted from a declaration that actually exists. Both conditions are
                    # checked here, before anything durable is written.
                    if not record.get("verification_phase_candidate"):
                        raise ServiceError("NO_DECLARED_VERIFICATION")
                    record["verification_only"] = True
                    record["start_kind"] = START_KIND_VERIFICATION
                self._archive_selected_locked()
                self._remember_initial_images(record, images, expires)
                self._write_start_locked(record)
                self._starts[request.request_id] = record
                self._tasks[record["task_id"]] = record
                self._busy = True
                prior_sessions = self._snapshot["sessions"]
                self._snapshot = empty_snapshot("CORE_ADMISSION_PENDING")
                self._snapshot["header"]["execution"] = "STARTING"
                self._snapshot["header"]["taskId"] = record["task_id"]
                self._snapshot["activeSessionId"] = record["task_id"]
                self._snapshot["workspace"] = dict(path=str(workspace), displayName=workspace.name)
                self._snapshot["lineage"] = copy.deepcopy(record.get("lineage"))
                self._snapshot["sessions"] = prior_sessions + [dict(sessionId=record["task_id"], taskId=record["task_id"], runId=None,
                    title=p["prompt"][:120], state="QUEUED", updatedAt=None)]
                self._rows = [dict(eventId="intent-" + record["task_id"], kind="USER_INTENT", summary=p["prompt"], source="runtime", timestamp=None)]
                self._project_autonomy_locked(record)
                self._update_timeline_locked()
                self._persist_projection_locked()
            self._jobs.put(("verification_start" if verification_only else "start", request))
            return self._start_reply(record)
        if method == "workbench.approve":
            with self._lock:
                previous = self._approval_commands.get(request.request_id)
                if previous is not None:
                    if previous["payload"] != p:
                        raise ServiceError("REQUEST_CONFLICT")
                    return dict(accepted=True, requestId=request.request_id, state="ACKNOWLEDGED", applied=False)
                task_id = self._snapshot["activeSessionId"]
                if any(record.get("task_id") == task_id and record["payload"]["requestId"] == p["requestId"]
                       for record in self._approval_commands.values()):
                    raise ServiceError("UNKNOWN_APPROVAL")
                pending = {row["requestId"] for row in self._actionable_approvals_locked(
                    self._snapshot["pendingApprovals"], task_id)}
                if p["requestId"] not in pending:
                    raise ServiceError("UNKNOWN_APPROVAL")
                if self._snapshot["header"].get("execution") in {"CANCELLED", "FAILED", "BLOCKED", "UNKNOWN", "PAUSED"}:
                    raise ServiceError("APPROVAL_NOT_ACTIONABLE")
                if self._closed:
                    raise ServiceError("NO_SESSION")
                target = self._tasks.get(self._snapshot["activeSessionId"])
                if target is None:
                    raise ServiceError("NO_SESSION")
                self._guard_start_record(target)
                record = dict(request_id=request.request_id, payload=copy.deepcopy(p), task_id=target["task_id"])
                self._record_approval_state_locked(record, "QUEUED")
                self._busy = True
            self._jobs.put(("approval", request))
            return dict(accepted=True, requestId=request.request_id, state="ACKNOWLEDGED", applied=False)
        if method == "workbench.decideReview":
            return self._queue_display_decision(request)
        if method == "workbench.reviewOutput":
            with self._lock:
                if p["decision"] == "accept":
                    raise ServiceError("REVIEW_DISPLAY_BINDING_REQUIRED")
                target = next((r for r in self._snapshot.get("reviewAlignment", [])
                    if r.get("reviewId") == p["reviewId"]), None)
                if target is None or target.get("canReject") is not True:
                    raise ServiceError("REVIEW_CURRENT_TARGET_UNAVAILABLE")
                if any(r.get("task_id") == self._snapshot["activeSessionId"]
                       and r["payload"]["reviewId"] == p["reviewId"]
                       and r.get("state") in {"QUEUED", "CLAIMED", "DECIDED", "UNKNOWN"}
                       for r in self._review_commands.values()):
                    raise ServiceError("REVIEW_DECISION_ALREADY_SUBMITTED")
                if p["reviewId"] not in {r["reviewId"] for r in self._snapshot.get("pendingReviews", [])}:
                    raise ServiceError("UNKNOWN_REVIEW")
                if self._facade is None or self._facade_task != self._snapshot["activeSessionId"]:
                    raise ServiceError("RECOVERY_REQUIRED")
                record = dict(request_id=request.request_id, payload=copy.deepcopy(p), task_id=self._facade_task,
                    state="QUEUED", target=copy.deepcopy(target))
                path = self._review_root / (hashlib.sha256(request.request_id.encode()).hexdigest() + ".json")
                if path.exists():
                    raise ServiceError("OUTCOME_UNKNOWN")
                self._atomic_json(path, record)
                self._review_commands[request.request_id] = record
                task = self._tasks[self._facade_task]
                self._record_review_unknown_locked(task, request.request_id, p["reviewId"], p["decision"], "DECISION_SUBMISSION_PENDING")
                self._project_review_batch_locked(task, task["review_sample"])
                self._persist_projection_locked()
                self._busy = True
                self._jobs.put(("review", request))
                return dict(accepted=True, requestId=request.request_id, state="ACKNOWLEDGED", applied=False)
        if method == "workbench.refreshReviews":
            if p["sessionId"] != self._snapshot.get("activeSessionId"):
                raise ServiceError("REVIEW_SESSION_MISMATCH")
            if self._facade is None or self._facade_task != p["sessionId"]:
                raise ServiceError("RECOVERY_REQUIRED")
            if self._busy:
                raise ServiceError("SESSION_IN_USE")
            self._busy = True
            self._jobs.put(("refresh_reviews", request))
            return dict(accepted=True, requestId=request.request_id, state="ACKNOWLEDGED", applied=False)
        if method == "workbench.readArtifact":
            return self._read_artifact(p)
        if method == "workbench.fileAction":
            return self._queue_file_action(request)
        if method == "workbench.reviewChangeProjection":
            return self._review_change_projection(p)
        if method in {"workbench.files","workbench.changes","workbench.rollbackPreview"}:
            return self._query_inspector(request)
        if method == "workbench.rewind":
            return self._rewind(request)
        if method in {"workbench.readFile","workbench.rollback"}:
            return self._queue_workbench(request)
        if method == "workbench.mcpOperation":
            return self._queue_mcp_operation(request)
        if method == "workbench.terminalOperation":
            # G11 B5 -- the CLI's path to the session's terminal handle. The facade is the only
            # RuntimeSession holder, so the verbs resolve there; the refusals are typed codes in
            # the reply (TERMINAL_*), not ServiceErrors, because "no terminal open" and "stdin
            # disabled" are ordinary operator-visible states rather than Host faults.
            facade = self._facade
            if facade is None or self._facade_task != self._snapshot.get("activeSessionId"):
                raise ServiceError("RECOVERY_REQUIRED")
            return facade.terminal_operation(
                action=p["action"], request_id=request.request_id,
                content=p.get("content", ""), cursor=p.get("cursor", 0),
                limit=p.get("limit", 1000), argv=p.get("argv", ()),
                terminal_id=p.get("terminalId", ""))
        if method == "workbench.control" and p["verb"] == "resume":
            with self._lock:
                selected = self._tasks.get(self._snapshot["activeSessionId"])
                if selected:
                    self._guard_start_record(selected)
                    if selected.get("termination", {}).get("reason") == "MODEL_REQUEST_FAILED_OR_UNKNOWN":
                        raise ServiceError("MODEL_OUTCOME_UNKNOWN_NO_REPLAY")
                    if selected.get('autonomy'):
                        self._guard_autonomy_lease(selected)
                        phase = selected['autonomy']['phase']
                        child = self._tasks.get(selected['autonomy'].get('next_session_id'))
                        if phase == 'BRIEF_ACCEPTED' and child and child['state'] == 'QUEUED' and not child.get('run_id'):
                            if self._busy:
                                raise ServiceError('SESSION_IN_USE')
                            self._guard_start_record(child)
                            child['lineage'] = dict(kind='autonomy', parentTaskId=selected['task_id'], parentRunId=selected['run_id'])
                            self._write_start_locked(child)
                            self._busy = True
                            self._jobs.put(('related_start', DesktopRequest(child['request_id'], START_KIND_WORKBENCH, child['payload'])))
                            return dict(accepted=True, requestId=request.request_id, state='ACKNOWLEDGED', applied=False)
                        if phase in {'BRIEF_READY', 'BRIEF_ACCEPTED', 'DELIVERED', 'DELIVERED_UNVERIFIED', 'READ_COMPLETE', 'REFUSED', 'CANCELLED'} and not selected.get('workbench_request_id'):
                            raise ServiceError('TASK_ENDED_NEW_ADMISSION_REQUIRED')
                        return self._queue_recovery_locked(request)
                review_only = self._completed_review_request(selected)
                verification_only = bool(selected and selected.get("verification_request_id"))
                if not verification_only and not review_only and (self._snapshot["header"].get("responseEnded") or self._snapshot["header"].get("execution") in {"CANCELLED", "FINISHED", "FAILED"}):
                    raise ServiceError("TASK_ENDED_NEW_ADMISSION_REQUIRED")
                if review_only or self._snapshot["header"].get("recoveryRequired") or self._facade_task != self._snapshot["activeSessionId"]:
                    return self._queue_recovery_locked(request)
        facade = self._facade
        if facade is None:
            raise ServiceError("NO_SESSION")
        if self._facade_task != self._snapshot["activeSessionId"]:
            raise ServiceError("RECOVERY_REQUIRED")
        if method == "workbench.submitAnswer":
            kind, content, question, verb = "answer", p["answer"], p["questionId"], ""
        elif method == "workbench.control":
            kind, content, question, verb = "control", p["verb"], "", p["verb"]
        elif method == "workbench.submitMessage":
            kind, content = p["kind"], p["content"]
            question, verb = p.get("payload", {}).get("question_id", ""), p.get("payload", {}).get("verb", "")
            if kind == 'steer':
                with self._lock:
                    task = self._tasks[self._facade_task]
                    named = (p.get('payload') or {}).get('sessionId')
                    if named is not None and named != task['task_id']:
                        raise ServiceError('STEERING_SESSION_MISMATCH')
                    if task.get('autonomy'):
                        if named is None:
                            raise ServiceError('TARGET_SESSION_REQUIRED')
                        if task['autonomy']['phase'] not in {'EXECUTING', 'PLANNING', 'VERIFYING', 'REPAIRING', 'WAITING_FOR_APPROVAL', 'WAITING_FOR_INPUT', 'PAUSED'}:
                            raise ServiceError('TASK_ENDED_NEW_ADMISSION_REQUIRED')
        else:
            raise ServiceError("UNKNOWN_METHOD")
        images, expires = self._image_submission(request)
        if images:
            rows = self._tasks[self._facade_task].get("attachments", []) + [image.metadata for image in images]
            if (len(rows) > 8 or sum(row["byteSize"] for row in rows) > 2 << 20
                    or sum(row["width"] * row["height"] for row in rows) > 32_000_000):
                raise ServiceError("IMAGE_TASK_LIMIT")
        receipt = facade.submit_message(kind=kind, content=content, request_id=request.request_id,
                                       question_id=question, control_verb=verb,
                                       **({"image_batch": (expires, images)} if images else {}))
        if not receipt.accepted:
            raise ServiceError("INBOX_REFUSED")
        if images:
            task = self._tasks[self._facade_task]
            task["attachments"] = copy.deepcopy(rows)
            self._write_start_locked(task)
            self._consume_image_handles(images)
        with self._lock:
            self._busy = True
            self._jobs.put(("boundary", None))
        return {**asdict(receipt), "state": "ACKNOWLEDGED", "applied": False}

    @staticmethod
    def _atomic_json(path, value):
        temp = path.with_suffix(".tmp")
        with temp.open("w", encoding="utf-8", newline="") as output:
            json.dump(value, output, ensure_ascii=False)
            output.flush()
            os.fsync(output.fileno())
        # A delete-then-replace retry, never an in-place rewrite: on Windows a reader that is
        # still holding the previous file open (an antivirus scan, a diagnostic tail, another
        # process mapping the state root) makes os.replace fail with a sharing violation even
        # though the write itself succeeded. Retrying the same atomic replace a bounded number of
        # times keeps the durability contract (the replacement is still all-or-nothing) without
        # turning a transient sharing conflict into a lost admission record.
        for attempt in range(_REPLACE_ATTEMPTS):
            try:
                os.replace(temp, path)
                break
            except PermissionError:
                if attempt == _REPLACE_ATTEMPTS - 1:
                    raise
                time.sleep(0.05 * (attempt + 1))
        if os.name != "nt":
            fd = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)

    def _write_start_locked(self, record):
        self._atomic_json(self._queue_root / (record["task_id"] + ".json"), record)

    def _write_approval_locked(self, record):
        token = hashlib.sha256(record["request_id"].encode("utf-8")).hexdigest()
        self._atomic_json(self._approval_root / (token + ".json"), record)

    def _approval_decisions_locked(self, task_id):
        """Consumer command receipts, not a second copy of Core authorization."""
        return [dict(requestId=record["payload"]["requestId"], commandId=record["request_id"],
            decision=record["payload"]["decision"], state=record["state"],
            coreStatus=record.get("core_status"), code=record.get("code"),
            acceptedAt=record.get("accepted_at"), claimedAt=record.get("claimed_at"),
            settledAt=record.get("settled_at")) for record in self._approval_commands.values()
            if record.get("task_id") == task_id]

    def _actionable_approvals_locked(self, tickets, task_id):
        submitted = {record["payload"]["requestId"] for record in self._approval_commands.values()
            if record.get("task_id") == task_id}
        now = datetime.now(timezone.utc)
        result = []
        for ticket in tickets:
            if ticket.get("status") != "PENDING" or ticket["requestId"] in submitted:
                continue
            try:
                expiry = datetime.fromisoformat(ticket["expiresAt"].replace("Z", "+00:00"))
                if expiry.tzinfo is not None and expiry > now:
                    result.append(ticket)
            except (AttributeError, KeyError, TypeError, ValueError):
                continue
        return result

    def _record_approval_state_locked(self, record, state, *, core_status=None, code=None):
        """Withdraw a submitted ticket before any blocking continuation, including pump jobs."""
        with self._lock:
            now = datetime.now(timezone.utc).isoformat()
            record["state"] = state
            record[{"QUEUED": "accepted_at", "CLAIMED": "claimed_at"}.get(state, "settled_at")] = now
            if core_status is not None:
                record["core_status"] = core_status
            if code is not None:
                record["code"] = code
            self._write_approval_locked(record)
            self._approval_commands[record["request_id"]] = record
            if self._snapshot.get("activeSessionId") == record.get("task_id"):
                self._snapshot["pendingApprovals"] = self._actionable_approvals_locked(
                    self._snapshot["pendingApprovals"], record["task_id"])
                self._snapshot["approvalDecisions"] = self._approval_decisions_locked(record["task_id"])
                self._snapshot["revision"] = str(int(self._snapshot["revision"]) + 1)
                summary = (str(code) if state == "REFUSED" else record["payload"]["requestId"] + ": " + str(core_status)
                    if state == "DECIDED" else record["request_id"] + ": " + record["payload"]["requestId"])
                self._rows.append(dict(eventId="approval-command-" + uuid4().hex,
                    kind="APPROVAL_" + state, summary=summary,
                    source="runtime" if state in {"QUEUED", "CLAIMED"} else "core", timestamp=now))
                self._update_timeline_locked()
                self._persist_projection_locked()

    def _activity_for(self, session_id):
        from .activity import ActivityJournal, ActivityProjection
        if not any(s["sessionId"] == session_id for s in self._snapshot["sessions"]):
            raise ServiceError("ACTIVITY_SESSION_UNKNOWN")
        if session_id not in self._activity_journals:
            path = self.root / "activity" / (hashlib.sha256(session_id.encode()).hexdigest() + ".sqlite3")
            journal = ActivityJournal(path, session_id)
            run_id = next((s.get("runId") for s in self._snapshot["sessions"] if s["sessionId"] == session_id), None)
            self._activity_journals[session_id] = journal
            self._activity_projectors[session_id] = ActivityProjection(journal, run_id)
        return self._activity_journals[session_id], self._activity_projectors[session_id]

    def _bind_activity(self, record, session):
        with self._lock:
            if self._activity_observer_stop is not None:
                self._activity_observer_stop()
            journal, projection = self._activity_for(record["task_id"])
            projection.run_id = session.run_id
            projection.turn_id = "turn-" + session.run_id
            projection.typed_model = hasattr(getattr(session, "model", None), "on_activity")
            projection.legacy(self._rows)
            log = getattr(session, "_log", None)
            if log is not None and callable(getattr(log, "observe_committed", None)):
                self._activity_observer_stop = log.observe_committed(projection.log_entry)
                load_attempts = getattr(session, "cache_attempts", None)
                if callable(load_attempts):
                    journal.store_cache_attempts(load_attempts(), session.run_id)
            setter = getattr(self.config.provider_service, "set_activity", None)
            if callable(setter):
                setter(projection.model)
            # The facade/model is constructed before Core open. Bind the active adapter too.
            adapter = getattr(session, "model", None)
            if adapter is None:
                adapter = getattr(session, "_model", None)
            # The workbench observes both optimized requests and the default
            # baseline. Embedded callers without an observer keep their old trace.
            if hasattr(adapter, "cache_telemetry_enabled"):
                adapter.cache_telemetry_enabled = True
            if adapter is not None and hasattr(adapter, "on_activity"):
                adapter.on_activity = projection.model

    def _update_timeline_locked(self):
        for index, row in enumerate(self._rows):
            row["sequence"] = index
        self._snapshot["timeline"] = dict(rows=copy.deepcopy(self._rows[-100:]), total=len(self._rows),
            droppedCount=max(0, len(self._rows)-100), canPageBack=len(self._rows)>100)

    def _persist_projection_locked(self):
        self._refresh_outcome_locked()
        self._archive_selected_locked()
        self._atomic_json(self._projection, dict(snapshot=self._persistable_snapshot_locked(), rows=self._rows))

    def _persistable_snapshot_locked(self):
        value = copy.deepcopy(self._snapshot)
        value.pop("fileAction", None)
        return value

    def _filter_file_refs_locked(self, snapshot):
        for row in (snapshot.get("outcome") or {}).get("delivery", {}).get("changes", []):
            ref = self._file_refs.get(row.get("fileRef"))
            if (ref is None or ref["taskId"] != snapshot.get("activeSessionId")
                    or ref["expiresAt"] <= time.monotonic()):
                row.update(fileRef=None, folderRef=None, capabilities=dict(preview=False, reveal=False, openInViewer=False))
                row["reasonCodes"] = list(dict.fromkeys(row.get("reasonCodes", []) + ["FILE_REF_REVALIDATION_REQUIRED"]))

    def _refresh_outcome_locked(self):
        """Read existing display facts only; never query Core or dispatch on a reader."""
        from .contracts import project_outcome
        record = self._tasks.get(self._snapshot.get("activeSessionId"))
        if not record or record.get("outcome_version") != 1:
            return
        facts = copy.deepcopy(record.get("outcome_facts", {}))
        draft = record["host"]["draft"]
        facts.update(target=record.get("target"), criteria=draft.get("success_conditions", []),
            criteriaComplete=bool(record.get("run_id")), historical=self._outcome_historical,
            coreCurrent=facts.get("coreCurrent", False) and (not self._outcome_historical or facts.get("reviewSampleCurrent") is True))
        if record.get("review_sample"):
            sample = record["review_sample"]
            facts["criteria"] = ((sample.get("authority") or {}).get("spec") or {}).get("success_conditions", [])
            facts["criteriaComplete"] = sample.get("verified") is True
        termination = record.get("termination", {})
        facts["reasonCodes"] = [code for code in (termination.get("reason"), termination.get("failureKind")) if code]
        identity = facts.get("identity", {})
        if ((identity.get("taskId") is not None and identity["taskId"] != record["task_id"])
                or (identity.get("runId") is not None and identity["runId"] != record.get("run_id"))):
            facts.update(coreCurrent=False, criteriaComplete=False, toolActionsComplete=False)
            facts["reasonCodes"].append("IDENTITY_BINDING_MISMATCH")
        self._snapshot["outcome"] = project_outcome(self._snapshot, facts=facts,
            observed_at=datetime.now(timezone.utc).isoformat(), view_id="outcome-" + uuid4().hex)

    def _outcome_page_locked(self, result, cursor):
        from .contracts import paginate_outcome
        if cursor:
            saved = self._outcome_views.get(cursor)
            if (saved is None or saved[0] != result.get("activeSessionId") or saved[1] != result["revision"]
                    or saved[2].get("identity") != (result.get("outcome") or {}).get("identity")):
                raise ServiceError("OUTCOME_CURSOR_STALE")
            full, offsets = copy.deepcopy(saved[2]), saved[3]
        else:
            full, offsets = copy.deepcopy(result.get("outcome")), (0, 0, 0)
        if full is None:
            if cursor: raise ServiceError("OUTCOME_CURSOR_STALE")
            return
        collections = (full["delivery"]["changes"], full["delivery"]["capturedOutputs"], full["checks"]["items"])
        following = tuple(offset + min(100, max(0, len(rows)-offset)) for offset, rows in zip(offsets, collections))
        token = None
        if any(offset < len(rows) for offset, rows in zip(following, collections)):
            token = "outcome-cursor-" + uuid4().hex
            self._outcome_views[token] = (result.get("activeSessionId"), result["revision"], copy.deepcopy(full), following)
            while len(self._outcome_views) > 8:
                del self._outcome_views[next(iter(self._outcome_views))]
        result["outcome"] = paginate_outcome(full, offsets=offsets, next_cursor=token)
        if self._outcome_historical:
            result["outcome"]["freshness"].update(currentObservation="STALE", coreAcceptance="REVALIDATION_REQUIRED", recoveryRequired=True)

    def _preflight_target_locked(self, request):
        from .task_drafts import project_target, preflight_blocked
        target = project_target(request.payload["prompt"], selected_workspace=Path(request.payload["workspacePath"]),
            workspace_allowlist=self.config.workspace_allowlist)
        if not preflight_blocked(target): return
        reason = next((code for code in target["reasonCodes"] if code != "CORE_ADMISSION_REQUIRED"), "TARGET_UNRESOLVED")
        if self._busy:
            # A rejected follow-up cannot replace the still-running parent's view.
            raise ServiceError(reason)
        from .contracts import project_outcome
        self._archive_selected_locked()
        summaries = self._snapshot["sessions"]
        revision = str(int(self._snapshot["revision"]) + 1)
        self._snapshot = empty_snapshot("TARGET_DECISION_REQUIRED")
        self._snapshot.update(sessions=summaries, revision=revision,
            workspace=dict(path=str(Path(request.payload["workspacePath"]).resolve()), displayName=Path(request.payload["workspacePath"]).name))
        self._snapshot["header"].update(execution="BLOCKED", terminationReason=reason)
        self._outcome_historical = False
        self._rows = [dict(eventId="target-" + uuid4().hex, kind="TARGET_BLOCKED", source="runtime",
            summary="目标位置需要明确选择；未创建任务、未发起模型或工具调用。", timestamp=datetime.now(timezone.utc).isoformat())]
        self._snapshot["outcome"] = project_outcome(self._snapshot, facts=dict(target=target, criteria=[],
            criteriaComplete=True, toolActionsComplete=True), observed_at=datetime.now(timezone.utc).isoformat())
        self._update_timeline_locked()
        self._persist_projection_locked()
        raise ServiceError(reason)

    def _capture_outcome_identity_locked(self, record, session):
        core = session.core
        record["run_id"] = session.run_id
        record.setdefault("outcome_facts", {})["identity"] = dict(taskId=record["task_id"], runId=session.run_id,
            workspaceId=record["host"]["workspace_id"], authorityRevision=getattr(core, "authority_revision", None),
            engineGeneration=getattr(core, "engine_generation", None), ownerEpoch=getattr(core, "owner_epoch", None),
            authorityDigest=None)
        independent = record.get("review_sample", {})
        bound = independent.get("identity", {})
        identity = record["outcome_facts"]["identity"]
        if (independent.get("verified") is True and bound.get("holder") == getattr(core, "holder", None)
                and all(bound.get(key) == value for key, value in identity.items() if key != "authorityDigest")):
            identity["authorityDigest"] = bound.get("authorityDigest")

    def _review_source_locked(self, kind, payload):
        """Opaque Host reference to an original typed response, never a Core token."""
        reference = "review-source-" + uuid4().hex
        self._atomic_json(self._review_sources_root / (reference + ".json"), dict(kind=kind, payload=payload))
        return reference

    def _preserve_review_sample_locked(self, record, sample):
        sample = copy.deepcopy(sample)
        sample["authoritySourceRef"] = self._review_source_locked("OWNER_AUTHORITY_SAMPLE",
            {k: sample.get(k) for k in ("identity", "authorityBefore", "authorityAfter", "authority", "verified", "reasonCodes", "observedAt")})
        sample["reviewSourceRef"] = self._review_source_locked("CORE_LIST_HUMAN_REVIEWS", sample.get("reviews"))
        if sample.get("acceptance") is not None:
            sample["acceptanceSourceRef"] = self._review_source_locked("CORE_ACCEPTANCE_STATUS", sample["acceptance"])
        else:
            sample["acceptanceSourceRef"] = None
        if sample.get("verified") is not True and record.get("review_sample"):
            # Retain prior evidence as history when a new read cannot establish
            # identity. The failed sample is preserved above and grants nothing.
            previous = record["review_sample"]
            sample["failureSourceRefs"] = dict(authoritySourceRef=sample["authoritySourceRef"],
                reviewSourceRef=sample["reviewSourceRef"])
            for key in ("identity", "authority", "reviews"):
                unavailable = (sample.get("reviewListAvailable") is not True if key == "reviews" else
                    not sample.get(key) or key == "identity" and not sample[key].get("authorityDigest"))
                if unavailable:
                    sample[key] = copy.deepcopy(previous.get(key))
                    if key == "authority":
                        sample["authoritySourceRef"] = previous.get("authoritySourceRef")
                    if key == "reviews":
                        sample["reviewSourceRef"] = previous.get("reviewSourceRef")
            if sample.get("reviewListAvailable") is not True:
                sample["reviewListAvailable"] = False
            sample["acceptance"] = None
            sample["acceptanceSourceRef"] = None
        record["review_sample"] = sample
        self._write_start_locked(record)
        return sample

    def _record_review_decision_locked(self, record, request_id, decision, receipt):
        from ..runtime.real_core_client_v05 import NativeHumanReview
        if not isinstance(receipt, NativeHumanReview):
            raise ServiceError("REVIEW_TYPED_DECISION_REQUIRED")
        raw = receipt.model_dump(mode="json")
        if raw["state"] != {"accept": "USER_CONFIRMED", "reject": "REJECTED"}.get(decision):
            raise ServiceError("REVIEW_DECISION_NOT_RECORDED")
        sample = record.get("review_sample", {})
        independent = sample.get("identity", {})
        for camel, snake in (("taskId", "task_id"), ("runId", "run_id"), ("workspaceId", "workspace_id"),
                ("authorityRevision", "authority_revision"), ("engineGeneration", "engine_generation"),
                ("holder", "holder"), ("ownerEpoch", "owner_epoch"), ("authorityDigest", "authority_digest")):
            if type(raw[snake]) is not type(independent.get(camel)) or raw[snake] != independent.get(camel):
                raise ServiceError("REVIEW_DECISION_BINDING_MISMATCH")
        # This record is only a source cache; projection independently checks it.
        history = dict(receipt=raw, sourceRef=self._review_source_locked("CORE_TYPED_DECISION", raw),
            requestSourceRef=self._review_source_locked("HOST_DECISION_REQUEST", dict(requestId=request_id,
                reviewId=raw["review_id"], decision=decision)), resultUnknown=False,
            identity=copy.deepcopy(sample.get("identity")), authority=copy.deepcopy(sample.get("authority")),
            authoritySourceRef=sample.get("authoritySourceRef"))
        record.setdefault("review_histories", {})[raw["review_id"]] = history
        self._write_start_locked(record)
        return history

    def _record_review_unknown_locked(self, record, request_id, review_id, decision, code):
        history = record.setdefault("review_histories", {}).setdefault(review_id, {})
        history.update(resultUnknown=True, code=code, requestSourceRef=self._review_source_locked("HOST_DECISION_REQUEST",
            dict(requestId=request_id, reviewId=review_id, decision=decision, code=code)))
        self._write_start_locked(record)

    def _project_review_batch_locked(self, record, sample, *, historical=False):
        from .contracts import project_review_alignment, _ra03_acceptance_linked
        batch_id = "review-projection-" + uuid4().hex
        # A new sample/batch withdraws every old click target, even when its review id survives.
        for ref, issued in list(getattr(self, "_review_presentations", {}).items()):
            if issued["sessionId"] == record["task_id"]:
                del self._review_presentations[ref]
        alignment = project_review_alignment(sample, session_id=record["task_id"], projection_id=batch_id,
            histories=record.get("review_histories"), historical=historical)
        for row in alignment:
            prior = record.get("review_capture_history", {}).get(row["reviewId"])
            if prior:
                row["historicalCapture"] = copy.deepcopy(prior)
                row["fileBindingStatus"] = "REVALIDATION_REQUIRED"
        self._snapshot["reviewAlignment"] = alignment
        self._snapshot["reviewProjectionId"] = batch_id
        self._snapshot["reviewDecisions"] = [dict(requestId=c["request_id"], reviewId=c["payload"]["reviewId"],
            decision=c["payload"]["decision"], state=c["state"], code=c.get("code"),
            coreState=c.get("core_state"), decisionSourceRef=c.get("decisionSourceRef"))
            for c in self._review_commands.values() if c.get("task_id") == record["task_id"]]
        self._snapshot["pendingReviews"] = [dict(copy.deepcopy(row), method="human_review") for row in alignment
            if row["coreReviewState"] == "PENDING"]
        facts = record.setdefault("outcome_facts", {})
        facts.update(reviewAlignment=copy.deepcopy(alignment), reviews=copy.deepcopy(sample.get("reviews", [])))
        independent = sample.get("identity", {})
        if independent:
            facts["identity"] = {key: independent.get(key) for key in ("taskId", "runId", "workspaceId",
                "authorityRevision", "engineGeneration", "ownerEpoch", "authorityDigest")}
        acceptance = sample.get("acceptance")
        current = (not historical and sample.get("verified") is True and isinstance(acceptance, dict)
            and type(acceptance.get("decided_under_authority_epoch")) is int
            and acceptance["decided_under_authority_epoch"] == independent.get("authorityRevision")
            and acceptance.get("verdict") in {"PASS", "MORE_EVIDENCE_REQUIRED"}
            and bool(sample.get("acceptanceSourceRef")))
        if current and not _ra03_acceptance_linked(acceptance, sample.get("reviews", []),
                ((sample.get("authority") or {}).get("spec") or {}).get("success_conditions", []), independent):
            current = False
        if current and acceptance["verdict"] == "PASS" and any(
                row["currentValidity"] != "CURRENT" or row["bindingStatus"] != "VERIFIED"
                or row["currentDecisionState"] != "USER_CONFIRMED" or not row["decisionSourceRef"]
                or row["acceptanceFreshness"] != "CURRENT" for row in alignment
                if row.get("required") is True and row["coreReviewState"] != "REVIEW_SUPERSEDED"):
            current = False
        if current and any("REVIEW_ACCEPTANCE_BINDING_MISMATCH" in row["reasonCodes"] for row in alignment):
            current = False
        passed = current and acceptance["verdict"] == "PASS"
        facts.update(coreCurrent=current, reviewSampleCurrent=not historical and sample.get("verified") is True,
            coreSourceRef=sample.get("acceptanceSourceRef") if passed else None)
        header = self._snapshot["header"]
        header.update(verdict="PASS" if passed else "UNKNOWN",
            acceptanceKind=acceptance.get("acceptance_kind") if passed else None,
            userConfirmed=any(row["currentValidity"] == "CURRENT" and row["bindingStatus"] == "VERIFIED"
                and row["currentDecisionState"] == "USER_CONFIRMED" and row["decisionSourceRef"] for row in alignment),
            reviewProjectionId=batch_id, acceptanceSourceRef=facts["coreSourceRef"],
            acceptanceFreshness="CURRENT" if passed else "REVALIDATION_REQUIRED")
        self._snapshot["criteria"] = copy.deepcopy(acceptance["criteria"]) if current else []

    def _expire_review_batch_locked(self):
        """Local clock can only withdraw current eligibility; it never renews it."""
        now = datetime.now(timezone.utc)
        changed = False
        for row in self._snapshot.get("reviewAlignment", []):
            if row.get("currentValidity") != "CURRENT":
                continue
            try:
                expiry = datetime.fromisoformat(row["expiresAt"].replace("Z", "+00:00"))
                expired = expiry.tzinfo is None or expiry <= now
            except (KeyError, AttributeError, TypeError, ValueError, OverflowError):
                expired = True
            if expired:
                row.update(currentValidity="EXPIRED", canReject=False, canAcceptModelResponse=False,
                    canAcceptFileVersion=False, reviewRef=None, presentation=None, acceptanceFreshness="REVALIDATION_REQUIRED")
                for ref, issued in list(getattr(self, "_review_presentations", {}).items()):
                    if issued["sessionId"] == row["sessionId"] and issued["reviewId"] == row["reviewId"]:
                        del self._review_presentations[ref]
                if row.get("fileBindingStatus") == "VERIFIED": row["fileBindingStatus"] = "REVALIDATION_REQUIRED"
                row["reasonCodes"] = list(dict.fromkeys(row["reasonCodes"] + ["HOST_REVIEW_EXPIRY_ELAPSED"]))
                row["actionReasonCodes"] = list(dict.fromkeys(row["actionReasonCodes"] + ["REVIEW_CURRENT_TARGET_UNAVAILABLE"]))
                changed = True
        if changed:
            task = self._tasks.get(self._snapshot.get("activeSessionId"))
            if task:
                task.setdefault("outcome_facts", {}).update(reviewAlignment=copy.deepcopy(self._snapshot["reviewAlignment"]),
                    coreCurrent=False, coreSourceRef=None)
            self._snapshot["pendingReviews"] = [dict(copy.deepcopy(row), method="human_review")
                for row in self._snapshot["reviewAlignment"] if row["coreReviewState"] == "PENDING"]
            self._snapshot["header"].update(verdict="UNKNOWN", acceptanceFreshness="REVALIDATION_REQUIRED",
                acceptanceKind=None, acceptanceSourceRef=None,
                userConfirmed=any(row["currentValidity"] == "CURRENT" and row["bindingStatus"] == "VERIFIED"
                    and row["currentDecisionState"] == "USER_CONFIRMED" and row["decisionSourceRef"]
                    for row in self._snapshot["reviewAlignment"]))
            self._snapshot["revision"] = str(int(self._snapshot["revision"]) + 1)
            self._refresh_outcome_locked()

    def _refresh_reviews(self, request):
        task_id = request.payload["sessionId"]
        sample = self._facade.native_review_sample()
        with self._lock:
            if self._snapshot.get("activeSessionId") != task_id or self._facade_task != task_id:
                return
            record = self._tasks[task_id]
            sample = self._preserve_review_sample_locked(record, sample)
            self._project_review_batch_locked(record, sample)
            self._snapshot["revision"] = str(int(self._snapshot["revision"]) + 1)
            self._persist_projection_locked()

    def _queue_review_capture(self, request):
        with self._lock:
            if self._closed: raise ServiceError("HOST_CLOSED")
            task_id = request.payload["sessionId"]
            if task_id != self._snapshot.get("activeSessionId"): raise ServiceError("REVIEW_SESSION_MISMATCH")
            if self._facade is None or self._facade_task != task_id: raise ServiceError("RECOVERY_REQUIRED")
            if self._busy: raise ServiceError("SESSION_IN_USE")
            record = self._tasks[task_id]
            if ("read" not in self.config.capabilities or "read" not in record["host"].get("capabilities", [])
                or Path(record["payload"]["workspacePath"]).resolve() not in
                    tuple(Path(p).resolve() for p in self.config.workspace_allowlist)): raise ServiceError("READ_SCOPE")
            completion = queue.Queue(maxsize=1)
            self._file_action_waiters[request.request_id] = completion
            self._review_capture_deadlines[request.request_id] = time.monotonic() + 20
            self._busy = True
            self._jobs.put(("review_capture", request))
        try:
            return completion.get(timeout=20)
        except queue.Empty:
            return dict(requestId=request.request_id, state="QUEUED", reasonCode="REVIEW_CAPTURE_PENDING",
                canAcceptModelResponse=False, canAcceptFileVersion=False)
        finally:
            with self._lock:
                self._file_action_waiters.pop(request.request_id, None)
                self._review_capture_deadlines.pop(request.request_id, None)

    def _capture_review(self, request):
        result, sample = self._facade.native_capture_review(request.request_id, request.payload["reviewId"])
        result["requestId"] = request.request_id
        with self._lock:
            task_id = request.payload["sessionId"]
            if self._snapshot.get("activeSessionId") != task_id or self._facade_task != task_id:
                result = dict(state="REFUSED", reasonCode="REVIEW_SESSION_MISMATCH",
                    canAcceptModelResponse=False, canAcceptFileVersion=False)
            else:
                record = self._tasks[task_id]
                source_ref = self._review_source_locked("OWNER_REVIEW_CAPTURE", result)
                result["captureSourceRef"] = source_ref
                for file in result["files"]: file["manifestSourceRef"] = source_ref
                history = dict(captureSourceRef=source_ref, documentBatchId=result["documentBatchId"],
                    state=result["state"], fileBindingStatus=result["fileBindingStatus"],
                    registeredBodiesStatus=result["registeredBodiesStatus"], reasonCode=result.get("reasonCode"),
                    files=copy.deepcopy(result["files"]), documents=[{k:v for k,v in d.items() if k != "content"} for d in result["documents"]])
                record.setdefault("review_capture_history", {})[request.payload["reviewId"]] = history
                if sample is not None:
                    sample = self._preserve_review_sample_locked(record, sample)
                    self._project_review_batch_locked(record, sample)
                for row in self._snapshot.get("reviewAlignment", []):
                    if row["reviewId"] == result.get("reviewId"):
                        row.update(fileBindingStatus=result["fileBindingStatus"],
                            registeredBodiesStatus=result["registeredBodiesStatus"], captureSourceRef=source_ref,
                            documentBatchId=result["documentBatchId"], captureReasonCode=result.get("reasonCode"))
                        if result["state"] == "VERIFIED":
                            row["files"] = copy.deepcopy(result["files"])
                            row["documents"] = [{k:v for k,v in doc.items() if k != "content"} for doc in result["documents"]]
                            row["objectKind"] = "MODEL_RESPONSE_WITH_FILES" if result["files"] else "MODEL_RESPONSE"
                            row["actionReasonCodes"] = [r for r in row["actionReasonCodes"] if r != "FILE_VERSION_NOT_VERIFIED"]
                        if request.method == "workbench.presentReview":
                            self._issue_review_presentation_locked(request, record, row, result, sample)
                # All consumer rows share the same batch; no body enters a snapshot.
                alignment = self._snapshot.get("reviewAlignment", [])
                self._snapshot["pendingReviews"] = [dict(copy.deepcopy(row), method="human_review") for row in alignment if row["coreReviewState"] == "PENDING"]
                record.setdefault("outcome_facts", {})["reviewAlignment"] = copy.deepcopy(alignment)
                self._write_start_locked(record)
                self._snapshot["revision"] = str(int(self._snapshot["revision"]) + 1)
                self._persist_projection_locked()
            completion = self._file_action_waiters.get(request.request_id)
            if completion is not None: completion.put_nowait(result)

    def _issue_review_presentation_locked(self, request, record, row, result, sample):
        from .contracts import make_review_presentation, MAX_FRAME_BYTES, _ra03_equal
        result.update(reviewRef=None, presentation=None)
        captured = copy.deepcopy(result)
        result["documents"] = [{k:v for k,v in doc.items() if k != "content"} for doc in result.get("documents", [])]
        # Late captures have no requesting display. UNKNOWN submission is never a new permission.
        if (request.request_id not in self._file_action_waiters
                or time.monotonic() >= self._review_capture_deadlines.get(request.request_id, 0)
                or result.get("state") != "VERIFIED"
                or row.get("canReject") is not True or row.get("coreReviewState") != "PENDING"
                or any(c.get("task_id") == record["task_id"] and c["payload"]["reviewId"] == row["reviewId"]
                    and c.get("state") in {"QUEUED", "CLAIMED", "DECIDED", "UNKNOWN"}
                    for c in self._review_commands.values())):
            result.update(reasonCode="REVIEW_PRESENTATION_NOT_ACTIONABLE")
            return
        try:
            sources = dict(authoritySourceRef=sample["authoritySourceRef"], reviewSourceRef=sample["reviewSourceRef"],
                captureSourceRef=result["captureSourceRef"])
            presentation = make_review_presentation(captured, session_id=record["task_id"],
                projection_id=row["projectionId"], workspace_path=record["payload"]["workspacePath"], source_refs=sources)
            if (any(not _ra03_equal(presentation[key], row.get(key)) for key in (
                    "identity", "reviewId", "criterionId", "criterionDescription", "declaredWorkspaceSelectors",
                    "workspaceSnapshotDigest", "expiresAt", "supersedesReviewId", "coreReviewState", "currentValidity"))
                    or not _ra03_equal([{k:v for k,v in a.items() if k != "kind"} for a in presentation["artifacts"]], row["artifacts"])):
                raise ServiceError("REVIEW_PRESENTATION_SOURCE_MISMATCH")
            # Complete text occurs exactly once in the directed response; no snapshot gets it.
            candidate = copy.deepcopy(result)
            candidate["documents"] = [{k:v for k,v in doc.items() if k != "content"} for doc in result["documents"]]
            candidate.update(presentation=presentation, reviewRef="review-ref-" + uuid4().hex,
                canAcceptModelResponse=not bool(presentation["files"]), canAcceptFileVersion=bool(presentation["files"]))
            if len(json.dumps(candidate, ensure_ascii=True).encode()) > MAX_FRAME_BYTES - 65536:
                raise ServiceError("REVIEW_PRESENTATION_FRAME_LIMIT")
            reference = self._review_source_locked("HOST_REVIEW_PRESENTATION_V1", presentation)
            blob = (self._review_sources_root / (reference + ".json")).read_bytes()
            capture_blob = (self._review_sources_root / (result["captureSourceRef"] + ".json")).read_bytes()
            self._review_presentations[candidate["reviewRef"]] = dict(sessionId=record["task_id"],
                reviewId=row["reviewId"], projectionId=row["projectionId"], acceptEligible=True,
                presentationSourceRef=reference, presentationSha256=hashlib.sha256(blob).hexdigest(),
                captureSourceRef=result["captureSourceRef"], captureSha256=hashlib.sha256(capture_blob).hexdigest(),
                sourceDigests={ref: hashlib.sha256((self._review_sources_root / (ref + ".json")).read_bytes()).hexdigest()
                    for ref in sources.values()},
                requiresFileVersions=bool(presentation.get("files")),
                fileVersionPaths=[file["path"] for file in presentation.get("files", ())],
                fileVersions=self._review_file_versions_or_none(
                    [file["path"] for file in presentation.get("files", ())]))
            result.clear(); result.update(candidate)
            row.update(reviewRef=candidate["reviewRef"], canAcceptModelResponse=candidate["canAcceptModelResponse"],
                canAcceptFileVersion=candidate["canAcceptFileVersion"], presentation=None,
                actionReasonCodes=[r for r in row["actionReasonCodes"] if r != "DISPLAY_BINDING_NOT_IMPLEMENTED"])
        except Exception as exc:
            result.update(reasonCode=getattr(exc, "code", "REVIEW_PRESENTATION_UNAVAILABLE"),
                reviewRef=None, presentation=None, canAcceptModelResponse=False, canAcceptFileVersion=False)

    def _load_review_presentation(self, membership, task):
        """Reconstruct from original Host bytes, not a renderer/cache copy."""
        from .contracts import make_review_presentation, validate_review_display
        blobs = {}
        for name, digest_key in (("presentationSourceRef", "presentationSha256"), ("captureSourceRef", "captureSha256")):
            reference = membership[name]
            if not isinstance(reference, str) or not reference.startswith("review-source-") or not reference[14:].isalnum():
                raise ServiceError("REVIEW_PRESENTATION_SOURCE_INVALID")
            path = self._review_sources_root / (reference + ".json")
            if path.stat().st_size > (1 << 20): raise ServiceError("REVIEW_PRESENTATION_SOURCE_INVALID")
            raw = path.read_bytes()
            if hashlib.sha256(raw).hexdigest() != membership[digest_key]:
                raise ServiceError("REVIEW_PRESENTATION_SOURCE_CHANGED")
            blobs[name] = json.loads(raw)
        if (blobs["presentationSourceRef"]["kind"] != "HOST_REVIEW_PRESENTATION_V1"
                or blobs["captureSourceRef"]["kind"] != "OWNER_REVIEW_CAPTURE"):
            raise ServiceError("REVIEW_PRESENTATION_SOURCE_INVALID")
        presentation = blobs["presentationSourceRef"]["payload"]
        for reference, digest in membership["sourceDigests"].items():
            if reference not in presentation["sourceRefs"].values():
                raise ServiceError("REVIEW_PRESENTATION_SOURCE_INVALID")
            path = self._review_sources_root / (reference + ".json")
            if path.stat().st_size > (1 << 20) or hashlib.sha256(path.read_bytes()).hexdigest() != digest:
                raise ServiceError("REVIEW_PRESENTATION_SOURCE_CHANGED")
        capture = blobs["captureSourceRef"]["payload"]
        capture["captureSourceRef"] = membership["captureSourceRef"]
        for file in capture["files"]: file["manifestSourceRef"] = membership["captureSourceRef"]
        expected = make_review_presentation(capture, session_id=membership["sessionId"],
            projection_id=membership["projectionId"], workspace_path=task["payload"]["workspacePath"],
            source_refs=presentation["sourceRefs"])
        validate_review_display(expected, presentation)
        return presentation

    def _review_file_versions_or_none(self, paths):
        facade = self._facade
        if facade is None or not paths:
            return None
        try:
            with self._coding_observer(self._tasks.get(self._facade_task)):
                return facade.review_source_state(set(paths))["versions"]
        except Exception:  # noqa: BLE001 - an unreadable journal is an unbound review
            return None

    def _assert_review_sources_current(self, membership):
        """D4b -- the accept must be about the file versions the user actually saw.

        Captured when the presentation was issued; recomputed here from the settled
        overlay. A file changed since display refuses, and a conflict/missing disposition
        refuses -- re-displaying the review is the recovery.
        """
        expected = membership.get("fileVersions")
        paths = [str(path) for path in (membership.get("fileVersionPaths") or ())]
        if expected is None or (membership.get("requiresFileVersions")
                                and (not expected or not set(paths) <= set(expected))):
            # A review that names workspace files must be bound to EVERY displayed file's
            # version; a missing, empty or partial capture fails closed instead of skipping.
            if membership.get("requiresFileVersions"):
                raise ServiceError("REVIEW_SOURCE_VERSION_UNAVAILABLE")
            return
        facade = self._facade
        if facade is None:
            raise ServiceError("REVIEW_SOURCE_VERSION_UNAVAILABLE")
        try:
            with self._coding_observer(self._tasks.get(self._facade_task)):
                state = facade.review_source_state(set(expected))
        except Exception as exc:  # noqa: BLE001 - an unreadable overlay is a typed refusal
            raise ServiceError(getattr(exc, "code", "REVIEW_SOURCE_VERSION_UNAVAILABLE")) from None
        if state["versions"] != expected:
            raise ServiceError("REVIEW_SOURCE_VERSION_CHANGED")
        if state.get("conflictPaths") or state.get("missingPaths"):
            raise ServiceError("REVIEW_SOURCE_VERSION_CONFLICT")

    def _review_change_projection(self, p):
        if p['reviewRef'].startswith('delivery-ref-'):
            return self._delivery_diff(p['reviewRef'])
        membership = self._review_presentations.get(p["reviewRef"])
        if membership is None:
            raise ServiceError("REVIEW_REF_UNKNOWN")
        if (membership["sessionId"] != self._snapshot.get("activeSessionId")
                or self._facade is None or self._facade_task != membership["sessionId"]):
            raise ServiceError("REVIEW_SESSION_MISMATCH")
        paths = membership.get("fileVersionPaths")
        try:
            projection = (self._facade.review_change_projection(set(paths))
                          if paths else self._facade.review_change_projection())
        except Exception as exc:  # noqa: BLE001 - an unavailable overlay is a typed refusal
            raise ServiceError(getattr(exc, "code", "REVIEW_PROJECTION_UNAVAILABLE")) from None
        return dict(reviewRef=p["reviewRef"], **projection,
                    boundVersions=membership.get("fileVersions"))

    def _queue_display_decision(self, request):
        from .contracts import validate_review_display
        self._expire_review_batch_locked()
        p = request.payload
        membership = self._review_presentations.get(p["reviewRef"])
        if membership is None: raise ServiceError("REVIEW_REF_UNKNOWN")
        if (membership["sessionId"] != self._snapshot.get("activeSessionId")
                or self._facade is None or self._facade_task != membership["sessionId"]):
            raise ServiceError("REVIEW_SESSION_MISMATCH")
        if self._busy: raise ServiceError("SESSION_IN_USE")
        row = next((r for r in self._snapshot.get("reviewAlignment", []) if r["reviewId"] == membership["reviewId"]), None)
        if (row is None or row.get("canReject") is not True
                or row["projectionId"] != membership["projectionId"]):
            raise ServiceError("REVIEW_CURRENT_TARGET_UNAVAILABLE")
        if any(c.get("task_id") == membership["sessionId"] and c["payload"]["reviewId"] == membership["reviewId"]
                and c.get("state") in {"QUEUED", "CLAIMED", "DECIDED", "UNKNOWN"} for c in self._review_commands.values()):
            raise ServiceError("REVIEW_DECISION_ALREADY_SUBMITTED")
        task = self._tasks[membership["sessionId"]]
        if p["decision"] == "accept":
            try:
                if not membership["acceptEligible"]: raise ServiceError("REVIEW_REDISPLAY_REQUIRED")
                presentation = self._load_review_presentation(membership, task)
                if p["objectKind"] != presentation["objectKind"]: raise ServiceError("REVIEW_OBJECT_KIND_MISMATCH")
                validate_review_display(presentation, p.get("displayBinding"))
                self._assert_review_sources_current(membership)
            except Exception as exc:
                membership["acceptEligible"] = False
                row.update(canAcceptModelResponse=False, canAcceptFileVersion=False)
                raise ServiceError(getattr(exc, "code", "REVIEW_DISPLAY_MISMATCH")) from None
        command = dict(request_id=request.request_id, task_id=task["task_id"], state="QUEUED",
            payload=dict(reviewId=membership["reviewId"], decision=p["decision"], objectKind=p["objectKind"],
                displayBinding=copy.deepcopy(p.get("displayBinding"))), target=copy.deepcopy(row),
            presentationMembership=copy.deepcopy(membership))
        path = self._review_root / (hashlib.sha256(request.request_id.encode()).hexdigest() + ".json")
        if path.exists(): raise ServiceError("OUTCOME_UNKNOWN")
        self._atomic_json(path, command)
        self._review_commands[request.request_id] = command
        self._record_review_unknown_locked(task, request.request_id, membership["reviewId"], p["decision"], "DECISION_SUBMISSION_PENDING")
        self._project_review_batch_locked(task, task["review_sample"])
        command["queuedProjectionId"] = self._snapshot["reviewProjectionId"]
        self._atomic_json(path, command)
        self._persist_projection_locked()
        self._busy = True
        self._jobs.put(("review", request))
        return dict(accepted=True, requestId=request.request_id, state="ACKNOWLEDGED", applied=False)

    def _check_admitted_target_locked(self, record, session):
        from .task_drafts import project_target, target_blocks_dispatch
        from pathlib import Path
        if record.get("target", {}).get("kind") == "WORKSPACE":
            record["target"].update(admittedWorkspacePath=str(session.workspace), status="AUTHORIZED",
                reasonCodes=[], decisionRequired=False)
            return
        policy = session._current_native_path_policy()
        target = project_target(record["payload"]["prompt"], selected_workspace=Path(record["payload"]["workspacePath"]),
            workspace_allowlist=self.config.workspace_allowlist, admitted_workspace=policy.workspace_root,
            write_scopes=tuple(policy.write_scopes), must_not_modify=tuple(policy.must_not_modify),
            host_private_paths=tuple(policy.host_private_paths))
        record["target"] = target
        if "write" not in record["host"].get("capabilities", []):
            target.update(status="OUTSIDE_SCOPE", decisionRequired=True)
            target["reasonCodes"].append("TARGET_WRITE_CAPABILITY_NOT_ADMITTED")
        if target_blocks_dispatch(target):
            raise ServiceError(next(iter(target["reasonCodes"]), "TARGET_UNRESOLVED"))

    def _collect_outcome_facts_locked(self, record):
        """Project typed quotes from this owner's existing log, without source prose."""
        session = getattr(self._facade, "_session", None)
        facts = record.setdefault("outcome_facts", {})
        if session is None or self._facade_task != record["task_id"] or session.run_id != record.get("run_id"):
            facts["toolActionsComplete"] = False
            return
        log = getattr(session, "_log", None)
        if log is None:
            facts["toolActionsComplete"] = False
            return
        actions, complete, pending = [], True, set()
        try:
            log.verify_chain()
            for linked in getattr(log, "committed_entries", log.entries):
                entry = linked.entry
                attempt = entry.attempt
                if attempt is None: continue
                source = attempt.core_settlement
                if source is None:
                    if attempt.phase in {"STARTED", "OBSERVED_KNOWN", "OBSERVED_UNKNOWN", "SETTLED_KNOWN", "SETTLED_UNKNOWN"}: pending.add(attempt.invocation_id)
                    continue
                if (source.invocation_id != attempt.invocation_id or source.tool_id != attempt.tool_id
                        or source.effect_class != attempt.effect_class or source.core_epoch not in {None, entry.authority_epoch}
                        or source.core_invocation_id not in {None, source.invocation_id}):
                    complete = False
                    continue
                known = (source.core_settlement_state == "SETTLED" and source.core_outcome in {"applied", "not_applied"}
                    and source.core_invocation_id == source.invocation_id and source.core_epoch == entry.authority_epoch
                    and source.usage_outcome_certainty == "known" and source.observation_known)
                state = source.observation_outcome
                pending.discard(attempt.invocation_id)
                if state not in {"SUCCEEDED", "FAILED", "REFUSED", "CANCELLED"}: state = "UNKNOWN"
                actions.append(dict(invocationId=source.invocation_id, toolId=source.tool_id, origin=source.origin,
                    state=state, effectClass=source.effect_class,
                    settlement="SETTLED_KNOWN" if known else "SETTLED_UNKNOWN" if source.core_settlement_state == "SETTLED" else "UNSETTLED",
                    sourceRef="runtime-source-" + linked.chain_digest, completedAt=datetime.fromtimestamp(entry.wall_time, timezone.utc).isoformat(),
                    reasonCodes=[] if known else [code for code in ("CORE_OR_USAGE_SETTLEMENT_UNCONFIRMED", source.refusal_code) if code]))
            facts.update(toolActions=actions, toolActionsComplete=complete and not pending)
        except Exception:
            facts.update(toolActions=[], toolActionsComplete=False)
        self._collect_delivery_locked(record, session)

    def _collect_delivery_locked(self, record, session):
        facts = record.setdefault("outcome_facts", {})
        try:
            from ..runtime.native_workbench import NativeWorkbenchDispatcher
            files = NativeWorkbenchDispatcher(session).delivery_view()
            self._capture_outcome_identity_locked(record, session)
            identity = copy.deepcopy(facts["identity"])
            for row in files["changes"]:
                binding = files["bindings"].get(row["changeId"])
                if binding and "read" in self.config.capabilities and "read" in record["host"].get("capabilities", []):
                    token = "file-ref-" + uuid4().hex
                    self._file_refs[token] = dict(taskId=record["task_id"], identity=identity,
                        binding=binding, expiresAt=time.monotonic()+600)
                    row["fileRef"] = token
                else:
                    row["capabilities"]["preview"] = False
            while len(self._file_refs) > 1024:
                del self._file_refs[next(iter(self._file_refs))]
            facts.update(fileChanges=files["changes"], fileCoverage=files["coverage"], fileReasonCodes=files["reasonCodes"])
        except Exception:
            # A corrupt/missing source is display unavailability, never permission
            # to repair a log, settle again, or dispatch an effect.
            for row in facts.get("fileChanges", []):
                row.update(fileRef=None, folderRef=None, currentObservation="UNAVAILABLE",
                    capabilities=dict(preview=False, reveal=False, openInViewer=False))
            facts.update(fileCoverage="UNAVAILABLE", fileReasonCodes=["FILE_SOURCE_UNAVAILABLE"])

    def _record_owner_exception_locked(self, exc, action, req):
        """Persist typed failure facts without provider text, raw bodies or retrying."""
        from ..runtime.providers import ProviderFailure
        code = "MODEL_REQUEST_FAILED_OR_UNKNOWN" if isinstance(exc, ProviderFailure) else getattr(exc, "code", "BACKEND_UNAVAILABLE")
        if not isinstance(code, str) or not code.replace("_", "").isalnum() or not code.isupper(): code = "BACKEND_UNAVAILABLE"
        # RA07-B 留证门: the failure scene keeps a sanitized traceback (types and
        # frame locations only, never exception text/bodies) so an intermittent
        # owner exception can be root-caused without cleaning the state first.
        # Termination semantics, retries and redaction boundaries are unchanged.
        import traceback as _traceback
        frames = ["{}:{}".format(frame.filename, frame.lineno)
                  for frame in _traceback.extract_tb(exc.__traceback__)][-16:]
        termination = dict(reason=code, failureKind=exc.kind.value if isinstance(exc, ProviderFailure) else None,
            statusCode=exc.status_code if isinstance(exc, ProviderFailure) else None,
            exceptionType=type(exc).__name__, tracebackFrames=frames,
            observedAt=datetime.now(timezone.utc).isoformat())
        record = (self._starts.get(req.request_id) if action in {"start", "related_start", "verification_start"}
                  and req is not None else self._tasks.get(self._snapshot.get("activeSessionId")))
        self._snapshot["availability"] = dict(state="unavailable", reason=code)
        self._snapshot["header"].update(execution="UNKNOWN", verdict="UNKNOWN", terminationReason=code)
        self._snapshot["header"].pop("acceptanceKind", None)
        self._snapshot["pendingApprovals"] = []
        self._snapshot["revision"] = str(int(self._snapshot["revision"]) + 1)
        for summary in self._snapshot["sessions"]:
            if summary["taskId"] == self._snapshot["header"]["taskId"]:
                summary.update(state="UNKNOWN", terminationReason=code)
        for row in self._rows:
            if row["kind"] == "assistant_stream" and not row.get("summary"):
                row.update(summary="未取得可显示的模型回复；请求结果未知，未自动重试。", responseState="UNAVAILABLE",
                    reasonCodes=[code], source="presentation")
        self._rows.append(dict(eventId="termination-"+uuid4().hex, kind="EXECUTION_UNKNOWN", summary="执行已停止，原因："+code,
            reasonCodes=[code], source="runtime", timestamp=termination["observedAt"]))
        if record:
            record.update(state="UNKNOWN", last_state="UNKNOWN", termination=termination)
            if record.get('autonomy'):
                phase = 'REFUSED' if code in {'AUTONOMY_OWNER_LEASE_EXPIRED', 'ISOLATION_UNAVAILABLE'} else 'UNKNOWN'
                self._set_autonomy_phase_locked(record, phase, code)
            record.setdefault("outcome_facts", {})["coreCurrent"] = False
            self._collect_outcome_facts_locked(record)
            self._write_start_locked(record)
        self._stream_row = None
        self._update_timeline_locked()
        self._persist_projection_locked()

    def _archive_selected_locked(self):
        task_id = self._snapshot.get("activeSessionId")
        if task_id in self._tasks:
            self._atomic_json(self._history_root / (task_id + ".json"), dict(snapshot=self._persistable_snapshot_locked(), rows=self._rows))

    def _select(self, task_id):
        with self._lock:
            if task_id not in self._tasks:
                raise ServiceError("UNKNOWN_SESSION")
            if task_id!=self._snapshot['activeSessionId'] and self._has_native_live_jobs():raise ServiceError('NATIVE_JOBS_ACTIVE')
            if self._busy:
                raise ServiceError("SESSION_IN_USE")
            if task_id == self._snapshot["activeSessionId"]:
                return dict(selected=True, sessionId=task_id)
            self._archive_selected_locked()
            try:
                saved = json.loads((self._history_root / (task_id + ".json")).read_text(encoding="utf-8"))
            except (OSError, ValueError):
                raise ServiceError("HISTORY_UNAVAILABLE") from None
            summaries = self._snapshot["sessions"]
            self._snapshot, self._rows = saved["snapshot"], saved["rows"]
            self._snapshot["sessions"] = summaries
            self._snapshot.setdefault("pendingReviews", [])
            self._snapshot.setdefault("criteria", [])
            self._snapshot["header"]["verdict"] = "UNKNOWN"
            self._snapshot["header"]["recoveryRequired"] = task_id != self._facade_task
            self._snapshot["availability"] = dict(state="available", reason="HISTORY_READ_ONLY" if task_id != self._facade_task else None)
            self._outcome_historical = True
            selected = self._tasks[task_id]
            self._project_autonomy_locked(selected)
            if selected.get("review_sample"):
                self._project_review_batch_locked(selected, selected["review_sample"],
                    historical=True)
            self._update_timeline_locked()
            self._persist_projection_locked()
            return dict(selected=True, sessionId=task_id)

    def _create_related_task(self, request, kind):
        with self._lock:
            selected = self._snapshot['activeSessionId']
            requested = (request.payload.get('payload') or {}).get('sessionId') if kind == 'follow_up' else None
            parent = requested or selected
            if parent not in self._tasks:
                raise ServiceError("NO_SESSION")
            source = self._tasks[parent]
            if kind == 'follow_up' and source.get('autonomy') and not requested:
                raise ServiceError('TARGET_SESSION_REQUIRED')
            if self._has_native_live_jobs():raise ServiceError('NATIVE_JOBS_ACTIVE')
            if parent != selected:
                try:
                    history = json.loads((self._history_root / (parent + '.json')).read_text(encoding='utf-8'))
                    parent_rows = history['rows']
                except (OSError, ValueError, KeyError):
                    raise ServiceError('HISTORY_UNAVAILABLE') from None
            elif self._busy:
                # A follow-up is accepted durably and the single owner admits it after
                # the current segment returns to its safe boundary.
                if kind != "follow_up":
                    raise ServiceError("SESSION_IN_USE")
                parent_rows = copy.deepcopy(self._rows)
            else:
                parent_rows = self._rows
            event_id = request.payload.get("fromEventId")
            if event_id is not None and not any(row["eventId"] == event_id for row in parent_rows):
                raise ServiceError("UNKNOWN_HISTORY_EVENT")
            prompt = request.payload.get("content") if kind == "follow_up" else request.payload.get("prompt", self._tasks[parent]["payload"]["prompt"])
            lineage = dict(kind=kind, parentTaskId=parent, parentRunId=source.get('run_id'),
                parentEventId=event_id or (parent_rows[-1]["eventId"] if parent_rows else None),
                parentHistoryDigest=hashlib.sha256(json.dumps(parent_rows, ensure_ascii=False, sort_keys=True).encode()).hexdigest())
            start = DesktopRequest(request.request_id, "workbench.start", dict(workspacePath=self._tasks[parent]["payload"]["workspacePath"], prompt=prompt))
            self._preflight_target_locked(start)
            mode = source['autonomy']['requested_mode'] if source.get('autonomy') else None
            record = self._make_start_record(start, autonomy_mode=mode)
            record["lineage"] = lineage
            # G04 -- the child's verifiable inheritance: a digest-pinned snapshot of the parent's
            # PUBLIC projection rows (the very rows the lineage digest above covers), built and
            # persisted on the record so a restart re-writes the same file. The checkpoint
            # carries no authority, approval or effect record; the child session re-verifies it
            # at open() before Core creates the run.
            from ..runtime.conversation_checkpoint import build_conversation_checkpoint, history_digest
            if history_digest(parent_rows) != lineage["parentHistoryDigest"]:
                raise ServiceError("UNKNOWN_HISTORY_EVENT")
            # G04 v2: explicitly separate USER decisions (USER_INTENT / prompt), user
            # corrections (inbox rows), pending items (open human questions/criteria), and
            # artifact identities (id/size/digest ONLY — no body, no read grant). Missing
            # sources are stated as UNAVAILABLE, never fabricated. All sections are advisory
            # material; the child still gets its OWN authority/budget and no effect replay.
            decisions = [dict(eventId=r["eventId"], text=str(r.get("summary", ""))[:512])
                         for r in parent_rows if r.get("kind") == "USER_INTENT" and r.get("summary")]
            corrections = [dict(eventId=r["eventId"], kind=str(r.get("kind")),
                                text=str(r.get("summary", ""))[:512])
                           for r in parent_rows
                           if str(r.get("kind", "")).startswith("INBOX_") and r.get("summary")]
            pending = []
            parent_view = self._snapshot if parent == selected else history['snapshot']
            for q in parent_view.get("pendingQuestions", []) or []:
                pending.append(dict(kind="question", identity=str(q.get("questionId", "UNAVAILABLE")),
                                    state="PENDING", source="host_projection"))
            for c in parent_view.get("criteria", []) or []:
                pending.append(dict(kind="criterion", identity=str(c.get("criterionId", "UNAVAILABLE")),
                                    state=str(c.get("state", "UNAVAILABLE")), source="host_projection"))
            if not pending:
                pending.append(dict(kind="none", state="UNAVAILABLE",
                                    source="no pending items were projected"))
            artifacts = []
            for a in parent_view.get("artifacts", []) or []:
                artifacts.append(dict(artifactId=str(a.get("artifactId", "UNAVAILABLE")),
                                      sizeBytes=a.get("sizeBytes"), sha256=str(a.get("sha256", "UNAVAILABLE"))))
            for r in parent_rows:
                if r.get("artifactId"):
                    artifacts.append(dict(artifactId=str(r["artifactId"]),
                                          sizeBytes="UNAVAILABLE", sha256="UNAVAILABLE",
                                          source="projection_row"))
            deduped: list[dict] = []
            seen_ids: set[str] = set()
            for a in artifacts:
                if a["artifactId"] not in seen_ids:
                    seen_ids.add(a["artifactId"]); deduped.append(a)
            source_refs = [dict(kind="history_digest", identity=lineage["parentHistoryDigest"]),
                           dict(kind="parent_task", identity=parent),
                           dict(kind="parent_run", identity=str(lineage["parentRunId"])),
                           dict(kind="workspace", identity=self._tasks[parent]["payload"]["workspacePath"])]
            # Expiry follows the parent's Core admission lease (host.json). A missing lease
            # stays UNKNOWN (no expiry field) rather than being guessed as valid forever.
            parent_host = self._tasks[parent].get("host", {})
            expires_at = parent_host.get("lease_expires_at") if parent_host else None
            checkpoint = build_conversation_checkpoint(
                parent_task_id=parent, parent_run_id=lineage["parentRunId"],
                parent_anchor_event_id=lineage["parentEventId"],
                workspace_path=self._tasks[parent]["payload"]["workspacePath"],
                rows=parent_rows, decisions=decisions, corrections=corrections,
                pending_items=pending, artifact_refs=deduped, source_refs=source_refs,
                expires_at=expires_at)
            record["conversation_checkpoint"] = checkpoint.to_dict()
            # Host-record -> checkpoint identity binding: the lineage now names the exact
            # checkpoint digest the Host will materialize; _bind_facade refuses a mismatch.
            lineage["checkpointDigest"] = checkpoint.digest
            record["lineage"] = lineage
            if request.request_id in self._starts:
                existing = self._starts[request.request_id]
                if existing["payload"] != record["payload"] or existing.get("lineage") != lineage:
                    raise ServiceError("REQUEST_CONFLICT")
                return dict(accepted=True, requestId=request.request_id, taskId=existing["task_id"], state="QUEUED", applied=False)
            images, expires = self._image_submission(request)
            self._remember_initial_images(record, images, expires)
            self._write_start_locked(record)
            self._starts[request.request_id] = record
            self._tasks[record["task_id"]] = record
            self._busy = True
            self._jobs.put(("related_start", start))
            return dict(accepted=True, requestId=request.request_id, taskId=record["task_id"], state="QUEUED", applied=False)

    @staticmethod
    def _inspector_unavailable(kind,reason):
        if kind=="rollbackPreview":
            return dict(available=False,reason=reason,paths=[],conflicts=[],state="UNAVAILABLE")
        result=dict(available=False,reason=reason,items=[])
        if kind=="files":result["truncated"]=False
        return result

    def _inspector_available_locked(self, kind, task_id):
        availability = self._snapshot.get("availability", {})
        if availability.get("state") == "available":
            return True
        # A spent budget halts new actions. The live owner's existing edit
        # journal can still report scoped, settled observations for this task.
        return (
            kind == "changes"
            and availability.get("state") == "unavailable"
            and availability.get("reason") == "BUDGET_OVERRUN"
            and self._facade is not None
            and self._facade_task == task_id
        )

    def _query_inspector(self,request):
        kind=request.method.removeprefix("workbench.")
        with self._lock:
            task_id=self._snapshot.get("activeSessionId")
            if task_id not in self._tasks:return self._inspector_unavailable(kind,"NO_SESSION")
            if kind == 'rollbackPreview':
                self._guard_delivery_rollback(self._tasks[task_id], request.payload)
            if self._closed:return self._inspector_unavailable(kind,"HOST_CLOSED")
            if not self._inspector_available_locked(kind, task_id):
                return self._inspector_unavailable(kind, "INSPECTOR_UNAVAILABLE")
            key=(task_id,kind)
            if key in self._inspector_cache:return self._inspector_cache.pop(key)
            if key in self._inspector_pending:
                return dict(self._inspector_unavailable(kind,"INSPECTION_PENDING"),inspectionRequestId=self._inspector_pending[key])
            if len(self._inspector_pending)>=3:return self._inspector_unavailable(kind,"INSPECTION_QUEUE_LIMIT")
            # Only current-session results are retained. The owner validates again before dispatch.
            self._inspector_results={k:v for k,v in self._inspector_results.items() if k[0]==task_id}
            self._inspector_cache={k:v for k,v in self._inspector_cache.items() if k[0]==task_id}
            self._inspector_pending[key]=request.request_id
            self._inspector_results[key]=dict(taskId=task_id,requestId=request.request_id,kind=kind,state="PENDING",version=self._inspector_version)
            self._busy=True
            self._jobs.put(("inspector_query",(request,key)))
            return dict(self._inspector_unavailable(kind,"INSPECTION_PENDING"),inspectionRequestId=request.request_id)

    def _perform_inspector_query(self,job):
        request,key=job;task_id,kind=key
        with self._lock:
            if (self._closed or self._snapshot.get("activeSessionId")!=task_id
                or self._inspector_pending.get(key)!=request.request_id):
                self._inspector_pending.pop(key,None)
                self._inspector_results.pop(key,None)
                return
        try:
            with self._lock:
                if not self._inspector_available_locked(kind, task_id):
                    raise ServiceError("INSPECTOR_UNAVAILABLE")
                record = self._tasks[task_id]
            if self._facade is None or self._facade_task!=task_id:
                self._bind_facade(record,verification_only=True)
            result=self._facade.native_inspector_query(request.request_id,kind)
            if kind=="rollbackPreview" and result.get("state")=="READY":
                # The patch contract restores explicit UTF-8 bytes. Binary before-images
                # remain private and are reported as conflicts, never converted to text.
                for path,before,_ in self._facade._session.edit_journal.rollback_operations(result["planId"],result["digest"]):
                    try:
                        if before is not None:before.decode("utf-8",errors="strict")
                    except UnicodeError:
                        result=dict(available=True,reason="RESTORE_PREIMAGE_NOT_UTF8",paths=[],
                            conflicts=[dict(path=path,reason="RESTORE_PREIMAGE_NOT_UTF8")],state="CONFLICT")
                        break
        except Exception as exc:
            result=self._inspector_unavailable(kind,getattr(exc,"code","INSPECTOR_UNAVAILABLE"))
        with self._lock:
            if self._closed or self._snapshot.get("activeSessionId")!=task_id:
                self._inspector_pending.pop(key,None)
                self._inspector_results.pop(key,None)
                return
            self._inspector_cache[key]=result
            self._inspector_pending.pop(key,None)
            self._inspector_version+=1
            # READY describes a cached terminal result, including refusal/error, not success.
            self._inspector_results[key]=dict(taskId=task_id,requestId=request.request_id,kind=kind,state="READY",version=self._inspector_version)
            self._snapshot["revision"]=str(int(self._snapshot["revision"])+1)
            target = self._tasks.get(task_id)
            if target and target.get("outcome_version") == 1:
                self._collect_outcome_facts_locked(target)
                self._write_start_locked(target)
            self._persist_projection_locked()
            # Publish readiness and release the inspector's permit together.
            # If another owner job is queued it still keeps the task busy.
            self._busy = not self._jobs.empty()

    def _workbench_record_path(self,request_id):
        return self._workbench_root/(hashlib.sha256(request_id.encode()).hexdigest()+".json")

    def _queue_file_action(self, request):
        with self._lock:
            if self._closed: raise ServiceError("HOST_CLOSED")
            p = request.payload
            if p["action"] == "OPEN_IN_VIEWER":
                result = dict(requestId=request.request_id, state="REFUSED", reasonCode="OPEN_MODE_UNSUPPORTED")
                self._snapshot["fileAction"] = result
                return result
            if p["action"] == "REVEAL":
                result = dict(requestId=request.request_id, state="REFUSED", reasonCode="REVEAL_REQUIRES_OS_QUALIFICATION")
                self._snapshot["fileAction"] = result
                return result
            ref = self._file_refs.get(p["fileRef"])
            task_id = self._snapshot.get("activeSessionId")
            if ref is None: raise ServiceError("FILE_REF_INVALID")
            if ref["taskId"] != task_id: raise ServiceError("FILE_REF_IDENTITY_MISMATCH")
            if ref["expiresAt"] <= time.monotonic(): raise ServiceError("FILE_REF_EXPIRED")
            if self._busy: raise ServiceError("TASK_BUSY")
            record = self._tasks.get(task_id)
            if record is None: raise ServiceError("NO_SESSION")
            self._guard_start_record(record)
            command = dict(request_id=request.request_id, task_id=task_id, kind="fileAction",
                payload=copy.deepcopy(p), state="QUEUED")
            self._atomic_json(self._workbench_record_path(request.request_id), command)
            self._workbench_commands[request.request_id] = command
            self._snapshot["fileAction"] = dict(requestId=request.request_id, state="QUEUED", reasonCode=None)
            completion = queue.Queue(maxsize=1)
            self._file_action_waiters[request.request_id] = completion
            self._busy = True
            self._jobs.put(("file_action", request.request_id))
        # Wait only for this request's already queued owner operation, without
        # holding the backend lock. A concurrent UI poll can never consume it.
        try:
            return completion.get(timeout=20)
        except queue.Empty:
            return dict(requestId=request.request_id, state="QUEUED", reasonCode="PREVIEW_COMPLETION_PENDING")
        finally:
            with self._lock:
                self._file_action_waiters.pop(request.request_id, None)

    def _perform_file_action(self, request_id):
        command = self._workbench_commands[request_id]
        result = dict(requestId=request_id, state="REFUSED", reasonCode="FILE_REF_INVALID")
        try:
            task_id = command["task_id"]
            ref = self._file_refs.get(command["payload"]["fileRef"])
            if ref is None: raise ServiceError("FILE_REF_INVALID")
            if ref["expiresAt"] <= time.monotonic(): raise ServiceError("FILE_REF_EXPIRED")
            if self._snapshot.get("activeSessionId") != task_id or ref["taskId"] != task_id:
                raise ServiceError("FILE_REF_IDENTITY_MISMATCH")
            target = self._tasks[task_id]
            if ("read" not in self.config.capabilities or "read" not in target["host"].get("capabilities", [])
                    or Path(ref["binding"]["workspace"]) not in tuple(Path(x).resolve() for x in self.config.workspace_allowlist)):
                raise ServiceError("READ_SCOPE")
            if self._facade is None or self._facade_task != task_id:
                raise ServiceError("FILE_REF_REVALIDATION_REQUIRED")
            session = self._facade._session
            self._capture_outcome_identity_locked(target, session)
            if target["outcome_facts"]["identity"] != ref["identity"]:
                raise ServiceError("FILE_REF_IDENTITY_MISMATCH")
            command["state"] = "CLAIMED"
            self._atomic_json(self._workbench_record_path(request_id), command)
            from ..runtime.native_workbench import NativeWorkbenchDispatcher
            with self._coding_observer(self._tasks.get(self._facade_task)):
                result.update(NativeWorkbenchDispatcher(session).preview(request_id, ref["binding"]))
        except Exception as exc:
            code = getattr(exc, "code", "FILE_PREVIEW_UNAVAILABLE")
            result.update(state="REFUSED", reasonCode=code,
                fileRead=dict(state="UNAVAILABLE", previewStatus="DENIED" if code == "READ_SCOPE" else "STALE"))
        with self._lock:
            command["state"] = result["state"]
            command["reasonCode"] = result.get("reasonCode")
            self._atomic_json(self._workbench_record_path(request_id), command)
            if self._snapshot.get("activeSessionId") == command["task_id"]:
                target = self._tasks[command["task_id"]]
                self._collect_outcome_facts_locked(target)
                self._write_start_locked(target)
                public = copy.deepcopy(result)
                public.get("fileRead", {}).pop("content", None)
                self._snapshot["fileAction"] = public
                self._snapshot["revision"] = str(int(self._snapshot["revision"])+1)
                self._persist_projection_locked()
                completion = self._file_action_waiters.get(request_id)
                if completion is not None:
                    completion.put_nowait(result)

    def _queue_workbench(self,request):
        kind="read" if request.method=="workbench.readFile" else "rollback"
        with self._lock:
            target=self._tasks.get(self._snapshot.get("activeSessionId"))
            if target is None:raise ServiceError("NO_SESSION")
            if kind == 'rollback':
                self._guard_delivery_rollback(target, request.payload)
            self._guard_start_record(target)
            if self._busy:raise ServiceError("TASK_BUSY")
            old=self._workbench_commands.get(request.request_id)
            if old is not None:
                if old["payload"]!=request.payload or old["kind"]!=kind or old["task_id"]!=target["task_id"]:
                    raise ServiceError("REQUEST_CONFLICT")
                return dict(accepted=True,requestId=request.request_id,applied=False,state="ACKNOWLEDGED")
            record=dict(request_id=request.request_id,task_id=target["task_id"],kind=kind,
                payload=copy.deepcopy(request.payload),state="QUEUED")
            self._atomic_json(self._workbench_record_path(request.request_id),record)
            self._workbench_commands[request.request_id]=record
            target["workbench_request_id"]=request.request_id
            self._write_start_locked(target)
            if kind=="read":
                self._snapshot["fileRead"]=dict(requestId=request.request_id,path=request.payload["path"],state="QUEUED",reason=None)
            else:
                self._snapshot["rollback"]=dict(requestId=request.request_id,state="QUEUED",paths=[],reason=None)
                self._snapshot["header"]["verdict"]="UNKNOWN"
                self._snapshot["header"].pop("acceptanceKind",None)
                if target.get('delivery_review'):
                    target['delivery_review']['invalidated'] = True
                    target['autonomy']['verdict'] = 'UNKNOWN'
                    self._project_autonomy_locked(target)
                    self._write_start_locked(target)
            self._busy=True;self._persist_projection_locked()
            self._jobs.put(("workbench",request.request_id))
            return dict(accepted=True,requestId=request.request_id,applied=False,state="ACKNOWLEDGED")

    def _guard_delivery_rollback(self, record, payload):
        session_id = payload.get('sessionId')
        if session_id is not None and session_id != record['task_id']:
            raise ServiceError('ROLLBACK_SESSION_MISMATCH')
        if not record.get('autonomy'):
            return
        if record['host']['autonomy']['mode'] == 'plan':
            raise ServiceError('AUTONOMY_PLAN_READ_ONLY')
        if session_id != record['task_id']:
            raise ServiceError('TARGET_SESSION_REQUIRED')
        if self._facade_task != session_id or not record.get('delivery_review') or record['autonomy']['phase'] not in {'DELIVERED', 'DELIVERED_UNVERIFIED'}:
            raise ServiceError('DELIVERY_ROLLBACK_UNAVAILABLE')

    def _mcp_operation_record_path(self,request_id):
        return self._mcp_root/(hashlib.sha256(request_id.encode()).hexdigest()+".json")

    def _queue_mcp_operation(self,request):
        """Accept one finite Host MCP operation as durable owner work.

        The acknowledgement is deliberately only `QUEUED`: an accepted intent is not an
        executed effect, and a caller that could read `applied` here would be reading a
        claim nobody has made yet. The real work happens on the single owner thread, which
        is also the only place a Core call may be issued.

        The record holds exactly what the public contract carried -- four identity fields
        and, for two operations, one Core-issued ref. Nothing wire-shaped (URL, header,
        body, argv, env) and nothing authority-shaped is accepted or persisted, because
        the Host derives all of that from the reviewed contract and the Core binding.
        """
        with self._lock:
            target=self._tasks.get(self._snapshot.get("activeSessionId"))
            if target is None:raise ServiceError("NO_SESSION")
            self._guard_start_record(target)
            # An MCP operation is NOT task execution, so it does not take the task's `_busy`
            # slot: a caller may queue one while a task is running, because the operation
            # never drives a model turn. It does, however, require the session to be stable
            # -- a record still in its restart-recovery path has no owner yet.
            if self._snapshot["header"].get("execution") in {"STARTING","UNKNOWN"}:
                raise ServiceError("TASK_BUSY")
            old=self._mcp_commands.get(request.request_id)
            if old is not None:
                # Same id, same content is a replay; anything else aliases two intents.
                if old["payload"]!=request.payload or old["task_id"]!=target["task_id"]:
                    raise ServiceError("REQUEST_CONFLICT")
                return dict(accepted=True,requestId=request.request_id,taskId=old["task_id"],applied=False,
                    state="QUEUED")
            if len(self._mcp_commands)>=_MCP_QUEUE_LIMIT:raise ServiceError("MCP_QUEUE_LIMIT")
            record=dict(request_id=request.request_id,task_id=target["task_id"],
                payload=copy.deepcopy(request.payload),state="QUEUED")
            self._atomic_json(self._mcp_operation_record_path(request.request_id),record)
            self._mcp_commands[request.request_id]=record
            target["mcp_request_id"]=request.request_id
            self._write_start_locked(target)
            self._jobs.put(("mcp_operation",request.request_id))
            return dict(accepted=True,requestId=request.request_id,taskId=target["task_id"],applied=False,state="QUEUED")

    def _perform_mcp_operation(self,request_id):
        """Owner thread only: the one place a Host MCP operation reaches Core.

        A refusal here is the operation's own outcome, recorded on its durable record and in
        the snapshot's `mcpOperation` block. It must NOT mark the whole session unavailable:
        one unconfigured or refused extension resource is a fact about that operation, not
        evidence the host is broken, and a caller must still be able to read the session and
        queue the next thing.
        """
        record=self._mcp_commands.get(request_id)
        if record is None:return
        target=self._tasks.get(record["task_id"])
        if target is None:return
        # One approval round-trip is enough: if the grant was decided and Core still will not
        # let the operation run, re-driving it forever would be a retry loop the caller cannot
        # see. The record keeps the honest state instead.
        attempts=record.get("attempts",0)
        if attempts>=2:
            record["state"]="REFUSED";record["reason"]="MCP_OPERATION_NOT_GRANTED"
            self._atomic_json(self._mcp_operation_record_path(request_id),record)
            with self._lock:
                self._snapshot["mcpOperation"]=dict(requestId=request_id,taskId=record["task_id"],
                    state="REFUSED",reason="MCP_OPERATION_NOT_GRANTED")
                # Clear only THIS operation's own ticket, never another pending operation's
                # grant: two operations can be outstanding at once, and a blanket clear would
                # make a live ticket vanish from the consumer's view.
                self._snapshot["pendingApprovals"]=[t for t in self._snapshot["pendingApprovals"]
                    if t.get("requestId")!=record.get("approval_request_id")]
                record.pop("approval_request_id",None)
                self._atomic_json(self._mcp_operation_record_path(request_id),record)
                target["mcp_request_id"]=None;self._write_start_locked(target)
                self._snapshot["revision"]=str(int(self._snapshot["revision"])+1)
                self._persist_projection_locked()
            return
        # A DEFERRED operation is not an attempt: the dispatcher refused to run it because the
        # original exchange still owns the transport. Counting that as an attempt would burn
        # the bounded retry budget on a wait, and re-driving it later under a fresh counter
        # would be a silent second chance. It stays QUEUED (no attempt consumed) and the owner
        # picks it up when the transfer has returned.
        if record.get("state")=="DEFERRED":
            record["state"]="QUEUED";record["reason"]="MCP_EXCHANGE_IN_FLIGHT"
            self._atomic_json(self._mcp_operation_record_path(request_id),record)
            # This path only observes that the wire is busy. It starts nothing, so it must
            # not advance the run's presentation on its own; the dispatcher that eventually
            # performs the record publishes its own outcome.
            return
        record["attempts"]=attempts+1
        try:
            if self._facade is None or self._facade_task!=record["task_id"]:
                self._bind_facade(target,verification_only=True)
            record["state"]="CLAIMED"
            self._atomic_json(self._mcp_operation_record_path(request_id),record)
            result=self._facade.native_mcp_operation(request_id,record["payload"])
        except Exception as exc:
            result=dict(state="UNKNOWN",reason=getattr(exc,"code","MCP_OPERATION_UNAVAILABLE"))
        with self._lock:
            state=result.get("state") or "UNKNOWN";reason=result.get("reason")
            # **Same fail-closed invariant as the pump path.** The dispatcher persists
            # DISPATCHING before it reaches Core; a record still in that state when the call
            # returned was never settled. Recording it as APPLIED would be a fabricated success
            # and re-driving it would be a second dispatch, so it is UNKNOWN with its own reason.
            if state=="DISPATCHING":
                state="UNKNOWN";reason=reason or "MCP_OPERATION_DISPATCH_INCOMPLETE"
            record["state"]=state;record["reason"]=reason
            self._atomic_json(self._mcp_operation_record_path(request_id),record)
            self._snapshot["mcpOperation"]=dict(requestId=request_id,taskId=record["task_id"],state=state,reason=reason)
            if state=="WAITING_FOR_APPROVAL":
                # A Host MCP operation is a network effect, so Core asks for its own Exact
                # approval before anything is sent. Publishing that ticket here is what makes
                # the grant VISIBLE to the consumer: an approval nobody can see is an approval
                # nobody can give, and the operation would otherwise sit at
                # WAITING_FOR_APPROVAL forever with an empty list. The record stays pending, so
                # the owner retries it on the next tick once the decision is in.
                #
                # The ticket-to-operation association is recorded on the OPERATION's own
                # durable record, not only in the header's single slot. Two MCP operations can
                # be pending at once (one deferred behind an in-flight exchange, one whose
                # approval is being decided); a single slot can only name one of them, so a
                # decision for the other would be attributed to the wrong operation -- or to
                # none, leaving the ticket queued against a dead request.
                self._publish_operation_approval(request_id,record["task_id"])
                ticket=self._operation_pending_ticket(request_id)
                if ticket is not None:
                    record["approval_request_id"]=ticket["requestId"]
                    self._atomic_json(self._mcp_operation_record_path(request_id),record)
            else:
                target["mcp_request_id"]=None;self._write_start_locked(target)
                # A terminal operation must not leave its Exact ticket in the pending list: a
                # caller who then decides it would be deciding a grant that was already
                # consumed, which Core refuses as APPROVAL_CONSUMED. Only THIS operation's
                # ticket is cleared -- another pending operation keeps its own visible grant.
                if record.get("approval_request_id"):
                    self._snapshot["pendingApprovals"]=[t for t in self._snapshot["pendingApprovals"]
                        if t.get("requestId")!=record["approval_request_id"]]
                record.pop("approval_request_id",None)
                self._atomic_json(self._mcp_operation_record_path(request_id),record)
            self._snapshot["revision"]=str(int(self._snapshot["revision"])+1)
            self._persist_projection_locked()

    def _mcp_control_pump(self):
        """Owner-thread control tick, called by a producer while a transfer is blocked.

        **What this is for.** An MCP request can take a long time to answer, and the only way
        to cancel it is a `notifications/cancelled` exchange -- which must be issued by the
        same single Runtime owner that is currently blocked waiting for the original transfer.
        Core's peer refuses any RPC from another thread (`CORE_OWNER_THREAD_REQUIRED`), and a
        timed-out socket read cannot be resumed, so the transfer runs on a worker and the owner
        is handed these ticks. Without them, "cancel an in-flight request" would mean "wait for
        it to finish, then cancel it", which is not a cancel.

        **What it must NOT do.** It must not re-bind the facade: `_bind_facade` stops the
        current facade and builds a second one, which while a run is executing would leave two
        Core peers and a discarded-but-running session. It must not recurse into `_execute`:
        the run is already on the stack above this call. And it must not publish a new
        snapshot state mid-transfer -- the transfer's own outcome owns that.

        So it does exactly one bounded unit per tick, and only when the facade is the one that
        owns this record:

          1. apply at most ONE already-decided approval whose decision is sitting in the queue
             (a decision is user input, not authority -- Core still adjudicates it), because a
             `WAITING_FOR_APPROVAL` operation cannot proceed until the owner applies it; then
          2. perform at most ONE `cancel`, because a cancel is the only operation that has a
             transport of its own while the original exchange still owns its connection.

        **Nothing else runs here.** A `get_events`, `delete_session`, `respond`, `enable` or
        `disable` queued behind the blocked POST is DEFERRED, not corrupted: it keeps its
        durable record, its request id and its approval association, and is performed by the
        ordinary owner dispatcher after the original transfer has returned. Running it here
        would either overwrite the outer exchange's connection (the `NoneType.close` failure)
        or need a second wire surface built only so something could happen during a transfer.

        A refusal here is recorded on the operation's own durable record, exactly as the
        non-pumped path does; nothing about this path can widen authority.
        """
        facade=self._facade
        if facade is None or self._closed:return
        task=self._facade_task
        if task is None:return
        applied=self._pump_apply_one_approval(facade,task)
        if applied:return
        self._pump_perform_one_operation(facade,task)

    def _pump_apply_one_approval(self,facade,task):
        """Apply one already-queued approval decision on the owner thread. True if one moved.

        The pump does not DECIDE anything: the decision was made by the user through the
        ordinary `workbench.approve` path, which is what put it in `_jobs`. Applying it means
        asking Core to record it -- Core still owns whether the decision is admissible, and a
        refusal is recorded as the refusal it is.
        """
        try:action,request=self._jobs.get_nowait()
        except queue.Empty:return False
        if action!="approval" or request is None:
            # Not an approval: put it back untouched and do nothing. Ordering is preserved
            # because the queue is FIFO and this is the head.
            self._jobs.put((action,request))
            return False
        record=self._approval_commands.get(request.request_id)
        if record is None or record.get("task_id")!=task:return False
        self._record_approval_state_locked(record, "CLAIMED")
        try:
            decision=facade.native_decide_approval(request_id=record["payload"]["requestId"],
                decision=record["payload"]["decision"])
        except Exception as exc:
            self._record_approval_state_locked(record, "REFUSED", code=getattr(exc,"code","APPROVAL_DECISION_UNAVAILABLE"))
            return True
        self._record_approval_state_locked(record, "DECIDED", core_status=decision.status)
        # A decision applied here belongs to one of two kinds of work. For a Host MCP
        # operation the grant is consumed by re-driving THAT record; without this the pump
        # could apply a ticket and leave its operation stranded at WAITING_FOR_APPROVAL until
        # something unrelated happened to wake it -- a lost decision dressed as a queued one.
        decided=record["payload"]["requestId"]
        mcp_target=self._mcp_operation_for_ticket(decided)
        if mcp_target is not None:
            with self._lock:self._jobs.put(("mcp_operation_retry",mcp_target["request_id"]))
        return True

    def _pump_perform_one_operation(self,facade,task):
        """Perform one queued MCP operation that is not terminal yet. True if one ran.

        Deliberately calls `facade.native_mcp_operation` directly rather than
        `_perform_mcp_operation`: the latter re-binds the facade when the task does not match,
        which is destructive here (see the pump docstring), and it publishes a new snapshot
        while a transfer is still in flight. The durable record is still updated, because the
        record is the operation's own outcome and a consumer reads it back from the snapshot.
        """
        for request_id,record in tuple(self._mcp_commands.items()):
            if record.get("task_id")!=task:continue
            # **A DEFERRED record is never performed by the pump, and never treated as free.**
            # It is already waiting for the wire, so re-driving it here would be a second
            # dispatch of an intent the dispatcher has just refused to run; the ordinary owner
            # path re-queues it once the transfer has returned. Skipping it keeps this tick
            # bounded -- it exists to make a cancel timely, not to drain the queue.
            if record.get("state")=="DEFERRED":continue
            # The original HTTP exchange still owns its transport. Only cancellation
            # has a separate transport; all other operations remain queued until the
            # owner returns to its ordinary dispatcher (including their approvals).
            if record.get("payload",{}).get("operation")!="cancel":continue
            if record.get("state") in {"APPLIED","REFUSED","UNKNOWN"}:continue
            if record.get("state")=="CLAIMED":continue
            record["state"]="CLAIMED"
            try:self._atomic_json(self._mcp_operation_record_path(request_id),record)
            except OSError:pass
            try:result=facade.native_mcp_operation(request_id,record["payload"])
            except Exception as exc:
                result=dict(state="UNKNOWN",reason=getattr(exc,"code","MCP_OPERATION_UNAVAILABLE"))
            state=result.get("state") or "UNKNOWN";reason=result.get("reason")
            # **A control-path refusal is this exchange's own outcome, not a crash of the
            # transfer.** `MCP_CONTROL_PUMP_FAILED` means the owner control tick raised while
            # the transfer was still running: the transfer's bytes and Core's settlement were
            # already recorded before it was surfaced, so the operation is not a success and
            # is not silently dropped -- it is recorded as the unknown-with-receipt it is.
            if state=="DISPATCHING" and reason=="MCP_CONTROL_PUMP_FAILED":
                state="UNKNOWN";reason="MCP_CONTROL_PUMP_FAILED"
            if state=="DISPATCHING":
                # The dispatcher persists DISPATCHING before it reaches Core. A record that is
                # still DISPATCHING after the call returned was never settled by it; recording
                # it as APPLIED would be a fabricated success and re-driving it would be a
                # second dispatch, so it stays UNKNOWN with its own receipt.
                state="UNKNOWN";reason=reason or "MCP_OPERATION_DISPATCH_INCOMPLETE"
            record["state"]=state;record["reason"]=reason
            try:self._atomic_json(self._mcp_operation_record_path(request_id),record)
            except OSError:pass
            with self._lock:
                self._snapshot["mcpOperation"]=dict(requestId=request_id,taskId=task,state=state,reason=reason)
                if state!="WAITING_FOR_APPROVAL":
                    target=self._tasks.get(task)
                    if target is not None and target.get("mcp_request_id")==request_id:
                        target["mcp_request_id"]=None
                        self._write_start_locked(target)
                    # Only this operation's own ticket leaves the list; a different pending
                    # operation's grant must stay visible and decidable.
                    self._snapshot["pendingApprovals"]=[t for t in self._snapshot["pendingApprovals"]
                        if t.get("requestId")!=record.get("approval_request_id")]
                    record.pop("approval_request_id",None)
                    try:self._atomic_json(self._mcp_operation_record_path(request_id),record)
                    except OSError:pass
                else:
                    self._publish_operation_approval(request_id,task)
                    ticket=self._operation_pending_ticket(request_id)
                    if ticket is not None:
                        record["approval_request_id"]=ticket["requestId"]
                        try:self._atomic_json(self._mcp_operation_record_path(request_id),record)
                        except OSError:pass
                self._snapshot["revision"]=str(int(self._snapshot["revision"])+1)
                self._persist_projection_locked()
            return True
        return False

    def _mcp_refs(self):
        """Core-issued refs a consumer may legitimately name in `mcpOperation`.

        Both lists are HANDLES, never authority and never an answer:

          * `serverRequests` -- refs of server-initiated requests Core recorded and that this
            Host has not yet answered. Naming one in `respond` is the only way that positive
            path is reachable at all, and the answer itself is Core's derivation, re-derived
            and compared by Core. A ref that is unknown, already answered, from another
            session or invented by a caller is refused by Core.
          * `inFlightExchanges` -- refs of dispatches this Host actually sent and still
            considers in flight. Naming one in `cancel` is the only way a cancel can be
            admitted, and the notification's rpc id comes from Core's own record, not from here.

        A Host that could not publish these would make `respond` and `cancel` unreachable from
        any consumer, which is exactly the gap this closes. Nothing here can be supplied BY a
        caller, and neither list carries a result, an error, a path or a permission.
        """
        facade=self._facade
        if facade is None:return dict(serverRequests=[],inFlightExchanges=[])
        try:producers=facade.native_mcp_producers()
        except Exception:return dict(serverRequests=[],inFlightExchanges=[])
        server=[];inflight=[]
        for producer in producers:
            server.extend(producer.server_request_refs())
            inflight.extend(producer.pump_snapshot()["in_flight"])
        return dict(serverRequests=sorted(server),inFlightExchanges=sorted(inflight))

    def _operation_pending_ticket(self,request_id):
        """This operation's own PENDING Exact ticket, matched by its Core-derived invocation id.

        The invocation id is Core's: `NativeMcpOperationDispatcher` derives `mcp-op-<sha>` from
        (run, request id, operation) and binds the named action under it, so the ticket carries
        that id. Matching on it is what makes "this ticket is THIS operation's grant" a fact
        instead of a guess about ordering.
        """
        record=self._mcp_commands.get(request_id)
        if record is None or self._facade is None:return None
        invocation=None
        try:
            producers=self._facade.native_mcp_producers()
        except Exception:
            producers=()
        # The dispatcher keys the named action by that digest; recompute it here from the same
        # three inputs rather than reading it back out of the operation's private state.
        session=getattr(self._facade,"_session",None)
        run_id=getattr(session,"run_id",None)
        if not run_id:return None
        operation=record.get("payload",{}).get("operation")
        if not isinstance(operation,str):return None
        invocation="mcp-op-"+hashlib.sha256((run_id+"\0"+request_id+"\0"+operation).encode()).hexdigest()
        for ticket in self._snapshot.get("pendingApprovals",[]):
            if ticket.get("invocationId")==invocation and ticket.get("status")=="PENDING":
                return ticket
        return None

    def _mcp_operation_for_ticket(self,ticket_request_id):
        """The ONE durable MCP operation record this Exact ticket was published for, or None.

        A ticket is named by Core's `request_id`. Two operations can be pending at once, so
        the association is stored per record when the ticket is published (`approval_request_id`)
        and cleared whenever that operation reaches a terminal state. An absent association is
        NOT a licence to guess: returning None leaves the decision to the ordinary
        workbench/verification/loop branches, which is the pre-existing behaviour.
        """
        if not isinstance(ticket_request_id,str):return None
        matches=[record for record in tuple(self._mcp_commands.values())
            if record.get("approval_request_id")==ticket_request_id
            and record.get("state") not in {"APPLIED","REFUSED","UNKNOWN"}]
        if len(matches)!=1:return None
        return matches[0]

    def _publish_operation_approval(self,request_id,task_id):
        """Surface the Exact ticket a Host MCP operation is waiting on, or clear it.

        Only PENDING tickets are surfaced: once the decision is in, the ticket has moved to
        ALLOWED/CONSUMED/DENIED and is no longer something a consumer can act on. In that case
        the operation is left for the retry to perform -- it is NOT cleared here, because a
        decided grant is precisely when the work should now happen.
        """
        tickets=[]
        try:
            for ticket in self._facade.native_approval_records():
                if ticket.status!='PENDING':continue
                expiry=datetime.fromisoformat(ticket.expires_at.replace('Z','+00:00'))
                if expiry.tzinfo is None or expiry<=datetime.now(timezone.utc):continue
                tickets.append(dict(requestId=ticket.request_id,toolId=ticket.action,
                    summary=ticket.action+' '+json.dumps(ticket.actual_args,ensure_ascii=False,sort_keys=True)[:8192],
                    argsDigest=ticket.args_digest,expiresAt=ticket.expires_at,authorityRevision=ticket.authority_revision,
                    invocationId=ticket.invocation_id,status=ticket.status))
        except Exception:
            tickets=[]
        with self._lock:
            tickets = self._actionable_approvals_locked(tickets, task_id)
            self._snapshot["pendingApprovals"]=tickets
            if tickets:
                self._snapshot["header"].update(execution="WAITING_FOR_APPROVAL",verdict="UNKNOWN",responseEnded=False)
                self._snapshot["availability"]=dict(state="available",reason=None)
        # No PENDING ticket. Either it was decided (the retry will perform the operation) or it
        # expired; a retry is already bounded by the record's attempt counter, so leave the
        # record pending and let the retry decide -- never clear it here on a decided grant.
        return

    def _perform_workbench(self,request_id):
        record=self._workbench_commands[request_id];target=self._tasks[record["task_id"]]
        if self._facade is None or self._facade_task!=record["task_id"]:
            self._bind_facade(target,verification_only=True)
        record["state"]="CLAIMED"
        self._atomic_json(self._workbench_record_path(request_id),record)
        result=self._facade.native_workbench(request_id,record["kind"],record["payload"])
        self._publish(self._snapshot["header"].get("execution") or "FINISHED")
        with self._lock:
            state=result["state"];reason=result.get("reason")
            rows=result.get("rows",[])
            if record["kind"]=="read":
                view=dict(requestId=request_id,path=record["payload"]["path"],state=state,reason=reason)
                if state=="READABLE":view["artifactId"]=rows[0]["artifact_id"]
                self._snapshot["fileRead"]=view
            else:
                restored=[row["args"]["path"] for row in rows if row["state"]=="SETTLED"]
                if state in {"REFUSED","UNKNOWN"} and restored:state="PARTIAL"
                self._snapshot["rollback"]=dict(requestId=request_id,state=state,paths=restored,reason=reason)
                self._snapshot["header"]["verdict"]="UNKNOWN"
                self._snapshot["header"].pop("acceptanceKind",None)
            record["state"]=state
            self._atomic_json(self._workbench_record_path(request_id),record)
            if state!="WAITING_FOR_APPROVAL":
                target["workbench_request_id"]=None;self._write_start_locked(target)
            self._inspector_cache.clear()
            self._snapshot["revision"]=str(int(self._snapshot["revision"])+1)
            self._persist_projection_locked()

    def _public_raw_catalogue(self, raw_root):
        """Filter private identities before the stdout/stderr reader opens any body."""
        from ..runtime.raw_artifacts import TypedRawArtifactStorage, RawArtifactRefused, _object
        from ..runtime.native_mcp import McpRawStorage
        raw=TypedRawArtifactStorage(root=raw_root)
        expected={'version','storage_kind','artifact_id','stream','size_bytes','sha256','capture_complete','readable'}
        records=[]
        for number,path in enumerate(raw.root.glob('*.raw.meta.json')):
            if number>=raw.max_artifacts:raise RawArtifactRefused('ARTIFACT_METADATA_LIMIT')
            try:
                if raw._is_link(path) or path.stat().st_size>16384:raise ValueError()
                with path.open('rb') as source:encoded=source.read(16385)
                if len(encoded)>16384:raise ValueError()
                value=json.loads(encoded.decode('utf-8',errors='strict'),object_pairs_hook=_object)
                if (type(value) is not dict or set(value)!=expected or type(value['version']) is not int or value['version']!=1
                    or value['storage_kind']!='raw_bytes' or type(value['artifact_id']) is not str
                    or value['stream'] not in McpRawStorage.streams or type(value['size_bytes']) is not int
                    or not 0<=value['size_bytes']<=raw.max_artifact_bytes or type(value['sha256']) is not str
                    or len(value['sha256'])!=64 or any(c not in '0123456789abcdef' for c in value['sha256'])
                    or type(value['capture_complete']) is not bool or type(value['readable']) is not bool
                    or path.name!=hashlib.sha256(value['artifact_id'].encode()).hexdigest()+'.raw.meta.json'):raise ValueError()
                identifier=value['artifact_id']
                if identifier.startswith(("preview-file:", "review-file:")):continue
                if McpRawStorage.is_private_identifier(identifier):
                    if len(identifier)!=72 or any(c not in '0123456789abcdef' for c in identifier[8:]):raise ValueError()
                    continue
                if not self._facade.native_raw_public(identifier):continue
                pointer,_=raw._load(identifier)
                records.append(pointer)
            except (OSError,ValueError,KeyError,TypeError,UnicodeError,RecursionError):
                raise RawArtifactRefused('ARTIFACT_METADATA_INVALID') from None
        return tuple(records)

    def _read_artifact(self, payload):
        # A preview capture grants no durable public-body capability. Every new
        # preview must re-enter the owner and current Core read authorization.
        if payload["artifactId"].startswith("preview-file:"):
            raise ServiceError("PREVIEW_REVALIDATION_REQUIRED")
        if payload["artifactId"].startswith("review-file:"):
            raise ServiceError("REVIEW_CAPTURE_REVALIDATION_REQUIRED")
        from ..runtime.native_mcp import McpRawStorage
        if McpRawStorage.is_private_identifier(payload['artifactId']):raise ServiceError('UNKNOWN_ARTIFACT')
        task_id = self._snapshot["activeSessionId"]
        record = next((r for r in self._starts.values() if r["task_id"] == task_id), None)
        if record is None:
            raise ServiceError("NO_SESSION")
        if "read" not in record["host"]["capabilities"] or Path(record["payload"]["workspacePath"]).resolve() not in tuple(Path(x).resolve() for x in self.config.workspace_allowlist):
            raise ServiceError("UNAUTHORISED")
        from ..runtime.raw_artifacts import TypedRawArtifactStorage, RawArtifactRefused
        raw_root = Path(record["host"]["artifact_root"]) / "raw"
        if payload['artifactId'].startswith('native:') and ':metadata:' in payload['artifactId']:
            if not any(item['artifactId']==payload['artifactId'] for item in self._snapshot['artifacts']):raise ServiceError('UNKNOWN_ARTIFACT')
        if raw_root.is_dir():
            raw = TypedRawArtifactStorage(root=raw_root)
            try:
                page = raw.read_page(payload["artifactId"], offset=payload.get("offset", 0), limit=payload.get("limit", 65536))
                return asdict(page)
            except RawArtifactRefused as exc:
                if exc.code != "UNKNOWN_ARTIFACT":
                    raise ServiceError(exc.code) from None
        if self._facade is not None and task_id == self._facade_task:
            chunk, refusal = self._facade.read_artifact(artifact_id=payload["artifactId"], offset=payload.get("offset", 0), limit=payload.get("limit", 65536))
        else:
            from ..runtime.artifacts import ArtifactStore
            root = self.root / "tasks" / task_id.removeprefix("desktop-") / "runtime" / "artifacts"
            if not root.is_dir():
                raise ServiceError("NOT_READABLE")
            store = ArtifactStore(root=root)
            chunk, refusal = store.read(artifact_id=payload["artifactId"], offset=payload.get("offset", 0), limit=payload.get("limit", 65536))
        if refusal:
            raise ServiceError(refusal.value)
        return asdict(chunk)

    # ---- G04: the SESSION-REWIND column (a different object from the file rollback) ------
    @staticmethod
    def _rewind_store(record):
        from ..runtime.conversation_checkpoint import REWIND_STORE_NAME, SessionRewindStore
        artifact_root = record["host"].get("artifact_root")
        if not artifact_root:
            raise ServiceError("REWIND_STORE_UNAVAILABLE")
        return SessionRewindStore(Path(artifact_root).parent / REWIND_STORE_NAME)

    def _rewind_identity(self, record):
        """The session identity a rewind anchor is bound to: task + run, never a path."""
        session = getattr(getattr(self._facade, "_session", None), "run_id", None)
        run_id = str(session or record.get("run_id") or "")
        if not run_id:
            raise ServiceError("REWIND_REQUIRES_AN_OPEN_RUN")
        return record["task_id"], run_id

    def _rewind(self, request):
        """preview | record | restore. Never grants authority; never replays an effect."""
        from ..runtime.conversation_checkpoint import (
            RewindRefused, build_rewind_view, rewind_enabled, CheckpointRefused,
            REWIND_DISABLE_SWITCH,
        )
        action = request.payload["action"]
        with self._lock:
            task_id = self._snapshot.get("activeSessionId")
            record = self._tasks.get(task_id) if task_id else None
            if record is None:
                raise ServiceError("NO_SESSION")
            if record.get('autonomy') and action == 'restore':
                raise ServiceError('AUTONOMY_REWIND_READ_ONLY')
            if self._closed:
                raise ServiceError("HOST_CLOSED")
            # The switch is a HOST policy: with it off the whole column is unavailable and
            # `record`/`restore` are refused -- an unavailable feature must not silently act.
            if not rewind_enabled():
                return {"action": action, "available": False, "rewound": False,
                        "reason": REWIND_DISABLE_SWITCH + " is off", "column": "SESSION_REWIND"}
            run_id = str(record.get("run_id") or "")
            if action != "preview" and not run_id:
                raise ServiceError("REWIND_REQUIRES_AN_OPEN_RUN")
        store = self._rewind_store(record)
        try:
            if action == "preview":
                view = build_rewind_view(store=store, task_id=task_id, run_id=run_id,
                                         anchor_name=request.payload.get("anchorName") or "")
                return {**view.to_dict(), "action": "preview"}
            if action == "record":
                identity = self._rewind_identity(record)
                classify, scope_check = self._rewind_path_classifier(record)
                if scope_check == "DEGRADED":
                    # no live policy and no persisted admission: a new anchor must not be
                    # minted against an unknown scope -- the existing anchors stay usable.
                    from ..runtime.conversation_checkpoint import RewindRefused
                    raise RewindRefused("REWIND_SCOPE_UNAVAILABLE", "no LIVE or PERSISTED scope for a new anchor")
                anchor, capture = self._build_rewind_anchor(record, identity, request.payload["anchorName"], classify=classify)
                capture["scope_check"] = scope_check
                receipt = store.record(anchor)
                with self._lock:
                    self._snapshot["rewind"] = {"action": "record", "recorded": receipt.get("recorded"),
                                                "anchorName": anchor.anchor_name, "runId": identity[1],
                                                "capture": capture}
                    self._snapshot["revision"] = str(int(self._snapshot["revision"]) + 1)
                    self._persist_projection_locked()
                return {"action": "record", "recorded": receipt.get("recorded"),
                        "anchorName": anchor.anchor_name, "available": True,
                        "column": "SESSION_REWIND", "capture": capture}
            identity = self._rewind_identity(record)
            name = request.payload["anchorName"]
            anchor = store.get(task_id=identity[0], run_id=identity[1], name=name)
            if anchor is None:
                raise ServiceError("REWIND_ANCHOR_UNKNOWN")
            # RESTORE under the CURRENT rules (R-a), then put the session back too. A digest
            # cannot put bytes back, so the anchored preimages are rewritten and re-hashed;
            # every path is re-adjudicated first -- old anchors included -- and a refused
            # path writes NOTHING. The PUBLIC rows preimage (if the anchor carries one) is
            # verified against the anchor digest and only then adopted, so `rewound=true`
            # means the session context really returned, not that bytes matched by luck.
            workspace_root = Path(record["payload"]["workspacePath"])
            from ..runtime.conversation_checkpoint import (
                history_digest, read_rewind_conversation, restore_rewind_files)
            classify, scope_check = self._rewind_path_classifier(record)
            if scope_check == "DEGRADED":
                # owner ruling 2026-11-14: when the task's permissions cannot be verified,
                # STATUS REMAINS VIEWABLE (preview) but neither record nor restore writes.
                from ..runtime.conversation_checkpoint import RewindRefused as _RR
                raise _RR("REWIND_SCOPE_UNAVAILABLE",
                          "restore writes require a verifiable LIVE or PERSISTED scope")
            restored, unchanged, unavailable, refused, write_failed = restore_rewind_files(
                store_path=store.path, anchor=anchor, workspace_root=workspace_root,
                refuse_path=classify)
            with self._lock:
                _, digest_now, _ = self._rewind_conversation_source(record)
                context_restored = digest_now == anchor.conversation_digest
                context_note = ""
                if not context_restored and anchor.conversation_digest:
                    payload = read_rewind_conversation(store.path, anchor.conversation_digest)
                    if payload is None:
                        context_note = "REWIND_CONTEXT_PREIMAGE_MISSING"
                    else:
                        try:
                            rows = json.loads(payload.decode("utf-8"))
                        except ValueError:
                            rows = None
                        if not (isinstance(rows, list)
                                and history_digest(rows) == anchor.conversation_digest):
                            context_note = "REWIND_CONTEXT_PREIMAGE_DIGEST_MISMATCH"
                        else:
                            self._rows = [dict(eventId=r.get("event_id", ""), kind=r.get("kind", ""),
                                               summary=r.get("summary", ""), source="runtime",
                                               timestamp=None)
                                          for r in rows if isinstance(r, dict)]
                            _, digest_now, _ = self._rewind_conversation_source(record)
                            context_restored = digest_now == anchor.conversation_digest
                _, current_workspace = self._rewind_current(record, anchor)
                view = build_rewind_view(store=store, task_id=identity[0], run_id=identity[1],
                                         anchor_name=name, current_conversation_digest=digest_now,
                                         current_workspace=current_workspace,
                                         settled_effects=self._rewind_settled_effects(record))
                result = {**view.to_dict(), "action": "restore",
                          "files_written": list(restored), "files_already_anchored": list(unchanged),
                          "files_unavailable": list(unavailable), "files_refused": list(refused),
                          "files_write_failed": list(write_failed), "context_note": context_note,
                          "scope_check": scope_check}
                if context_restored:
                    self._update_timeline_locked()
                self._snapshot["rewind"] = result
                self._snapshot["revision"] = str(int(self._snapshot["revision"]) + 1)
                self._persist_projection_locked()
            return result
        except RewindRefused as refused:
            raise ServiceError(refused.code) from None
        except CheckpointRefused as refused:
            raise ServiceError(refused.code) from None

    def _rewind_conversation_source(self, record):
        """ONE digest + its SOURCE for both record and restore: 'checkpoint' = the inherited
        parent context (static for this session, never rewritten by a rewind), 'rows' = the
        Host's PUBLIC projection (restorable). Using two different sources would make
        `rewound` depend on which side ran first rather than on the context."""
        from ..runtime.conversation_checkpoint import history_digest
        session = getattr(self._facade, "_session", None)
        checkpoint = getattr(session, "conversation_checkpoint", None)
        digest = getattr(checkpoint, "digest", "") or ""
        if digest:
            return "checkpoint", str(digest), None
        rows = [{"summary": row.get("summary", ""), "kind": row.get("kind", ""),
                 "event_id": row.get("eventId", "")} for row in (self._rows or ())]
        return "rows", history_digest(rows), rows

    def _rewind_conversation_digest(self, record):
        return self._rewind_conversation_source(record)[1]

    def _build_rewind_anchor(self, record, identity, name, classify=None):
        """The anchor records PUBLIC context + file digests. Never private material.

        S-a (owner ruling 2026-11-14): the capture set is exactly what the CURRENT policy
        would let a restore put back; credentials, private continuation, approval and
        recovery material never enter the content store; truncation, read failures and
        exclusions are reported, never absorbed. The PUBLIC rows preimage is stored in its
        own namespace so a later restore can really put the session back (verified against
        the anchor digest; missing/mismatched preimages degrade explicitly, never fabricate).
        """
        from ..runtime.conversation_checkpoint import RewindAnchor, store_rewind_conversation
        import datetime as _dt
        task_id, run_id = identity
        workspace, capture = self._rewind_workspace_digests(record, classify=classify)
        source, digest, rows = self._rewind_conversation_source(record)
        if source == "rows" and rows is not None:
            payload = json.dumps(rows, ensure_ascii=False, sort_keys=True).encode("utf-8")
            store_rewind_conversation(self._rewind_store(record).path, digest=digest, payload=payload)
        capture["conversation_source"] = source
        anchor = RewindAnchor(
            anchor_name=name,
            parent_task_id=task_id, parent_run_id=run_id,
            conversation_digest=digest,
            workspace_digests=tuple(sorted(workspace.items())),
            recorded_at=_dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            generation=int(record.get("outcome_version") or 0))
        return anchor, capture

    def _rewind_path_classifier(self, record):
        """ONE per-path adjudicator for capture and restore, in THREE honest modes.

        LIVE      -- the session's current Core policy (`_current_native_path_policy`):
                     the full gate, shared with the G03 writeback path.
        PERSISTED -- a fresh/cold process has no live Core admission, but the task's OWN
                     admitted scope IS persisted in its record (`host.draft`: allowed_paths
                     + mustNotModify). Re-adjudicating against the persisted admission is
                     still the current task's effective permissions -- it is what the task
                     was AUTHORIZED with, and it is what makes cross-process / crash
                     recovery restores possible at all.
        DEGRADED  -- neither is derivable (owner ruling 2026-11-14/15): status stays
                     viewable, but NEITHER record NOR restore writes -- record raises
                     REWIND_SCOPE_UNAVAILABLE at the record branch, restore raises it at
                     the restore branch, both before any byte is touched.

        The named codes (WRITE_SCOPE / MUST_NOT_MODIFY / PRIVATE_HOST_PATH / SENSITIVE_PATH)
        are the gate's own. Returns (classify, scope_check).
        """
        from ..runtime.native_paths import NativePathPolicy, NativePathRefused, sensitive_path
        session = getattr(self._facade, "_session", None)
        get_policy = getattr(session, "_current_native_path_policy", None)

        def make_classify(policy):
            def classify(rel: str) -> str | None:
                # The writeback gate protects the tests/ tree BY CONSTRUCTION
                # (`ControlledWriteback._target`: rel in protected or rel.startswith("tests/")),
                # so the rewind paths share that exact rule: no write path may touch the
                # protected tests, whatever the current projection says about write scopes.
                if rel == "tests" or rel.startswith("tests/"):
                    return "MUST_NOT_MODIFY"
                try:
                    policy.check(rel, write=True)
                except NativePathRefused as refused:
                    return refused.code
                return None
            return classify

        if get_policy is not None:
            try:
                policy = get_policy()
                return make_classify(policy), "LIVE"
            except Exception:  # noqa: BLE001 -- fall through to the persisted admission
                pass

        # PERSISTED only when the task, the workspace identity AND the admitted scope are
        # all verifiable from the persisted record: the same start guard the formal entry
        # uses (confirmation digest + binding), plus a concrete workspace and scope.
        try:
            self._guard_start_record(record)
            identity_verifiable = True
        except Exception:  # noqa: BLE001 -- an unverifiable identity is not a permission
            identity_verifiable = False
        draft = ((record.get("host") or {}).get("draft") or {})
        workspace_raw = (record.get("payload") or {}).get("workspacePath")
        # draft entries are structured ({value, origin, source_text}) or plain strings
        def _scope_value(p):
            return str(p.get("value")) if isinstance(p, dict) and p.get("value") is not None else str(p)
        allowed = tuple(_scope_value(p) for p in (draft.get("allowed_paths") or ()) if _scope_value(p))
        protected = tuple(_scope_value(p) for p in
                          (draft.get("must_not_modify") or draft.get("mustNotModify") or ())
                          if _scope_value(p))
        if identity_verifiable and allowed and workspace_raw:
            try:
                policy = NativePathPolicy(workspace_root=Path(workspace_raw), read_scopes=(".",),
                                          write_scopes=allowed, must_not_modify=protected)
                return make_classify(policy), "PERSISTED"
            except Exception:  # noqa: BLE001 -- a malformed admission degrades explicitly
                pass

        def classify_constant(rel: str) -> str | None:
            if rel == "tests" or rel.startswith("tests/"):
                return "MUST_NOT_MODIFY"
            if sensitive_path(Path(rel)):
                return "SENSITIVE_PATH"
            return None

        return classify_constant, "DEGRADED"

    def _rewind_workspace_digests(self, record, classify=None):
        """Capture what a rewind must be able to PUT BACK, and nothing else (S-a).

        `allowed_paths` still only enumerates candidates; the per-path decision is the
        CURRENT task policy's write gate, so a path that could not be restored is not
        persisted either. Credentials, private continuation, approval and recovery material
        are excluded by the gate + the sensitive-name rules. Truncation, read failures and
        every exclusion are REPORTED, never absorbed silently.
        """
        from ..runtime.conversation_checkpoint import store_rewind_preimage
        root = Path(record["payload"]["workspacePath"])
        store_path = self._rewind_store(record).path
        if classify is None:
            classify = self._rewind_path_classifier(record)[0]
        digests, excluded, read_failed, oversized = {}, [], [], []
        truncated = 0
        skip = {".git", ".hg", ".svn", "__pycache__", "node_modules", ".venv", "venv",
                ".pytest_cache", ".mypy_cache", "dist", "build"}
        for path in sorted(root.rglob("*")):
            if not path.is_file():
                continue
            rel = path.relative_to(root)
            if any(part in skip for part in rel.parts):
                continue
            if len(digests) >= REWIND_MAX_FILES:
                truncated += 1
                continue
            rel_posix = rel.as_posix()
            code = classify(rel_posix)
            if code:
                excluded.append({"path": rel_posix, "code": code})
                continue
            try:
                data = path.read_bytes()
            except OSError as exc:
                read_failed.append({"path": rel_posix, "error": type(exc).__name__})
                continue
            if len(data) > 512 * 1024:
                oversized.append({"path": rel_posix, "bytes": len(data)})
                continue
            digests[rel_posix] = store_rewind_preimage(store_path, rel=rel_posix, data=data)
        report = {"captured": len(digests), "excluded": excluded, "read_failed": read_failed,
                  "oversized": oversized, "truncated": truncated}
        return digests, report

    def _rewind_current(self, record, anchor):
        import hashlib as _h
        root = Path(record["payload"]["workspacePath"])
        current = {}
        for rel, _digest in anchor.workspace_digests:
            path = root / rel
            if path.is_file():
                current[rel] = _h.sha256(path.read_bytes()).hexdigest()
        return self._rewind_conversation_digest(record), current

    def _rewind_settled_effects(self, record):
        """Settled facts are REPORTED, never replayed. Unknown stays unknown."""
        rows = []
        for item in (self._snapshot.get("artifacts") or ()):
            rows.append({"artifact_id": item.get("artifactId"), "settlement": "SETTLED_KNOWN"})
        return rows


        """A retained completion selects read-only recovery, never new execution.

        The projection can predate the final check after a crash. The dispatcher
        independently requires its original complete, bound checkpoint and asks
        Core for current acceptance; this marker does not grant an effect.
        """
        if (record and record.get("task_id") == self._snapshot["activeSessionId"]
                and record.get("run_id") and self._snapshot.get("pendingReviews")
                and self._snapshot["header"].get("execution") != "CANCELLED"):
            return record.get("completed_verification_request_id")
        return None

    def _completed_review_request(self, record):
        """A retained completion selects read-only recovery, never new execution.

        The projection can predate the final check after a crash. The dispatcher
        independently requires its original complete, bound checkpoint and asks
        Core for current acceptance; this marker does not grant an effect.
        """
        if (record and record.get("task_id") == self._snapshot["activeSessionId"]
                and record.get("run_id") and self._snapshot.get("pendingReviews")
                and self._snapshot["header"].get("execution") != "CANCELLED"):
            return record.get("completed_verification_request_id")
        return None

    def _queue_recovery_locked(self, request):
        task_id = self._snapshot["activeSessionId"]
        record = next((r for r in self._starts.values() if r["task_id"] == task_id), None)
        if record is None:
            raise ServiceError("NO_SESSION")
        if record.get("termination", {}).get("reason") == "MODEL_REQUEST_FAILED_OR_UNKNOWN":
            raise ServiceError("MODEL_OUTCOME_UNKNOWN_NO_REPLAY")
        self._guard_start_record(record)
        if self._busy:
            raise ServiceError("SESSION_IN_USE")
        token = hashlib.sha256(request.request_id.encode()).hexdigest()
        path = self._control_root / (token + ".json")
        if path.exists():
            raise ServiceError("OUTCOME_UNKNOWN")
        self._atomic_json(path, dict(request_id=request.request_id, task_id=task_id, state="QUEUED", verb="resume"))
        self._busy = True
        self._jobs.put(("recover", (request, record, path)))
        return dict(accepted=True, requestId=request.request_id, state="ACKNOWLEDGED", applied=False)

    @staticmethod
    def _start_reply(record):
        answer = dict(accepted=True, requestId=record['request_id'], taskId=record['task_id'],
                      state='QUEUED', discovery=record.get('discovery') is True)
        if state := record.get('autonomy'):
            answer.update(autonomyMode=state['requested_mode'], phase=state['phase'], isolationState=state['isolation_state'])
        return answer

    def _autonomy_ready(self, policy, manifest, workspace):
        if self.config.native_command_config is None or not policy or not manifest:
            return 'ISOLATION_NOT_CONFIGURED'
        from ..runtime.process_isolation import IsolationUnavailable, check_isolation_ready

        try:
            stage = Path(policy['staging_root']).resolve()
            root = Path(workspace).resolve()
            if stage == root or stage.is_relative_to(root) or root.is_relative_to(stage):
                return 'ISOLATION_STAGING_OVERLAP'
            check_isolation_ready(policy, manifest)
        except (ValueError, OSError, IsolationUnavailable) as exc:
            return getattr(exc, 'code', 'ISOLATION_UNAVAILABLE')
        return None

    def _autonomy_admission(self, request, task_id, mode, *, parent=None, proposal=None):
        from .task_drafts import autonomy_intent, build_autonomy_draft
        from ..runtime.draft_proposals import autonomy_proposal_checks, freeze_autonomy_oracle

        c = self.config
        workspace, prompt = request.payload['workspacePath'], request.payload['prompt']
        source = parent['autonomy'] if parent is not None else None
        if source is None:
            registrations = [copy.deepcopy(row) for row in c.autonomous_checks
                             if Path(row['workspace']).resolve() == Path(workspace).resolve()]
            intent = autonomy_intent(workspace, prompt, registrations)
            policy, manifest = copy.deepcopy(c.isolated_check), copy.deepcopy(c.autonomy_supply_manifest)
            if policy is not None:
                policy.setdefault('writable_subdir', 'results')
                policy.setdefault('max_timeout_s', 300)
            isolation_reason = self._autonomy_ready(policy, manifest, workspace) if mode != 'plan' else 'PLAN_READ_ONLY'
        else:
            registrations = copy.deepcopy(source['registrations'])
            intent = copy.deepcopy(source['intent'])
            policy, manifest = copy.deepcopy(source['configured_isolation']), copy.deepcopy(source['supply_manifest'])
            isolation_reason = source['isolation_reason']
            if isolation_reason == 'PLAN_READ_ONLY' and mode != 'plan':
                isolation_reason = self._autonomy_ready(policy, manifest, workspace)
        if mode == 'full_auto' and isolation_reason:
            raise ServiceError('ISOLATION_UNAVAILABLE')
        if proposal is not None:
            if intent['conflict'] or intent['invalid_check']:
                raise ServiceError('AUTONOMY_INTENT_NEEDS_CLARIFICATION')
            intent['checks'] = autonomy_proposal_checks(workspace, intent, proposal, registrations)
        total = c.task_budget.model_dump(mode='json')
        total_turns = c.task_max_turns
        if source is None:
            exploration = (mode == 'plan' or not intent['read_only'] and any(intent[key] for key in
                ('unresolved', 'protected', 'conflict', 'has_assertions', 'invalid_check')))
            if intent['checks'] and isolation_reason:
                exploration = True
            if exploration:
                plan_budget = {key: max(1, value // 4) if value else 0 for key, value in total.items()}
                plan_turns = max(1, total_turns // 4)
                execution_budget = {key: total[key] - plan_budget[key] for key in total}
                execution_turns = total_turns - plan_turns
            else:
                plan_budget, plan_turns = {}, 0
                execution_budget, execution_turns = total, total_turns
        else:
            exploration = False
            plan_budget, plan_turns = source['exploration_budget'], source['exploration_turns']
            execution_budget, execution_turns = source['execution_budget'], source['execution_turns']
        execution_mode = 'plan' if exploration or intent['read_only'] and proposal is None else mode
        proof_intent = None if execution_mode == 'plan' else intent
        draft, writes, contract, checks = build_autonomy_draft(task_id=task_id, workspace=workspace,
            prompt=prompt, intent=proof_intent, proposal=proposal, brief=source is not None)
        if source is not None and not writes and not checks and mode != 'plan':
            raise ServiceError('AUTONOMY_INTENT_NEEDS_CLARIFICATION')
        blocked = 'ISOLATION_UNAVAILABLE' if checks and isolation_reason else None
        if source is not None and (execution_turns < 1 or any(execution_budget[key] < bound for key, bound
                in c.model_request_bounds.model_dump(mode='json').items())):
            blocked = 'AUTONOMY_EXECUTION_BUDGET_UNAVAILABLE'
        state = dict(requested_mode=mode, phase='QUEUED',
            isolation_state='NOT_APPLICABLE' if execution_mode == 'plan' else
                'UNAVAILABLE' if isolation_reason else 'CONFIGURED',
            isolation_reason=isolation_reason, configured_isolation=policy, supply_manifest=manifest,
            exploration=exploration, intent=intent, registrations=registrations,
            exploration_budget=plan_budget, exploration_turns=plan_turns,
            execution_budget=execution_budget, execution_turns=execution_turns)
        state['model_request_bounds'] = copy.deepcopy(source['model_request_bounds']) if source else c.model_request_bounds.model_dump(mode='json')
        state['tool_call_bounds'] = copy.deepcopy(source['tool_call_bounds']) if source else c.tool_call_bounds.model_dump(mode='json')
        if source is None:
            state['oracle_digest'] = freeze_autonomy_oracle(workspace, intent['checks'])
        if source is not None:
            state.update(parent_session_id=parent['task_id'], phase='BRIEF_READY', blocking_reason=blocked)
        autonomy = dict(version=1, mode=execution_mode, allowed_write_paths=writes,
                        acceptance_contract=contract, check_input_paths=checks,
                        max_turns=max(1, plan_turns if exploration else execution_turns))
        return draft, state, autonomy

    def _make_start_record(self, request, *, discovery=False, natural_request=False, proposal=None,
                            proposal_source=None, source_check_freeze=None, autonomy_mode=None, autonomy_parent=None):
        c = self.config
        token = hashlib.sha256(request.request_id.encode()).hexdigest()[:24]
        task_id = "desktop-" + token
        prompt = request.payload["prompt"]
        from .task_drafts import build_task_draft, build_discovery_draft, DraftRefused
        from .workspace_identity import core_workspace_identity
        from ..runtime.draft_proposals import ProposalRefused
        discovery_check_freeze = None
        proposal_check_freeze = None
        autonomy_state = autonomy = None
        try:
            if autonomy_mode is not None:
                candidate, autonomy_state, autonomy = self._autonomy_admission(
                    request, task_id, autonomy_mode, parent=autonomy_parent, proposal=proposal)
                discovery = autonomy_state['exploration']
            elif proposal is not None:
                # G02.2: the draft is the HOST-VALIDATED proposal converted into a write-task
                # draft (apply_proposal_to_draft re-validates and keeps the model-authored
                # paths labeled origin="model"). The base skeleton only contributes the
                # human-review criteria and the workspace anchor; the proposal never writes
                # the criteria. The record demands the standard explicit confirmation.
                from ..runtime.draft_proposals import apply_proposal_to_draft as _apply
                base = build_task_draft(task_id=task_id, workspace=Path(request.payload["workspacePath"]),
                                        prompt=prompt, core_content_assertions=False)
                draft = _apply(base.draft, proposal, workspace=request.payload["workspacePath"],
                               frozen_check=source_check_freeze)
                if source_check_freeze is not None and proposal.checks:
                    proposal_check_freeze = copy.deepcopy(source_check_freeze)
                from .task_drafts import TaskDraftCandidate
                # The mapping string is the STANDARD confirmation mapping: presentation_error
                # re-derives the presentation with this exact string, so a custom label here
                # would fail the display-consistency gate at confirmation time.
                candidate = TaskDraftCandidate(draft, True, "candidate_requires_human_confirmation")
            elif discovery:
                # G02.1: the exploration grant is the whole-workspace READ scope and nothing
                # else; the backend capability filter (below) drops "write" because every
                # allowed field is ".". No confirmation is demanded: zero writes can occur.
                candidate = build_discovery_draft(task_id=task_id,
                    workspace=request.payload["workspacePath"], prompt=prompt)
                if request.method == START_KIND_DISCOVERY:
                    from ..runtime.draft_proposals import freeze_user_declared_check
                    base = build_task_draft(task_id=task_id, workspace=Path(request.payload["workspacePath"]),
                                            prompt=prompt, core_content_assertions=False)
                    discovery_check_freeze = freeze_user_declared_check(base.draft, request.payload["workspacePath"])
            else:
                # The paired Core accepts draft schema 4: a user-written content condition
                # can enter admission instead of being refused as an unsupported field.
                candidate = build_task_draft(task_id=task_id, workspace=Path(request.payload["workspacePath"]), prompt=prompt,
                                             core_content_assertions=True)
                if natural_request:
                    from .task_drafts import discovery_required
                    if discovery_required(candidate):
                        candidate = build_discovery_draft(task_id=task_id,
                            workspace=request.payload["workspacePath"], prompt=prompt)
                        discovery = True
            identity = core_workspace_identity(c.core_root, request.payload["workspacePath"], registry=self.root / "core-workspaces.sqlite3")
            if identity["qualified"] and identity["migration_state"] != "NATIVE_ACCEPTING":
                raise ServiceError("WORKSPACE_QUIESCING")
        except (DraftRefused, ValueError, ProposalRefused) as exc:
            raise ServiceError(getattr(exc, "code", "WORKSPACE_IDENTITY_UNAVAILABLE")) from None
        host = dict(task_id=task_id, workspace_id=identity["workspace_id"],
            engine_generation=identity["engine_generation"],
            workspace_registry_path=str(self.root / "core-workspaces.sqlite3"), entry_qualification="native_common_service_v05",
            runtime_source_root=str(c.runtime_root / "src"),
            draft_confirmation_required=candidate.needs_confirmation,
            draft=candidate.draft, budget=c.task_budget.model_dump(mode="json"),
            capabilities=[capability for capability in c.capabilities if capability != "write"
                or any(field["value"] != "." for field in candidate.draft["allowed_paths"])], holder=self._holder,
            lease_expires_at=(datetime.now(timezone.utc) + timedelta(hours=24)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            # G02.1: only a discovery run declares the proposal tool to Core (host-level
            # tool_effects is the existing declaration surface; the tool stays PURE_READ and
            # the Core-side resource admission branch records zero path facts for it).
            tool_effects=dict(c.tool_effects) | ({"propose_scope": "PURE_READ"} if discovery else {}),
            command_executables=dict(c.native_command_config.executables) if c.native_command_config is not None else {},
            private_roots=[str(self.root)],
            isolated_check=copy.deepcopy(c.isolated_check) if c.isolated_check is not None else None,
            tool_descriptors=copy.deepcopy(c.tool_descriptors),
            artifact_root=str(self.root / "tasks" / task_id.removeprefix("desktop-") / "runtime" / "artifacts"))
        repair = c.repair_fixture
        if (repair is not None and natural_request and not discovery and proposal is None
                and repair.binds(request.request_id, request.payload)
                and {"read", "write", "command"}.issubset(host["capabilities"])
                and c.native_command_config is not None and c.isolated_check is not None
                and candidate.draft["verification_plan"]):
            host["native_repair_policy"] = copy.deepcopy(repair.policy)
        from ..runtime.real_core_client_v05 import GitReadContract, JobContract
        git = c.native_git_config
        jobs = c.native_job_config
        host['mcp_contracts']=[contract.model_dump(mode='json') for contract in c.mcp_contracts]
        if c.mcp_contracts:host['runtime_instance_id']=self._runtime_instance_id
        host["git_read_contract"] = None if git is None else GitReadContract(
            version=1, program_version="git-read-v1", host_executable=git.git_executable,
            repo_local_config_sha256=git.repo_local_config_sha256,
            tool_operations={"git_status": "status", "git_diff": "diff"},
            max_output_bytes=git.max_output_bytes, max_timeout_s=git.max_timeout_s,
            max_paths=git.max_paths, max_metadata_bytes=git.max_metadata_bytes).model_dump(mode="json")
        host["job_contract"] = None if jobs is None else JobContract(
            version=1, executables=dict(jobs.executables), max_lifetime_s=jobs.max_lifetime_s,
            max_output_bytes=jobs.max_output_bytes, max_argument_bytes=jobs.max_argument_bytes,
            max_live_jobs=jobs.max_live_jobs, max_total_jobs=jobs.max_total_jobs).model_dump(mode="json")
        if autonomy is not None:
            host['autonomy'] = autonomy
            host['budget'] = (autonomy_state['exploration_budget'] if discovery else
                              autonomy_state['execution_budget'])
            allowed = {'read'} if autonomy['mode'] == 'plan' else {'read', 'write', 'command'}
            host['capabilities'] = [cap for cap in c.capabilities if cap in allowed]
            reviewed_daily_mcp = self._reviewed_daily_mcp(
                enabled=not discovery and autonomy['mode'] != 'plan')
            host['mcp_contracts'] = [contract.model_dump(mode='json') for contract in reviewed_daily_mcp]
            if reviewed_daily_mcp:
                allowed.update('spawn_process' if contract.transport=='stdio' else 'network'
                               for contract in reviewed_daily_mcp)
                host['capabilities'] = [cap for cap in c.capabilities if cap in allowed]
            host['job_contract'] = None
            host.pop('runtime_instance_id', None)
            if reviewed_daily_mcp:
                host['runtime_instance_id'] = self._runtime_instance_id
            host.pop('native_repair_policy', None)
            host['isolated_check'] = None
            if (candidate.needs_confirmation and not discovery and autonomy['mode'] != 'plan' and c.native_coding_config is not None
                    and autonomy['allowed_write_paths'] and {"read", "write"} <= set(host['capabilities'])):
                host["tool_effects"]["delegate_coding_batch"] = "PURE_READ"
                host["tool_descriptors"]["delegate_coding_batch"] = {
                    "coding_policy": copy.deepcopy(c.coding_budget_policy),
                }
                if c.native_coding_config.child_check is not None:
                    if autonomy_state['isolation_reason']:
                        raise ServiceError('CHILD_CHECK_ISOLATION_REQUIRED')
                    host["tool_descriptors"]["delegate_coding_batch"]["coding_check"] = copy.deepcopy(
                        c.native_coding_config.child_check)
            if autonomy['mode'] != 'plan' and not autonomy_state['isolation_reason']:
                host['isolated_check'] = copy.deepcopy(autonomy_state['configured_isolation'])
                host['autonomy_supply_manifest'] = copy.deepcopy(autonomy_state['supply_manifest'])
            if autonomy_parent is not None:
                host['holder'] = autonomy_parent['host']['holder']
                host['command_executables'] = copy.deepcopy(autonomy_parent['host']['command_executables'])
        from .task_drafts import project_target
        target = project_target(prompt, selected_workspace=Path(request.payload["workspacePath"]), workspace_allowlist=c.workspace_allowlist)
        record = dict(request_id=request.request_id, task_id=task_id, payload=copy.deepcopy(request.payload), host=host,
            outcome_version=1, target=target, outcome_facts={},
            state="QUEUED", needs_confirmation=candidate.needs_confirmation, candidate=copy.deepcopy(candidate.presentation()),
            # The start KIND is part of this record's durable identity: `workbench.start` and
            # `workbench.startVerification` are different intents, and a replayed requestId must
            # not be answered with the other one's receipt.
            start_kind=START_KIND_DISCOVERY if discovery else START_KIND_WORKBENCH,
            # G02.1: _bind_facade writes the discovery SIDECAR only when this flag is set —
            # without it the session never registers propose_scope and the discovery run
            # fails with UNDECLARED_OR_INVALID_ACTION the moment the model proposes a scope.
            **({"discovery": True} if discovery else {}),
            **({"proposal_source": proposal_source} if proposal_source else {}),
            verification_phase_candidate=bool(c.native_command_config is not None and candidate.draft['verification_plan']))
        if autonomy_state is not None:
            record['autonomy'] = autonomy_state
            record['verification_phase_candidate'] = False
        if discovery_check_freeze is not None:
            record["discovery_check_freeze"] = discovery_check_freeze
        if proposal_check_freeze is not None:
            record["proposal_check_freeze"] = proposal_check_freeze
        # The binding published with the record is the one the confirmation view shows.
        record["confirmation_binding"] = self._confirmation_binding_locked(record)
        return record

    @staticmethod
    def _start_kind(record):
        """The start method a persisted record came from; safe for historical records.

        Records written before the field existed carry no kind. Every such record was created by
        the ordinary `workbench.start` path (that was the only start entry), so the default is a
        statement about history rather than a guess, and it never changes an old task's type.
        A verification-only record is additionally recognisable by its durable flag.
        """
        kind = record.get("start_kind")
        if kind in (START_KIND_WORKBENCH, START_KIND_VERIFICATION, START_KIND_DISCOVERY):
            return kind
        return START_KIND_VERIFICATION if record.get("verification_only") else START_KIND_WORKBENCH

    @staticmethod
    def _guard_proposal_check_freeze(record):
        frozen = record.get("proposal_check_freeze")
        if frozen is None:
            if record.get("proposal_source") and any(field.get("origin") in {"user", "trusted_template"}
                    for field in record["host"]["draft"].get("verification_plan", ())):
                raise ServiceError("PROPOSAL_CHECK_FREEZE_REQUIRED")
            return None
        from ..runtime.draft_proposals import ProposalRefused, verify_frozen_user_check
        try:
            verify_frozen_user_check(record["payload"]["workspacePath"], frozen)
        except ProposalRefused as exc:
            raise ServiceError(exc.code) from None
        return frozen

    @staticmethod
    def _guard_start_record(record):
        from .task_drafts import draft_digest
        if record.get("state") == "DRAFT_REJECTED":
            raise ServiceError("DRAFT_REJECTED")
        if record.get("needs_confirmation") or record["host"].get("draft_confirmation_required"):
            confirmation = record["host"].get("confirmation")
            if confirmation is None:
                raise ServiceError("DRAFT_CONFIRMATION_REQUIRED")
            if not confirmation.get("confirmed_by_user") or confirmation.get("draft_digest") != draft_digest(record["host"]["draft"]):
                raise ServiceError("DRAFT_CONFIRMATION_STALE")
            # A published binding also covers the budget/capability/workspace/proposal
            # values the user confirmed. Records persisted before the binding existed
            # carry none and keep their historical draft-only guarantee.
            published = record.get("confirmation_binding")
            if published is not None and published != NativeDesktopBackend._confirmation_binding_locked(record):
                raise ServiceError("DRAFT_CONFIRMATION_STALE")
            if record.get("proposal_check_freeze") is not None and published is None:
                raise ServiceError("DRAFT_CONFIRMATION_STALE")
            if record.get('autonomy') and record['host'].get('autonomy_confirmation_digest') != NativeDesktopBackend._autonomy_confirmation_digest(record['host']):
                raise ServiceError('DRAFT_CONFIRMATION_STALE')
        NativeDesktopBackend._guard_proposal_check_freeze(record)

    @staticmethod
    def _draft_presentation_error(record):
        from .task_drafts import presentation_error
        return presentation_error(record["host"]["draft"], record.get("candidate"),
            needs_confirmation=bool(record["host"].get("draft_confirmation_required")))

    def _pending_draft_locked(self, record):
        from .task_drafts import draft_digest
        saved = record.get("candidate")
        shown = copy.deepcopy(saved) if type(saved) is dict else {}
        # These routing fields keep even damaged records safely rejectable. The
        # original saved fields are still compared and never changed or accepted.
        shown["draftId"] = record["task_id"]
        # G02.2 -- the confirmation view must show the FULL granted scope: budgets and the
        # proposal provenance ride along with the draft presentation (the renderer never
        # reads the raw record).
        shown["budgets"] = copy.deepcopy(record["host"].get("budget"))
        shown["capabilities"] = list(record["host"].get("capabilities") or [])
        shown["workspacePath"] = record["payload"].get("workspacePath")
        shown["proposalSource"] = copy.deepcopy(record.get("proposal_source"))
        # Derived when absent (a record persisted by an older build) so the view always
        # names a version the user can echo back; never invented from the display fields.
        shown["confirmationBinding"] = (record.get("confirmation_binding")
                                        or self._confirmation_binding_locked(record))
        digest = shown.get("digest")
        if (type(digest) is not str or len(digest) != 71 or not digest.startswith("sha256:")
                or any(char not in "0123456789abcdef" for char in digest[7:])):
            shown["digest"] = draft_digest(record["host"]["draft"])
        # The file-review selector projection is DERIVED from the same saved
        # presentation (writePaths + the human criterion's evidence_paths); it
        # is not independent state and cannot disagree with the displayed draft.
        error = self._draft_presentation_error(record)
        criteria = shown.get("criteria") if type(shown.get("criteria")) is list else []
        eligible = shown.get("writePaths") if type(shown.get("writePaths")) is list else []
        selections = [path for criterion in criteria if type(criterion) is dict
                      for path in criterion.get("evidence_paths", [])
                      if criterion.get("evidence_method") == "human_review"
                      and type(criterion.get("evidence_paths")) is list]
        shown["fileReview"] = dict(
            available=bool(eligible) and not error and record.get("proposal_check_freeze") is None,
            eligible=list(eligible),
            selected=selections[0] if len(selections) == 1 else None)
        shown.pop("presentationError", None)
        if error:
            shown["presentationError"] = error
        if state := record.get('autonomy'):
            policy = record['host']['autonomy']
            shown.update(autonomyMode=state['requested_mode'], isolationState=state['isolation_state'],
                         isolationReason=state['isolation_reason'], writePaths=list(policy['allowed_write_paths']),
                         maxTurns=policy['max_turns'], explorationBudgets=copy.deepcopy(state['exploration_budget']),
                         acceptanceContract=policy['acceptance_contract'], oracle=copy.deepcopy(policy['check_input_paths']),
                         requiresModeSelection=state.get('requires_mode_selection', False))
            shown['fileReview']['available'] = False
            if state.get('blocking_reason'):
                shown['presentationError'] = state['blocking_reason']
        return shown

    def _project_autonomy_locked(self, record):
        state = record.get('autonomy')
        if not state:
            self._snapshot.pop('autonomy', None)
            self._snapshot.pop('deliveryReview', None)
            return
        self._snapshot['autonomy'] = dict(mode=state['requested_mode'], phase=state['phase'],
            isolationState=state['isolation_state'], isolationReason=state['isolation_reason'])
        if state.get('terminal_reason'):
            self._snapshot['autonomy']['terminalReason'] = state['terminal_reason']
        if state['phase'] == 'BRIEF_READY':
            candidate = self._tasks.get(state.get('brief_task_id'))
            self._snapshot['pendingDraft'] = (self._pending_draft_locked(candidate)
                if candidate and candidate['state'] == 'WAITING_DRAFT' else None)
            self._snapshot['header'].update(execution='WAITING_FOR_CONFIRMATION', recoveryRequired=False)
        if record.get('delivery_review'):
            self._snapshot['deliveryReview'] = self._delivery_summary(record)

    def _cache_telemetry_locked(self, session_id):
        from ..runtime.providers import cache_telemetry

        record = self._tasks[session_id]
        run_id = record.get("run_id")
        state = record.get("autonomy") or {}
        parent_id = state.get("parent_session_id")
        child_id = state.get("brief_task_id")
        if parent_id not in self._tasks:
            parent_id = None
        child = self._tasks.get(child_id) or {}
        if (child.get("autonomy") or {}).get("parent_session_id") != session_id:
            child_id = None
        samples = []
        missing = False
        visible = {row.get("sessionId") for row in self._snapshot["sessions"]}
        for related in dict.fromkeys((parent_id, session_id, child_id)):
            if related is None:
                continue
            related_run = self._tasks[related].get("run_id")
            if related_run and related in visible:
                try:
                    journal, _ = self._activity_for(related)
                    attempts = journal.cache_attempts(related_run)
                    missing |= not attempts or journal.cache_persistence_error
                    samples.extend(attempts)
                except (sqlite3.Error, ValueError, OSError):
                    missing = True
            elif related_run:
                missing = True
        return cache_telemetry(samples, session_id, run_id, missing_runs=missing)

    def _coding_children_locked(self, record):
        from .contracts import coding_children_view

        run_id = record.get('run_id')
        if not run_id or 'delegate_coding_batch' not in record.get('host', {}).get('tool_descriptors', {}):
            return []
        from ..runtime.native_child import coding_children_snapshot

        task_id = record['task_id']
        session = getattr(self._facade, '_session', None) if self._facade_task == task_id else None
        if session is not None and session.run_id == run_id:
            adapter = (session.broker.adapters or {}).get('delegate_coding_batch')
            if adapter is not None and (rows := adapter.snapshot()):
                return coding_children_view(rows, task_id, run_id)
        artifact_root = Path(record['host']['artifact_root'])
        return coding_children_view(coding_children_snapshot(artifact_root.parent, run_id), task_id, run_id)

    @contextmanager
    def _coding_observer(self, record):
        payload = record.get('payload') if isinstance(record, dict) else None
        if not isinstance(payload, dict) or 'workspacePath' not in payload:
            yield
            return
        from ..runtime.native_edit_journal import coding_publication_recorded, coding_publish_observer
        from ..runtime.process_isolation import CodingPublishRefused, provision_local_coding_publish_state

        workspace = Path(payload['workspacePath'])
        config = self.config.native_coding_config
        local_state = self.root / 'coding-publication'
        mode = config.publish_mode if config is not None else 'service_managed'
        local = mode == 'local_owner_handle_lock'
        state = local_state if local else self.root
        other = self.root if local else local_state
        if coding_publication_recorded(workspace, other):
            raise ServiceError('MERGE_RECOVERY_REQUIRED')
        if config is None and not coding_publication_recorded(workspace, state):
            yield
            return
        from contextlib import ExitStack
        with ExitStack() as stack:
            try:
                if local:
                    provision_local_coding_publish_state(workspace, state, managed_anchor=config.publisher_anchor)
                stack.enter_context(coding_publish_observer(
                    workspace, state, None if config is None else config.publisher_sid,
                    managed_anchor=None if config is None else config.publisher_anchor, publish_mode=mode))
            except CodingPublishRefused as exc:
                if (exc.code != 'MERGE_ATOMICITY_UNAVAILABLE'
                        or coding_publication_recorded(workspace, state)):
                    raise ServiceError('MERGE_RECOVERY_REQUIRED') from None
            yield

    def _task_status_locked(self, session_id):
        record = self._tasks.get(session_id)
        if record is None:
            raise ServiceError('UNKNOWN_SESSION')
        telemetry = self._cache_telemetry_locked(session_id)
        usage = {"cacheTelemetry": telemetry} if telemetry is not None else {}
        if record.get("attachments"):
            usage["attachments"] = copy.deepcopy(record["attachments"])
        if children := self._coding_children_locked(record):
            usage["codingChildren"] = children
        state = record.get('autonomy')
        if state is None:
            snapshot = self._snapshot if self._snapshot.get('activeSessionId') == session_id else {}
            header = snapshot.get('header', {})
            return dict(sessionId=session_id, runId=record.get('run_id'), phase=header.get('execution', record['state']),
                         terminalReason=header.get('terminationReason'), verdict=header.get('verdict', 'UNKNOWN'), **usage)
        result = dict(sessionId=session_id, runId=record.get('run_id'), phase=state['phase'],
                      terminalReason=state.get('terminal_reason'), verdict=state.get('verdict', 'UNKNOWN'),
                      autonomyMode=state['requested_mode'], isolationState=state['isolation_state'], **usage)
        candidate = self._tasks.get(state.get('brief_task_id'))
        if candidate is not None:
            if candidate.get('confirmed_autonomy_request'):
                result['nextSessionId'] = candidate['task_id']
            elif candidate['state'] == 'WAITING_DRAFT':
                result['pendingDraft'] = self._pending_draft_locked(candidate)
        elif record['state'] == 'WAITING_DRAFT':
            result['pendingDraft'] = self._pending_draft_locked(record)
        if record.get('delivery_review'):
            result['deliveryReview'] = self._delivery_summary(record, verify_current=True)
            if result['deliveryReview']['currentValidity'] != 'CURRENT':
                result['verdict'] = 'UNKNOWN'
        binding_in_progress = self._busy and self._snapshot.get('activeSessionId') == session_id
        if (not binding_in_progress and getattr(self, '_facade_task', None) != session_id and state['phase'] in
                {'PLANNING', 'EXECUTING', 'VERIFYING', 'REPAIRING'}):
            result.update(phase='RECOVERY_REQUIRED', terminalReason='AUTONOMY_RECOVERY_REQUIRED', verdict='UNKNOWN')
        return result

    def _set_draft_autonomy(self, request):
        from .task_drafts import draft_digest

        payload = request.payload
        with self._lock:
            record = self._tasks.get(payload['draftId'])
            if record is None or not record.get('autonomy') or not record['autonomy'].get('parent_session_id'):
                raise ServiceError('UNKNOWN_DRAFT')
            if prior := record.get('set_autonomy_request'):
                if prior['id'] == request.request_id:
                    if prior['payload'] != payload:
                        raise ServiceError('REQUEST_CONFLICT')
                    return copy.deepcopy(prior['result'])
            if record['state'] != 'WAITING_DRAFT' or record.get('run_id'):
                raise ServiceError('UNKNOWN_DRAFT')
            if payload['digest'] != draft_digest(record['host']['draft']) or payload['displayBinding'] != self._confirmation_binding_locked(record):
                raise ServiceError('DRAFT_CONFIRMATION_STALE')
            state, host = record['autonomy'], record['host']
            mode = payload['autonomyMode']
            if mode not in ('auto_edit', 'full_auto'):
                raise ServiceError('AUTONOMY_EXECUTION_MODE_REQUIRED')
            need_isolation = mode == 'full_auto' or bool(host['autonomy']['check_input_paths'])
            if need_isolation:
                reason = self._autonomy_ready(state['configured_isolation'], state['supply_manifest'], record['payload']['workspacePath'])
                if reason and mode == 'full_auto':
                    raise ServiceError('ISOLATION_UNAVAILABLE')
                state['isolation_reason'] = reason
                state['isolation_state'] = 'UNAVAILABLE' if reason else 'CONFIGURED'
                if not reason:
                    host['isolated_check'] = copy.deepcopy(state['configured_isolation'])
                    host['autonomy_supply_manifest'] = copy.deepcopy(state['supply_manifest'])
                    if state.get('blocking_reason') == 'ISOLATION_UNAVAILABLE':
                        state['blocking_reason'] = None
            state['requested_mode'] = mode
            state['requires_mode_selection'] = False
            host['autonomy']['mode'] = mode
            record['confirmation_binding'] = self._confirmation_binding_locked(record)
            result = dict(accepted=True, requestId=request.request_id, pendingDraft=self._pending_draft_locked(record))
            record['set_autonomy_request'] = dict(id=request.request_id, payload=copy.deepcopy(payload), result=result)
            self._write_start_locked(record)
            parent = self._tasks[state['parent_session_id']]
            if self._snapshot.get('activeSessionId') == parent['task_id']:
                self._project_autonomy_locked(parent)
                self._snapshot['revision'] = str(int(self._snapshot['revision']) + 1)
                self._persist_projection_locked()
            return copy.deepcopy(result)

    @staticmethod
    def _autonomy_confirmation_digest(host):
        from .task_drafts import draft_digest

        payload = {key: host[key] for key in ('task_id', 'workspace_id', 'holder', 'autonomy', 'budget',
                                              'capabilities', 'command_executables', 'isolated_check')}
        payload.update(draft_digest=draft_digest(host['draft']), autonomy_supply_manifest=host.get('autonomy_supply_manifest', {}))
        encoded = json.dumps(payload, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode('utf-8')
        return hashlib.sha256(encoded).hexdigest()

    def _update_draft_file_review(self, request):
        """Amend a NOT-YET-ADMITTED draft with the user's own file-review choice.

        The only legal input is one ordinary literal inside the write scope the
        user's own prompt already declared, chosen on the draft confirmation
        surface. The draft is REBUILT by the host template from the original
        prompt plus this selection, stored with a new digest, and re-presented;
        nothing is admitted and no confirmation carries over. After admission
        (or rejection) the answer is always a refusal -- a lived task changes
        only through a new legal draft and admission.
        """
        from .task_drafts import build_task_draft, DraftRefused
        p = request.payload
        selection = p.get("fileReview")
        with self._lock:
            record = self._tasks.get(p["draftId"])
            if record is None:
                raise ServiceError("UNKNOWN_DRAFT")
            if record.get("state") != "WAITING_DRAFT" or record["host"].get("confirmation") is not None:
                raise ServiceError("DRAFT_NOT_EDITABLE")
            if record.get("needs_confirmation") is not True:
                raise ServiceError("DRAFT_NOT_EDITABLE")
            if record.get("proposal_check_freeze") is not None:
                raise ServiceError("DRAFT_NOT_EDITABLE")
            if self._busy or record["task_id"] != self._snapshot["activeSessionId"]:
                raise ServiceError("SESSION_IN_USE")
            try:
                candidate = build_task_draft(task_id=record["task_id"],
                    workspace=Path(record["payload"]["workspacePath"]), prompt=record["payload"]["prompt"],
                    core_content_assertions=True,
                    file_review_selection=selection["path"] if selection is not None else None)
            except (DraftRefused, ValueError) as exc:
                raise ServiceError(getattr(exc, "code", "DRAFT_FILE_REVIEW_INVALID")) from None
            if not candidate.needs_confirmation:
                raise ServiceError("DRAFT_NOT_EDITABLE")
            record["host"]["draft"] = candidate.draft
            record["host"]["draft_confirmation_required"] = True
            record["candidate"] = copy.deepcopy(candidate.presentation())
            # The amended draft changes the bound bytes, so the published version must move
            # with it. Leaving the old binding in place would show a version the Host no
            # longer derives, and every confirm would be refused forever.
            record["confirmation_binding"] = self._confirmation_binding_locked(record)
            history = record.setdefault("file_review_history", [])
            history.append(dict(path=selection["path"] if selection is not None else None,
                request_id=request.request_id,
                at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                digest=candidate.digest))
            self._write_start_locked(record)  # Exact amended draft before ACK.
            self._snapshot["pendingDraft"] = self._pending_draft_locked(record)
            self._snapshot["revision"] = str(int(self._snapshot["revision"]) + 1)
            self._persist_projection_locked()
            return dict(accepted=True, requestId=request.request_id, applied=False,
                pendingDraft=copy.deepcopy(self._snapshot["pendingDraft"]))

    @staticmethod
    def _confirmation_binding_locked(record) -> str:
        """Bind the WHOLE displayed confirmation scope, not just the draft bytes.

        Core's `draft_digest` covers `host["draft"]` only. The confirmation view also
        shows the task budget, the capability list, the workspace and the proposal
        provenance; those live OUTSIDE the draft, so a second, wider binding is needed.
        Re-derived from the CURRENT record on every confirm: an edit to any covered
        value after the view was published invalidates the old click.

        The draft digest is taken from the HOST DRAFT, never from `candidate.digest`
        (a display projection a damaged saved record can corrupt). The CT01 display
        consistency gate owns the saved presentation; mixing the two would let a
        tampered display field turn DRAFT_PRESENTATION_MISMATCH into a stale click.
        """
        import hashlib as _hashlib
        from .task_drafts import draft_digest as _draft_digest
        payload = dict(draft_digest=_draft_digest(record["host"]["draft"]),
                       budgets=record["host"]["budget"],
                       capabilities=record["host"]["capabilities"],
                       workspacePath=record["payload"]["workspacePath"],
                       proposalSource=record.get("proposal_source"))
        if record.get("proposal_check_freeze") is not None:
            payload["proposalCheckFreeze"] = record["proposal_check_freeze"]
        if state := record.get('autonomy'):
            payload.update(autonomyConfirmation=NativeDesktopBackend._autonomy_confirmation_digest(record['host']),
                selectedMode=state['requested_mode'], requiresMode=state.get('requires_mode_selection', False),
                oracle=state.get('oracle_digest'), parentSession=state.get('parent_session_id'),
                explorationBudget=state['exploration_budget'], explorationTurns=state['exploration_turns'])
        return "sha256:" + _hashlib.sha256(
            json.dumps(payload, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=False).encode("utf-8")).hexdigest()

    def _ingest_discovery_proposal(self, request):
        """G02.2 -- turn the sealed proposal of a FINISHED discovery task into a NEW
        write-task record awaiting explicit confirmation.

        The discovery record itself never gains write scope: its artifacts are read
        read-only, the sealed proposal is re-verified (digest) and re-validated (Host-side
        defense in depth), and the resulting write task is a FRESH record with its own
        task id, budget and admission. The model-authored paths keep ``origin="model"``
        in the draft (Core's own vocabulary: the user's confirmation of the exact draft
        is what admits them, never the proposal itself). Re-ingesting the same proposal
        rebuilds the same draft digest and therefore invalidates any earlier
        confirmation bound to it; ingesting is idempotent per requestId like every
        start."""
        import json as _json
        from ..runtime.draft_proposals import DraftProposal, ProposalRefused
        with self._lock:
            discovery_id = request.payload.get("discoveryTaskId")
            source = self._tasks.get(discovery_id)
            if source is None or source.get("discovery") is not True:
                raise ServiceError("UNKNOWN_DISCOVERY_TASK")
            run_home = self.root / "tasks" / discovery_id.removeprefix("desktop-") / "runtime"
            best = None
            import sqlite3 as _sqlite3
            for run_db in sorted(run_home.glob("*/run.db")):
                # Read-only scan of the durable log via the SQLite file (the desktop layer
                # must not construct the Runtime log object itself — DI-N9). The safe
                # on-disk directory name replaces ':' with '_', so identity is taken from
                # the digest-verified proposal below, not from the path.
                try:
                    con = _sqlite3.connect(f"file:{run_db.as_posix()}?mode=ro", uri=True)
                    rows = con.execute(
                        "SELECT seq, detail FROM events WHERE kind='OBSERVATION_RECORDED' ORDER BY seq").fetchall()
                    con.close()
                except _sqlite3.Error:
                    continue
                for seq, detail in rows:
                    try:
                        fact = _json.loads(detail)
                    except (ValueError, TypeError):
                        continue
                    if not isinstance(fact, dict) or fact.get("event") != "MODEL_V2_TOOL_RESULT":
                        continue
                    # The sealed proposal IS the result content; a non-proposal tool result
                    # simply fails the digest-verified parse and is skipped.
                    try:
                        proposal = DraftProposal.from_dict(_json.loads(fact.get("content")))
                    except (ProposalRefused, ValueError, TypeError):
                        continue
                    if best is None or seq > best[0]:
                        best = (seq, proposal)
            if best is None:
                raise ServiceError("NO_SEALED_PROPOSAL")
            proposal = best[1]
            workspace = source["payload"]["workspacePath"]
            # F-2/F-11 (fresh review): the write-task skeleton is built from the USER's
            # original discovery prompt, NEVER from the model-authored proposal.summary —
            # model prose must not become the admitted user_intent (mislabeled
            # origin="user"), nor be re-parsed as user declaration syntax. The summary
            # stays in proposal_source for display only.
            user_prompt = source["payload"]["prompt"]
            # F-12: bind the sealed proposal's identity to THIS discovery task/run.
            if (proposal.task_id != discovery_id or not source.get("run_id")
                    or proposal.created_from_run_id != source["run_id"]):
                raise ServiceError("PROPOSAL_IDENTITY_MISMATCH")
            # The record's request_id IS the ingest requestId: _confirm_draft re-enqueues the
            # start job with record["request_id"], and _start looks that id up in _starts.
            # An inner synthetic id would KeyError there (measured this round).
            proposal_task = self._make_start_record(DesktopRequest(
                request.request_id, "workbench.start",
                dict(workspacePath=workspace, prompt=user_prompt)), proposal=proposal,
                source_check_freeze=source.get("discovery_check_freeze"),
                proposal_source=dict(proposalId=proposal.proposal_id, proposalDigest=proposal.digest,
                                     createdFromRunId=proposal.created_from_run_id,
                                     discoveryTaskId=discovery_id,
                                     # The model's own account and the references it cited are
                                     # DISPLAY data. They are inside the confirmation binding
                                     # but never become the admitted user_intent.
                                     summary=proposal.summary,
                                     sourceRefs=list(proposal.source_refs)))
            self._preflight_target_locked(DesktopRequest(
                "ingest-target-" + uuid4().hex, "workbench.start",
                dict(workspacePath=workspace, prompt=user_prompt)))
            record = proposal_task
            if request.request_id in self._starts:
                existing = self._starts[request.request_id]
                if existing.get("proposal_source") != record.get("proposal_source"):
                    raise ServiceError("REQUEST_CONFLICT")
                return dict(accepted=True, requestId=request.request_id, taskId=existing["task_id"],
                            state=existing.get("state", "QUEUED"), applied=False)
            self._write_start_locked(record)
            self._starts[request.request_id] = record
            self._tasks[record["task_id"]] = record
            # The ingest runs on the OWNER thread (this method executes inside the owner
            # loop), so the session switch the dispatch-side start performs under the lock
            # must happen here before the record is handed to the SAME start pipeline:
            # archive the discovery session, switch the active session to the NEW write
            # task, and park it. _start then only needs to publish pendingDraft.
            self._archive_selected_locked()
            prior_sessions = self._snapshot["sessions"]
            self._snapshot = empty_snapshot("CORE_ADMISSION_PENDING")
            self._snapshot.update(activeSessionId=record["task_id"], sessions=prior_sessions + [dict(
                sessionId=record["task_id"], taskId=record["task_id"], runId=None,
                title=user_prompt[:120], state="QUEUED", updatedAt=None)])
            self._snapshot["header"].update(taskId=record["task_id"], execution="STARTING")
            self._rows = [dict(eventId="intent-" + record["task_id"], kind="USER_INTENT",
                               summary=user_prompt, source="runtime", timestamp=None)]
            self._busy = True
            self._persist_projection_locked()
            # Hand the record to the SAME start pipeline every confirmed draft uses: _start
            # parks a needs_confirmation record in WAITING_DRAFT and publishes pendingDraft,
            # so the standard confirmDraft round-trip (digest-bound, stale-invalidating)
            # drives the write admission. The ingest itself executes nothing.
            self._jobs.put(("start", DesktopRequest(request.request_id, "workbench.start",
                                                    record["payload"])))
            return dict(accepted=True, requestId=request.request_id, taskId=record["task_id"],
                        needsConfirmation=record["needs_confirmation"],
                        state="QUEUED", applied=False)

    def _confirm_draft(self, request):
        from .task_drafts import draft_digest
        with self._lock:
            record = self._tasks.get(request.payload["draftId"])
            if record is not None and request.payload["decision"] == "accept":
                self._pending_initial_images(record)
            if record is not None and record.get('autonomy'):
                return self._confirm_autonomy_locked(request, record)
            if record is None or record.get("state") != "WAITING_DRAFT":
                raise ServiceError("UNKNOWN_DRAFT")
            if request.payload["decision"] == "accept":
                if request.payload["digest"] != draft_digest(record["host"]["draft"]):
                    raise ServiceError("DRAFT_CONFIRMATION_STALE")
                # The click must name the DISPLAYED VERSION, not just the draft bytes.
                # Core's digest does not cover budget/capability/workspace/proposal source,
                # so after a refresh the old and new views carry the SAME draft digest. A
                # client that never re-read the refreshed view could otherwise replay its
                # old payload with a new requestId and be admitted. Requiring the echoed
                # binding to equal the CURRENT one makes "the version the user saw" a fact
                # the request carries, so a blind replay is refused.
                expected_binding = self._confirmation_binding_locked(record)
                shown_binding = request.payload.get("displayBinding")
                if not isinstance(shown_binding, str) or not shown_binding:
                    # ACCEPT is the decision that creates authority, so it must name the
                    # version the user actually saw. REJECT stays available without it:
                    # a user must always be able to refuse a stale or damaged draft.
                    raise ServiceError("DRAFT_DISPLAY_BINDING_REQUIRED")
                if shown_binding != expected_binding:
                    if not self._busy and record["task_id"] == self._snapshot["activeSessionId"]:
                        record["confirmation_binding"] = expected_binding
                        self._write_start_locked(record)
                        self._snapshot["pendingDraft"] = self._pending_draft_locked(record)
                        self._snapshot["revision"] = str(int(self._snapshot["revision"]) + 1)
                        self._persist_projection_locked()
                    raise ServiceError("DRAFT_CONFIRMATION_STALE")
                error = self._draft_presentation_error(record)
                if error:
                    raise ServiceError(error)
                self._guard_proposal_check_freeze(record)
            if self._busy or record["task_id"] != self._snapshot["activeSessionId"]:
                raise ServiceError("SESSION_IN_USE")
            if request.payload["decision"] == "reject":
                if request.payload["digest"] != self._pending_draft_locked(record)["digest"]:
                    raise ServiceError("DRAFT_CONFIRMATION_STALE")
                self._snapshot["pendingDraft"] = None
                record["state"] = "DRAFT_REJECTED"
                self._write_start_locked(record)
                self._snapshot["header"].update(execution="CANCELLED", terminationReason="USER_DECLINED_DRAFT")
                self._snapshot["revision"] = str(int(self._snapshot["revision"]) + 1)
                self._persist_projection_locked()
                return dict(accepted=True, requestId=request.request_id, applied=False)
            self._snapshot["pendingDraft"] = None
            record["host"]["confirmation"] = dict(confirmation_id=request.request_id, draft_digest=request.payload["digest"],
                confirmed_by="native-local-user", confirmed_by_user=True, question_id=None)
            record["state"] = "QUEUED"
            self._write_start_locked(record)  # Exact displayed draft/decision before ACK.
            self._busy = True
            self._snapshot["header"]["execution"] = "STARTING"
            self._persist_projection_locked()
            # Route by the record's OWN start kind. A confirmation answers the draft that is
            # already displayed; it must never convert a verification-only task into a model
            # task, nor the reverse. Historical records have no kind and are ordinary starts.
            kind = self._start_kind(record)
            method = START_KIND_VERIFICATION if kind == START_KIND_VERIFICATION else START_KIND_WORKBENCH
            job = "verification_start" if kind == START_KIND_VERIFICATION else "start"
            self._jobs.put((job, DesktopRequest(record["request_id"], method, record["payload"])))
            return dict(accepted=True, requestId=request.request_id, applied=False)

    def _confirm_autonomy_locked(self, request, record):
        from .task_drafts import draft_digest
        from ..runtime.draft_proposals import freeze_autonomy_oracle, ProposalRefused

        payload = request.payload
        state, host = record['autonomy'], record['host']
        reply = dict(accepted=True, requestId=request.request_id, applied=False)
        if prior := record.get('autonomy_decision'):
            if prior != dict(id=request.request_id, payload=payload):
                raise ServiceError('REQUEST_CONFLICT' if prior['id'] == request.request_id else 'UNKNOWN_DRAFT')
            return reply
        parent = self._tasks.get(state.get('parent_session_id'))
        if record['state'] != 'WAITING_DRAFT' or not parent or parent['autonomy'].get('brief_task_id') != record['task_id']:
            raise ServiceError('UNKNOWN_DRAFT')
        if payload['digest'] != draft_digest(host['draft']):
            raise ServiceError('DRAFT_CONFIRMATION_STALE')
        if self._busy or self._snapshot.get('activeSessionId') != parent['task_id']:
            raise ServiceError('SESSION_IN_USE')
        if payload['decision'] == 'accept':
            expected = self._confirmation_binding_locked(record)
            if payload.get('displayBinding') != expected or record['confirmation_binding'] != expected:
                raise ServiceError('DRAFT_CONFIRMATION_STALE')
            if state.get('requires_mode_selection'):
                raise ServiceError('AUTONOMY_EXECUTION_MODE_REQUIRED')
            if error := state.get('blocking_reason') or self._draft_presentation_error(record):
                raise ServiceError(error)
            self._guard_autonomy_lease(parent)
            try:
                current = freeze_autonomy_oracle(record['payload']['workspacePath'], state['intent']['checks'])
            except ProposalRefused as exc:
                raise ServiceError(exc.code) from None
            if current != state.get('oracle_digest', {}):
                raise ServiceError('PROPOSAL_CHECK_SOURCE_CHANGED')
            host['confirmation'] = dict(confirmation_id=request.request_id, draft_digest=payload['digest'],
                confirmed_by='native-local-user', confirmed_by_user=True, question_id=None)
            host['autonomy_confirmation_digest'] = self._autonomy_confirmation_digest(host)
            record['confirmed_autonomy_request'] = request.request_id
            record['state'] = state['phase'] = 'QUEUED'
        else:
            record['state'] = 'DRAFT_REJECTED'
            state.update(phase='CANCELLED', terminal_reason='USER_DECLINED_DRAFT')
        record['autonomy_decision'] = dict(id=request.request_id, payload=copy.deepcopy(payload))
        self._write_start_locked(record)
        parent_state = parent['autonomy']
        if payload['decision'] == 'accept':
            parent_state.update(phase='BRIEF_ACCEPTED', next_session_id=record['task_id'], terminal_reason=None)
            self._busy = True
            record['lineage'] = dict(kind='autonomy', parentTaskId=parent['task_id'], parentRunId=parent['run_id'])
            self._write_start_locked(record)
            self._jobs.put(('related_start', DesktopRequest(record['request_id'], START_KIND_WORKBENCH, record['payload'])))
        else:
            parent_state.update(phase='CANCELLED', terminal_reason='USER_DECLINED_DRAFT')
            self._snapshot['header'].update(execution='CANCELLED', terminationReason='USER_DECLINED_DRAFT')
        self._write_start_locked(parent)
        self._snapshot['pendingDraft'] = None
        self._project_autonomy_locked(parent)
        self._snapshot['revision'] = str(int(self._snapshot['revision']) + 1)
        self._persist_projection_locked()
        return reply

    @staticmethod
    def _guard_autonomy_lease(record):
        if (record.get('autonomy') and datetime.fromisoformat(record['host']['lease_expires_at'].replace('Z', '+00:00'))
                <= datetime.now(timezone.utc)):
            raise ServiceError('AUTONOMY_OWNER_LEASE_EXPIRED')

    @staticmethod
    def _guard_autonomy_oracle(record):
        from ..runtime.draft_proposals import freeze_autonomy_oracle, ProposalRefused

        state = record['autonomy']
        try:
            captured = freeze_autonomy_oracle(record['payload']['workspacePath'], state['intent']['checks'])
        except ProposalRefused as exc:
            raise ServiceError(exc.code) from None
        if captured != state.get('oracle_digest', {}):
            raise ServiceError('PROPOSAL_CHECK_SOURCE_CHANGED')

    def _queue_verification(self, request):
        with self._lock:
            record = self._tasks.get(self._snapshot["activeSessionId"])
            if record is None:
                raise ServiceError("NO_SESSION")
            if record.get('autonomy'):
                raise ServiceError('AUTONOMY_VERIFICATION_OWNER_MANAGED')
            self._guard_start_record(record)
            if self.config.native_command_config is None:
                raise ServiceError("COMMAND_NOT_CONFIGURED")
            if self._busy or record.get("verification_request_id"):
                raise ServiceError("VERIFICATION_IN_PROGRESS")
            if not record["host"]["draft"]["verification_plan"]:
                raise ServiceError("NO_DECLARED_VERIFICATION")
            record.pop("completed_verification_request_id", None)
            record["verification_request_id"] = request.request_id
            self._write_start_locked(record)
            self._snapshot["header"]["verdict"] = "UNKNOWN"
            self._snapshot["header"].pop("acceptanceKind", None)
            self._persist_projection_locked()
            self._busy = True
            self._jobs.put(("verification", request))
            return dict(accepted=True, requestId=request.request_id, applied=False)

    def _parked_approval_tickets(self, result):
        """The Exact tickets Core holds for THIS verification's parked rows (owner thread).

        R120 -- the R118 window parked a post-run verification demand whose approval ticket
        never reached `pendingApprovals`: the park-time surface travelled only through the
        generic publish, and a host close during the in-flight verify swallowed it (the CLI
        receipt had returned long before, so no caller was even polling). The parked demand
        is durable, so its surface must be too: this reads Core's own PENDING records for the
        parked rows' invocations and returns the ticket faces to project. It grants nothing
        and decides nothing -- the decision stays the formal `workbench.approve` path.
        """
        parked = [row for row in result.get("checks", ())
                  if isinstance(row, dict) and row.get("state") == "WAITING_FOR_APPROVAL" and row.get("invocation_id")]
        if not parked:
            return []
        try:
            records = self._facade.native_approval_records()
        except Exception:  # noqa: BLE001 - a Core read failure must not mask the park itself
            return []
        tickets = []
        for record in records:
            if record.status != "PENDING" or not any(row["invocation_id"] == record.invocation_id for row in parked):
                continue
            row = next(row for row in parked if row["invocation_id"] == record.invocation_id)
            check = ((row.get("demand") or {}).get("check") or {})
            tickets.append(dict(requestId=record.request_id, toolId=record.action,
                summary=record.action + " " + json.dumps(record.actual_args, ensure_ascii=False, sort_keys=True)[:8192],
                argsDigest=record.args_digest, expiresAt=record.expires_at, authorityRevision=record.authority_revision,
                invocationId=record.invocation_id, status=record.status,
                criteria=list(check.get("criterion_ids") or []),
                verificationRequestId=result.get("request_id")))
        return tickets

    def _verify(self, request, *, completed_only=False):
        record = self._tasks[self._snapshot["activeSessionId"]] if self._snapshot["activeSessionId"] else self._tasks[self._facade_task]
        if self._facade is None or self._facade_task != record["task_id"]:
            self._bind_facade(record, verification_only=True)
        with self._lock:
            self._snapshot["header"]["verdict"] = "UNKNOWN"
            self._snapshot["header"].pop("acceptanceKind", None)
        verification_id = record["completed_verification_request_id"] if completed_only else record["verification_request_id"]
        frozen_check = self._guard_proposal_check_freeze(record)
        repair_recheck = verification_id and verification_id == record.get("repair_verification_request_id")
        if not completed_only and repair_recheck and frozen_check is not None:
            raise ServiceError("VERIFICATION_BINDING_CONFLICT")
        with self._coding_observer(record):
            if completed_only:
                result = self._facade.native_verify(verification_id, completed_only=True)
            elif repair_recheck:
                result = self._facade.native_verify(verification_id,
                    expected_repair_check=record.get("repair_verification_check", {}))
            elif frozen_check is not None:
                result = self._facade.native_verify(verification_id, frozen_user_check=frozen_check)
            else:
                result = self._facade.native_verify(verification_id)
        control = getattr(self._facade, "execution_control", "running")
        self._publish(control.upper() if control in {"pause", "cancel"} else
            "WAITING_FOR_INPUT" if result["state"] == "WAITING_FOR_APPROVAL" else "BLOCKED" if result["state"] == "OUTCOME_UNKNOWN" else "FINISHED")
        # R120 -- the parked demand's Exact ticket is projected HERE, with the parked fact
        # itself, not only through the publish above: that publish ran before the park and a
        # host close during the in-flight verify returns early, which is exactly how the R118
        # window lost the surface. The projection persists with the checkpoint below, so a
        # restart restores a serviceable approval face instead of a silent WAITING state.
        surfaced = self._parked_approval_tickets(result) if result["state"] == "WAITING_FOR_APPROVAL" else []
        with self._lock:
            self._snapshot["verification"] = copy.deepcopy(result)
            if surfaced:
                self._snapshot["pendingApprovals"] = self._actionable_approvals_locked(surfaced, self._facade_task)
                if self._snapshot["pendingApprovals"]:
                    self._snapshot["header"]["execution"] = "WAITING_FOR_APPROVAL"
            if completed_only and result.get("current_acceptance_error"):
                self._snapshot["header"].update(execution="BLOCKED", verdict="UNKNOWN", recoveryRequired=True)
                self._snapshot["header"].pop("acceptanceKind", None)
                self._snapshot["criteria"] = []
                self._snapshot["availability"] = dict(state="unavailable", reason=result["current_acceptance_error"])
            acceptance = result.get("acceptance")
            if acceptance:
                passed = acceptance["verdict"] == "PASS"
                self._snapshot["header"].update(verdict="PASS" if passed else "UNKNOWN",
                    acceptanceKind=acceptance["acceptance_kind"] if passed else None)
                self._snapshot["criteria"] = acceptance["criteria"]
            self._snapshot["revision"] = str(int(self._snapshot["revision"]) + 1)
            if result["state"] == "EVIDENCE_RECORDED":
                # Retain the completed-only route before clearing active work.
                # A crash with an older projection still cannot dispatch again.
                record["completed_verification_request_id"] = verification_id
                self._write_start_locked(record)
                self._persist_projection_locked()
            if result["state"] in {"EVIDENCE_RECORDED", "REFUSED"}:
                record["verification_request_id"] = None
                self._write_start_locked(record)
            self._persist_projection_locked()
        if not completed_only:
            if record.get('autonomy'):
                self._autonomy_after_verification(record, verification_id, result)
            else:
                self._continue_after_failed_check(record, verification_id, result)
        return result

    def _continue_after_failed_check(self, record, verification_id, result):
        if (not (record.get("host") or {}).get("native_repair_policy")
                or not verification_id or verification_id != record.get("completion_verification_request_id")
                or result.get("state") != "EVIDENCE_RECORDED"
                or (result.get("binding") or {}).get("run_id") != record.get("run_id")
                or not any(row.get("state") == "EVIDENCE_RECORDED" and row.get("satisfied") is False
                           and row.get("evidence_id") for row in result.get("checks", ()))
                or self._closed or not self._facade.running):
            return
        self._facade.drain_inbox()
        if self._facade.execution_control != "running":
            self._publish(self._facade.execution_control.upper())
            return
        with self._lock:
            if (self._snapshot["activeSessionId"] != record["task_id"]
                    or record.get("repair_continuation_request_id") is not None):
                return
            # Claim one continuation from this particular durable failed check.
            record["repair_continuation_request_id"] = verification_id
            self._write_start_locked(record)
        self._execute()

    def _start(self, request):
        c = self.config
        with self._lock:
            record = self._starts[request.request_id]
            # The record's own kind decides the path. This is also the RESTART case: a persisted
            # verification-only record must not be re-driven as an ordinary model task just
            # because the generic `start` job was enqueued for it.
            if self._start_kind(record) == START_KIND_VERIFICATION:
                self._jobs.put(("verification_start", DesktopRequest(
                    record["request_id"], START_KIND_VERIFICATION, record["payload"])))
                return
            if record.get("needs_confirmation") and record["host"].get("confirmation") is None:
                record["state"] = "WAITING_DRAFT"
                self._write_start_locked(record)
                self._snapshot["pendingDraft"] = self._pending_draft_locked(record)
                self._snapshot["availability"] = dict(state="available", reason=None)
                self._snapshot["header"].update(execution="WAITING_FOR_CONFIRMATION", recoveryRequired=False)
                self._snapshot["revision"] = str(int(self._snapshot["revision"]) + 1)
                self._persist_projection_locked()
                return
            if record.get('autonomy'):
                self._guard_autonomy_lease(record)
                policy = record['host']['autonomy']
                if record['autonomy']['requested_mode'] == 'full_auto' or policy['check_input_paths']:
                    state = record['autonomy']
                    reason = self._autonomy_ready(state['configured_isolation'], state['supply_manifest'],
                                                  record['payload']['workspacePath'])
                    if reason:
                        self._set_autonomy_phase_locked(record, 'REFUSED', reason)
                        self._snapshot['header'].update(execution='BLOCKED', terminationReason=reason)
                        self._persist_projection_locked()
                        return
                self._set_autonomy_phase_locked(record, 'PLANNING' if record.get('discovery') else 'EXECUTING')
        ensure_ready = getattr(c.provider_service, "ensure_ready", None)
        if callable(ensure_ready):
            ensure_ready()
        if not any(option.selected and (option.configured or getattr(option, "execution_ready", False)) for option in c.provider_service.catalogue()):
            raise ServiceError("PROVIDER_UNAVAILABLE")
        with self._lock:
            record = self._starts[request.request_id]
            record["state"] = "CLAIMED"
            self._write_start_locked(record)
        self._bind_facade(record)
        if getattr(self,"_closed",False):return
        self._publish_opened_run(record)
        self._execute()

    def _start_verification(self, request):
        """Open the v1 Native phase for a fresh verification-only task.

        Identical to _start except for two deliberate differences, and nothing else:

          1. self._bind_facade(record, verification_only=True) -- the one argument that makes
             the host mint the version-1 verification_hooks policy while the record still has
             no run id, which is the only window in which Core will accept it.
          2. There is NO provider readiness check and NO _execute(). A verification task runs
             one declared check under Core phase schedule; it never calls a model, so demanding
             a configured provider here would refuse a task that is structurally complete. The
             session is already built with provider_service=None and the desktop-idle model.

        Everything after admission -- the Hook ASK, the approval re-entry, the checker dispatch,
        the post-Hook boundaries and Core acceptance -- is the existing _verify path, reached by
        enqueuing the same workbench.verify job the legacy flow uses.
        """
        with self._lock:
            record = self._starts[request.request_id]
            # Inverse guard: a record that is NOT a verification-only start must never be driven
            # down this path, or an ordinary task could be admitted as a phase-1 run.
            if self._start_kind(record) != START_KIND_VERIFICATION:
                raise ServiceError("VERIFICATION_ONLY_REQUIRED")
            if record.get("needs_confirmation") and record["host"].get("confirmation") is None:
                record["state"] = "WAITING_DRAFT"
                self._write_start_locked(record)
                self._snapshot["pendingDraft"] = self._pending_draft_locked(record)
                self._snapshot["availability"] = dict(state="available", reason=None)
                self._snapshot["header"].update(execution="WAITING_FOR_CONFIRMATION", recoveryRequired=False)
                self._snapshot["revision"] = str(int(self._snapshot["revision"]) + 1)
                self._persist_projection_locked()
                return
            record["state"] = "CLAIMED"
            self._write_start_locked(record)
        self._bind_facade(record, verification_only=True)
        if getattr(self, "_closed", False):
            return
        self._publish_verification_admission(record)
        # The phase itself is driven by the existing verification dispatcher, not by a second
        # implementation: this job is exactly what workbench.verify enqueues.
        with self._lock:
            record["verification_request_id"] = request.request_id + ":verify"
            self._write_start_locked(record)
            self._busy = True
            self._jobs.put(("verification", DesktopRequest(
                record["verification_request_id"], "workbench.verify", {})))

    def _publish_verification_admission(self, record):
        """Project the admitted verification-only run. No execution state is invented."""
        session = getattr(self._facade, "_session", None)
        if session is None or not getattr(session, "_opened", False) or not session.admitted or session.closed or not session.run_id:
            raise ServiceError("CORE_ADMISSION_PENDING")
        with self._lock:
            if record.get("outcome_version") == 1:
                self._capture_outcome_identity_locked(record, session)
                self._check_admitted_target_locked(record, session)
                self._outcome_historical = False
            if self._snapshot["activeSessionId"] != record["task_id"] or self._facade_task != record["task_id"]:
                raise ServiceError("WORKSPACE_BINDING_MISMATCH")
            header = self._snapshot["header"]
            # responseEnded is TRUE here and it is not a fabricated finish: a verification-only
            # task has no model response to wait for. It mirrors what the legacy flow publishes
            # once its reply has ended and only the declared check remains open.
            header.update(runId=session.run_id, execution="WAITING_FOR_INPUT", verdict="UNKNOWN",
                          responseEnded=True, recoveryRequired=False)
            self._snapshot["availability"] = dict(state="available", reason=None)
            self._snapshot["verificationAvailable"] = True
            self._snapshot["revision"] = str(int(self._snapshot["revision"]) + 1)
            for summary in self._snapshot["sessions"]:
                if summary["taskId"] == record["task_id"]:
                    summary.update(runId=session.run_id, state="WAITING_FOR_INPUT")
            self._rows.append(dict(eventId=str(len(self._rows) + 1), kind="VERIFICATION_ADMITTED",
                summary="phase_version=1 admitted; declared check pending", source="core", timestamp=None))
            record.update(last_state="WAITING_FOR_INPUT", run_id=session.run_id, response_ended=True)
            self._write_start_locked(record)
            self._update_timeline_locked()
            self._persist_projection_locked()

    def _publish_opened_run(self,record):
        """Project only this constructor's already-admitted Core open receipt."""
        session=getattr(self._facade,'_session',None)
        if session is None or not getattr(session,'_opened',False) or not session.admitted or session.closed or not session.run_id:
            raise ServiceError('CORE_ADMISSION_PENDING')
        with self._lock:
            if record.get("outcome_version") == 1:
                self._capture_outcome_identity_locked(record, session)
                self._check_admitted_target_locked(record, session)
                self._outcome_historical = False
            if self._snapshot['activeSessionId']!=record['task_id'] or self._facade_task!=record['task_id']:
                raise ServiceError('WORKSPACE_BINDING_MISMATCH')
            header=self._snapshot['header']
            header.update(runId=session.run_id,execution='RUNNING',verdict='UNKNOWN',responseEnded=False,recoveryRequired=False)
            self._snapshot['availability']=dict(state='available',reason=None)
            self._snapshot['revision']=str(int(self._snapshot['revision'])+1)
            self._snapshot['verificationAvailable']=bool(record['host']['draft']['verification_plan'] and self.config.native_command_config is not None)
            for summary in self._snapshot['sessions']:
                if summary['taskId']==record['task_id']:summary.update(runId=session.run_id,state='RUNNING')
            self._rows.append(dict(eventId=str(len(self._rows)+1),kind='RUNNING',summary='RUNNING',source='runtime',timestamp=None))
            try:
                self._bind_activity(record, session)
            except Exception:
                # Display storage is observational: an admitted execution still starts.
                self._activity_errors[record["task_id"]] = "ACTIVITY_UNAVAILABLE"
            record.update(last_state='RUNNING',run_id=session.run_id,response_ended=False)
            self._write_start_locked(record);self._update_timeline_locked();self._persist_projection_locked()

    def _bind_facade(self, record, *, verification_only=False):
        with self._lock:
            initial_images = self._pending_initial_images(record) if not verification_only else None
        self._guard_start_record(record)
        self._guard_autonomy_lease(record)
        with self._coding_observer(record):
            pass
        autonomy = record['host'].get('autonomy')
        if autonomy is not None:
            self._guard_autonomy_oracle(record)
        repair_policy = record["host"].get("native_repair_policy")
        if repair_policy is not None:
            repair = self.config.repair_fixture
            if (repair is None or not repair.binds(record["request_id"], record["payload"])
                    or repair.policy != repair_policy or record.get("verification_only")):
                raise ServiceError("REPAIR_FIXTURE_BINDING_CHANGED")
        if verification_only and not record.get("run_id") and not record.get("verification_only"):
            # Only a record created by `workbench.startVerification` may mint the v1 policy
            # on a run-less record. Without this, any caller that passes verification_only=True
            # could turn an ordinary admitted start into a phase-version-1 task. Once a record
            # has a run id this guard is inert, because the legacy verification path legitimately
            # re-binds an already-admitted run (and Core's READMIT_REQUIRED remains the fence).
            raise ServiceError("VERIFICATION_ONLY_REQUIRED")
        phase_candidate=bool(verification_only and record.get('verification_phase_candidate') and not record.get('run_id'))
        if not verification_only and record.pop('verification_phase_candidate',False):
            with self._lock:self._write_start_locked(record)
        if self._has_native_live_jobs():raise ServiceError('NATIVE_JOBS_ACTIVE')
        c = self.config
        if self._facade is not None:
            self._facade.stop()
            self._facade = None
            self._facade_task = None
        task_id = record["task_id"]
        self._stream_row = None
        presentation = getattr(c.provider_service, "set_presentation", None)
        if callable(presentation):
            presentation(self._presentation)
        home = self.root / "tasks" / task_id.removeprefix("desktop-")
        home.mkdir(parents=True, exist_ok=True)
        host_path = home / "host.json"
        # G04 -- materialize the record's checkpoint beside host.json and hand the session its
        # path. Written on every bind (idempotent, digest-identical) so a restart recovers the
        # SAME inheritance; the session re-verifies the digest at open().
        checkpoint_path = None
        if record.get("conversation_checkpoint"):
            from ..runtime.conversation_checkpoint import (
                ConversationCheckpoint,
                CHECKPOINT_SIDECAR_NAME,
                write_checkpoint,
            )
            checkpoint_path = home / CHECKPOINT_SIDECAR_NAME
            checkpoint = ConversationCheckpoint.from_dict(record["conversation_checkpoint"])
            # G04 trust-anchor binding: the Host record's lineage must name THIS checkpoint
            # digest. A self-consistently forged record is still outside the loader's
            # detection (documented limit), but a record/sidecar disagreement is refused
            # instead of silently re-materializing a different inheritance.
            expected_digest = (record.get("lineage") or {}).get("checkpointDigest")
            if expected_digest is not None and expected_digest != checkpoint.digest:
                raise ServiceError("INHERITANCE_DIGEST_MISMATCH")
            write_checkpoint(
                checkpoint,
                checkpoint_path,
            )
            # G04 D2=T1: record the digest THIS Host just wrote, so a later load can refuse a
            # self-consistent rewrite. Default OFF: the recorder is a no-op when the switch is off.
            from ..runtime.conversation_checkpoint import (
                AnchorEntry, enabled as _anchor_enabled, registry_beside,
            )
            if _anchor_enabled():
                registry_beside(checkpoint_path).record(AnchorEntry(
                    parent_task_id=checkpoint.parent_task_id,
                    parent_run_id=checkpoint.parent_run_id,
                    checkpoint_digest=checkpoint.digest,
                    recorded_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    source_identity=str((record.get("lineage") or {}).get("checkpointDigest") or ""),
                ))
        # G02.1 -- discovery runs announce themselves through a host.json SIBLING sidecar (never
        # a Core HostConfig field): the session registers the PURE_READ `propose_scope` tool
        # only for these runs, and the sidecar carries the proposal bounds and the protected
        # paths every proposal is validated against.
        if record.get("discovery"):
            from .task_drafts import draft_digest

            (home / DISCOVERY_SIDECAR_NAME).write_text(json.dumps(dict(
                version=1, discovery=True, protected_paths=record['autonomy']['intent']['protected'] if autonomy else [], max_files=12, max_checks=4,
                draft_digest=draft_digest(record['host']['draft']) if autonomy else record["host"]["draft"].get("draft_id"),
            ), sort_keys=True), encoding="utf-8")
        if record["host"].get("artifact_root"):
            Path(record["host"]["artifact_root"]).mkdir(parents=True, exist_ok=True)
        extension_tools = None
        extension_isolation = None
        policy = record["host"].get("isolated_check") if autonomy else c.isolated_check
        manifest = record["host"].get("autonomy_supply_manifest") if autonomy else c.autonomy_supply_manifest
        if c.extension_packages and (c.advisory_hooks or c.mcp_contracts) and os.name == "nt" and policy and manifest:
            from ..runtime.process_isolation import IsolationConfig, ProcessIsolation, SupplyManifest

            interpreter = Path(policy["interpreter_path"])
            entries = dict(manifest)
            if interpreter.name.lower() == "python.exe" and entries.pop("python.exe", None) == policy["interpreter_sha256"]:
                isolation = ProcessIsolation(IsolationConfig(enabled=True, runtime_root=interpreter.parent,
                    staging_parent=Path(policy["staging_root"]),
                    extension_protected_roots=(Path(record["payload"]["workspacePath"]),)))
                extension_isolation = (isolation, SupplyManifest(policy["interpreter_sha256"], entries,
                    str(interpreter.parent), closed=True))
        advisory = bool(c.advisory_hooks and autonomy and autonomy["mode"] != "plan" and extension_isolation
                        and not verification_only and "command" in record["host"]["capabilities"])
        if c.extension_packages and (not autonomy or record["host"].get("mcp_contracts") or advisory):
            from ..runtime.extension_wiring import ExtensionToolFamily
            from ..runtime.real_core_client_v05 import HostMcpContract
            daily_contracts = tuple(HostMcpContract.model_validate(item)
                                    for item in record["host"].get("mcp_contracts", ()))
            if autonomy:
                effective_contracts = self._reviewed_daily_mcp(enabled=True)
                daily_contracts = tuple(contract for contract in daily_contracts if contract in effective_contracts)
            admitted = self._catalog_review(daily_contracts if autonomy else c.mcp_contracts)
            deferred_actions = {row["action"] for row in c.catalog_registrations}
            admitted_actions = {tool.action for _, _, tool, _ in admitted}
            if autonomy:
                daily_contracts = tuple(contract.model_copy(update={"reviewed_tools": [
                    tool for tool in contract.reviewed_tools
                    if tool.action not in deferred_actions or tool.action in admitted_actions
                ]}) for contract in daily_contracts)
            native_contracts = daily_contracts if autonomy else c.mcp_contracts
            enabled_extensions = tuple(contract.extension_id for contract in daily_contracts) if autonomy else c.enabled_extensions
            if advisory:
                enabled_extensions += c.enabled_extensions
            allowed_actions = (frozenset(tool.action for contract in daily_contracts for tool in contract.reviewed_tools)
                               if autonomy else None)
            extension_tools = ExtensionToolFamily.from_host_config(workspace_root=Path(record["payload"]["workspacePath"]),
                extension_packages=list(c.extension_packages), enabled_extensions=tuple(dict.fromkeys(enabled_extensions)),
                tool_descriptors=copy.deepcopy(c.tool_descriptors), tool_effects=dict(c.tool_effects), test_profile=c.test_profile,
                native_mcp_contracts=native_contracts,native_required=True,mcp_environment_recipes=c.mcp_environment_recipes,
                mcp_credential_recipes=c.mcp_credential_recipes,
                hooks_only=verification_only,allowed_actions=allowed_actions,
                advisory_isolation=extension_isolation if advisory else None)
            extension_tools.extension_isolation = extension_isolation
            if c.tool_search or deferred_actions:
                from ..runtime.tool_catalog import CatalogEntry, ProgressiveToolCatalog
                catalog = ProgressiveToolCatalog()
                entries = []
                for alias, contract, reviewed, schema in admitted:
                    key = (contract.extension_id, contract.resource_id)
                    descriptor = extension_tools.bridge.manifest.get(reviewed.action)
                    if descriptor is None:
                        continue
                    entries.append(CatalogEntry(alias, "MCP", descriptor.capabilities, reviewed.action,
                        descriptor.digest(), schema, lambda key=key, action=reviewed.action:
                            extension_tools.catalog_tool_available(key, action)))
                catalog.replace(entries, enabled=c.tool_search, deferred_actions=deferred_actions)
                extension_tools.progressive_catalog = catalog
            import sys
            if advisory and not extension_tools.internal_hook_ids():
                extension_tools.last_advisory_status = "HOOK_PACKAGE_UNAVAILABLE"
            for binding in (() if autonomy and not advisory else extension_tools.internal_hook_bindings.values()):
                if advisory and binding.tool_id not in extension_tools.internal_hook_ids():
                    continue
                process_contract = dict(version=1, kind="plugin_hook", extension_id=binding.extension_id,
                    resource_id=binding.resource_id, points=list(binding.hook_points),
                    package_root=str(binding.package_root.resolve()),
                    script_path=binding.script_path.relative_to(binding.package_root).as_posix(),
                    python_executable=str(Path(sys.executable).resolve()))
                if advisory:
                    adapter = extension_tools.internal_hook_adapters[binding.tool_id]
                    process_contract.update(profile="advisory_v1", script_sha256=adapter.script_digest,
                                            python_executable=policy["interpreter_path"])
                if phase_candidate or record['host'].get('verification_hooks') is not None:
                    package=next(p for p in extension_tools.packages if p.package_root.resolve()==binding.package_root.resolve())
                    process_contract['verification_package']=dict(manifest_path=str(package.manifest_path.resolve()),version=package.manifest.version,approved_source_digest=package.approved_source_digest)
                descriptor = record["host"]["tool_descriptors"][binding.tool_id]
                existing = descriptor.get("process_contract")
                if existing is not None and existing != process_contract:
                    raise ServiceError("HOOK_PROCESS_BINDING_CHANGED")
                descriptor["process_contract"] = process_contract
            with self._lock:
                self._write_start_locked(record)
        if phase_candidate or record['host'].get('verification_hooks') is not None:
            from ..runtime.native_commands import _command_environment
            import sys
            enabled=[]
            if extension_tools is not None:
                enabled=sorted(binding.tool_id for binding in extension_tools.internal_hook_bindings.values()
                    if extension_tools.registry.get(binding.extension_id).enabled)
            elif c.enabled_extensions:raise ServiceError('HOOK_POLICY_UNAVAILABLE')
            policy=dict(version=1,enabled_generation=1,enabled_tool_ids=enabled,environment_profiles={tool:'verification_hook_v1' for tool in enabled})
            existing_policy=record['host'].get('verification_hooks')
            if existing_policy is not None and existing_policy!=policy:raise ServiceError('HOOK_POLICY_CHANGED')
            if existing_policy is None:
                if record.get('run_id'):raise ServiceError('READMIT_REQUIRED')
                profiles=record['host'].setdefault('check_profiles',{})
                profiles.setdefault('default',dict(version=1,environment_kind='native_sanitized_v1',executables=dict(c.native_command_config.executables),private_environment=_command_environment(c.native_command_config.executables)))
                if enabled:profiles['verification_hook_v1']=dict(version=1,environment_kind='native_sanitized_v1',executables={'python':str(Path(sys.executable).resolve())},private_environment=_command_environment((('python',str(Path(sys.executable).resolve())),)))
                record['host']['verification_hooks']=policy
                record.pop('verification_phase_candidate',None)
                with self._lock:self._write_start_locked(record)
        # D4a -- Core launches from this file, and the session hands its skill adapter this
        # same file's map (intersected with the live surface), so a served read can only be
        # the bytes Core admitted. Written after every binding/consistency check above.
        package_skills = host_package_skills(extension_tools, record["host"])
        if package_skills is not None:
            record["host"]["package_skills"] = package_skills
            with self._lock:
                self._write_start_locked(record)
        self._atomic_json(host_path, record["host"])
        # G03.4 S3-a: the mechanism's switch is a sidecar beside host.json (Core validates
        # host.json with extra=forbid). Written only when the Host declared the policy, so a
        # config without it leaves the mechanism off and PROCESS-SCOPE-01 refusing.
        sidecar = host_path.parent / "process-isolation.json"
        isolation_policy = record['host']['isolated_check'] if autonomy else c.isolated_check
        if isolation_policy is None:
            sidecar.unlink(missing_ok=True)
        else:
            # The declared staging root is the Host's policy; the per-run copies live one
            # level below it, and both directories must exist before a session may use them
            # (the isolation config refuses a staging parent that is not a directory).
            staging_root = Path(isolation_policy["staging_root"]).resolve()
            staging_parent = staging_root / "runs"
            staging_parent.mkdir(parents=True, exist_ok=True)
            self._atomic_json(sidecar, dict(enabled=True,
                runtime_root=str(Path(isolation_policy["interpreter_path"]).parent),
                staging_parent=str(staging_parent),
                timeout_s=int(isolation_policy.get("max_timeout_s", 300))))
        facade = IntegratedDesktopFacade(core_root=c.core_root, runtime_root=c.runtime_root,
            default_meta_root=home, run_home=home / "runtime", permission_profile=c.permission_profile, permission_profile_explicit=True,
            provider_service=None if verification_only else c.provider_service, native_host_config=host_path,
            model_request_bounds=ResourceBounds.model_validate(record['autonomy']['model_request_bounds']) if autonomy else c.model_request_bounds,
            tool_call_bounds=ResourceBounds.model_validate(record['autonomy']['tool_call_bounds']) if autonomy else c.tool_call_bounds,
            task_max_turns=autonomy['max_turns'] if autonomy else c.task_max_turns, use_workspace_catalogue=True, extension_tools=extension_tools,
            native_command_config=None if autonomy and autonomy['mode'] == 'plan' else c.native_command_config,
            sdk_config=None if autonomy else c.sdk_config,
            native_child_config=(c.native_coding_config if autonomy
                and "delegate_coding_batch" in record['host']['tool_descriptors'] else
                None if autonomy else c.native_child_config),
            native_git_config=c.native_git_config,native_job_config=None if autonomy else c.native_job_config,
            mcp_control_pump=self._mcp_control_pump, native_file_max_bytes=c.native_file_max_bytes,
            enable_edit_journal=True,edit_journal_path=home/"runtime"/"native-edit-journal.json")
        facade.choose_workspace(record["payload"]["workspacePath"])
        failure = facade.start(spec_ref=task_id, idempotency_key="native",
            conversation_checkpoint_path=str(checkpoint_path) if checkpoint_path is not None else None)
        if failure:
            facade.stop()
            raise ServiceError(failure.code)
        if (c.advisory and not verification_only and not record.get("parent_task_id")
                and not record.get("lineage")):
            facade._session.configure_advisory(c.advisory, c.workspace_allowlist, c.state_root,
                                               record["payload"]["prompt"])
        if initial_images:
            with self._lock:
                self._task_images.pop(task_id, None)
            facade._session.set_initial_images(initial_images)
        self._facade = facade
        self._facade_task = task_id

    def _presentation(self, kind, value):
        # Called by the model on the owner. These projections carry no verdict.
        with self._lock:
            if kind == "status" and value == "request_started":
                self._stream_row = len(self._rows)
                self._rows.append(dict(eventId="presentation-" + uuid4().hex, kind="assistant_stream",
                    summary="", source="presentation", timestamp=None, artifactId=None, truncated=False))
            elif kind == "text" and self._stream_row is not None and self._stream_row < len(self._rows):
                row = self._rows[self._stream_row]
                capacity = max(0, 32768 - len(row["summary"]))
                row["summary"] += value[:capacity]
                row["truncated"] = row["truncated"] or len(value) > capacity
            else:
                return
            self._snapshot["revision"] = str(int(self._snapshot["revision"]) + 1)
            self._update_timeline_locked()
            now = time.monotonic()
            if now - self._stream_persisted_at >= .25:
                self._persist_projection_locked()
                self._stream_persisted_at = now

    def _execute(self):
        run = self._facade.execute_task(stop_requested=lambda:self._closed)
        if self._closed:return
        self._publish(run.outcome, run)
        record = self._tasks[self._facade_task]
        if record.get('autonomy'):
            self._continue_autonomy(record, run)
        else:
            self._verify_completed_work(run)
        # The owner is idle again: the transport no longer has an exchange on the wire, so
        # operations that were DEFERRED behind it can now be performed under their own
        # identity. They are re-queued (never re-created), so request id, durable record and
        # approval association are the same ones the caller issued.
        self._requeue_deferred_mcp_operations()

    def _set_autonomy_phase_locked(self, record, phase, reason=None, verdict='UNKNOWN'):
        record['autonomy'].update(phase=phase, terminal_reason=reason, verdict=verdict)
        self._write_start_locked(record)
        if self._snapshot.get('activeSessionId') == record['task_id']:
            self._project_autonomy_locked(record)

    def _autonomy_phase(self, record, phase, reason=None, verdict='UNKNOWN'):
        with self._lock:
            self._set_autonomy_phase_locked(record, phase, reason, verdict)
            self._snapshot['revision'] = str(int(self._snapshot['revision']) + 1)
            self._persist_projection_locked()

    def _finish_autonomy_core(self):
        from ..abi import ProposeFinishRequest

        core = self._facade._session.core
        with self._coding_observer(self._tasks.get(self._facade_task)):
            current = core.acceptance_status()
            refs = [(row['criterion_id'], ref) for row in current.model_dump(mode='json')['criteria']
                    for ref in row['core_refs']]
            return core.propose_finish(ProposeFinishRequest(criterion_evidence_refs=refs),
                                       authority_epoch=core.authority_revision).model_dump(mode='json')

    def _seal_autonomy_brief(self, source):
        from ..runtime.draft_proposals import DraftProposal, ProposalRefused, freeze_autonomy_oracle
        from .task_drafts import DraftRefused

        session = self._facade._session
        session.log.verify_chain()
        proposal = None
        for linked in reversed(session.log.committed_entries):
            entry = linked.entry
            if entry.kind.value != 'OBSERVATION_RECORDED':
                continue
            try:
                detail = json.loads(entry.detail)
                if detail.get('event') == 'MODEL_V2_TOOL_RESULT':
                    proposal = DraftProposal.from_dict(json.loads(detail['content']))
                    break
            except (ValueError, TypeError, KeyError, AttributeError, ProposalRefused):
                continue
        state = source['autonomy']
        if proposal is not None and (proposal.task_id != source['task_id'] or proposal.created_from_run_id != source['run_id']):
            self._autonomy_phase(source, 'BRIEF_READY', 'PROPOSAL_IDENTITY_MISMATCH')
            return
        if not state['intent']['writes'] and (proposal is None or not proposal.files):
            self._autonomy_phase(source, 'BRIEF_READY', 'NO_SEALED_PROPOSAL')
            return
        if state['intent']['conflict'] or state['intent']['invalid_check']:
            self._autonomy_phase(source, 'BRIEF_READY', 'AUTONOMY_INTENT_NEEDS_CLARIFICATION')
            return
        requested = state['requested_mode']
        mode = 'auto_edit' if requested == 'plan' else requested
        request_id = 'autonomy-brief-' + hashlib.sha256(source['task_id'].encode()).hexdigest()[:40]
        request = DesktopRequest(request_id, START_KIND_WORKBENCH, copy.deepcopy(source['payload']))
        provenance = None if proposal is None else dict(proposalId=proposal.proposal_id,
            proposalDigest=proposal.digest, createdFromRunId=proposal.created_from_run_id,
            discoveryTaskId=source['task_id'], summary=proposal.summary, sourceRefs=list(proposal.source_refs))
        try:
            if freeze_autonomy_oracle(source['payload']['workspacePath'], state['intent']['checks']) != state.get('oracle_digest', {}):
                raise ServiceError('PROPOSAL_CHECK_SOURCE_CHANGED')
            child = self._make_start_record(request, proposal=proposal, proposal_source=provenance,
                                            autonomy_mode=mode, autonomy_parent=source)
            child_state = child['autonomy']
            child_state['oracle_digest'] = freeze_autonomy_oracle(child['payload']['workspacePath'], child_state['intent']['checks'])
        except (ServiceError, DraftRefused, ProposalRefused) as exc:
            self._autonomy_phase(source, 'BRIEF_READY', exc.code)
            return
        if requested == 'plan':
            child_state.update(requested_mode='plan', requires_mode_selection=True)
        child['entry_method'] = 'workbench.setDraftAutonomy'
        child['state'] = 'WAITING_DRAFT'
        child['confirmation_binding'] = self._confirmation_binding_locked(child)
        with self._lock:
            if prior := self._starts.get(request_id):
                if prior.get('confirmation_binding') != child['confirmation_binding']:
                    self._set_autonomy_phase_locked(source, 'BRIEF_READY', 'DRAFT_CONFIRMATION_STALE')
                    self._persist_projection_locked()
                    return
                child = prior
            else:
                self._write_start_locked(child)
                self._starts[request_id] = child
                self._tasks[child['task_id']] = child
            state['brief_task_id'] = child['task_id']
            self._set_autonomy_phase_locked(source, 'BRIEF_READY')
            self._persist_projection_locked()

    def _continue_autonomy(self, record, run):
        state, policy = record['autonomy'], record['host']['autonomy']
        if state['phase'] in {'BRIEF_READY', 'BRIEF_ACCEPTED', 'DELIVERED', 'DELIVERED_UNVERIFIED', 'READ_COMPLETE'}:
            return
        self._facade.drain_inbox()
        control = self._facade.execution_control
        if control in {'pause', 'cancel'}:
            self._autonomy_phase(record, 'PAUSED' if control == 'pause' else 'CANCELLED', f'USER_{control.upper()}')
            return
        if run.outcome in {'ASKED_HUMAN', 'WAITING_FOR_INPUT'}:
            self._autonomy_phase(record, 'WAITING_FOR_APPROVAL' if self._snapshot['pendingApprovals'] else 'WAITING_FOR_INPUT', run.termination_reason)
            return
        if run.outcome not in {'RESPONSE_ENDED', 'CORE_DECIDED'}:
            self._autonomy_phase(record, 'BLOCKED', run.termination_reason or str(run.outcome))
            return
        # Core's finish gate first verifies that every requested operation has a known
        # settlement. A plan can complete exploration with pending acceptance criteria.
        finish = self._finish_autonomy_core()
        if policy['mode'] == 'plan':
            if record.get('discovery'):
                self._seal_autonomy_brief(record)
            else:
                self._autonomy_phase(record, 'READ_COMPLETE')
            return
        if finish['verdict'] == 'PASS' or not policy['check_input_paths']:
            self._finish_autonomy_delivery(record, finish)
            return
        if record.get('verification_request_id'):
            return
        frontier = self._autonomy_change_frontier(record)
        if state.get('verified_frontier') == frontier:
            self._autonomy_phase(record, 'BLOCKED', 'AUTONOMY_REPAIR_MADE_NO_PROGRESS')
            return
        request_id = 'autonomy-verification-' + hashlib.sha256(f"{run.run_id}\0{frontier}".encode()).hexdigest()
        with self._lock:
            record['completed_verification_request_id'] = None
            record['verification_request_id'] = request_id
            state['verified_frontier'] = frontier
            state.pop('repair_evidence_id', None)
            state.pop('repair_verification_id', None)
            self._set_autonomy_phase_locked(record, 'VERIFYING')
            self._persist_projection_locked()
        self._verify(DesktopRequest(request_id, 'workbench.verify', {}))

    @staticmethod
    def _autonomy_change_frontier(record):
        rows = record.get('outcome_facts', {}).get('fileChanges', ())
        hashes = [(row['relativePath'], row['afterSha256']) for row in rows
                  if row['settlement'] == 'SETTLED_KNOWN' and row['operation'] != 'UNCHANGED']
        return hashlib.sha256(json.dumps(sorted(hashes), ensure_ascii=False).encode()).hexdigest()

    def _autonomy_after_verification(self, record, verification_id, result):
        control = self._facade.execution_control
        if control in {'pause', 'cancel'}:
            self._autonomy_phase(record, 'PAUSED' if control == 'pause' else 'CANCELLED', f'USER_{control.upper()}')
            return
        if result['state'] != 'EVIDENCE_RECORDED':
            phase = {'WAITING_FOR_APPROVAL': 'WAITING_FOR_APPROVAL', 'REFUSED': 'REFUSED'}.get(result['state'], 'UNKNOWN')
            self._autonomy_phase(record, phase, result.get('reason') or result['state'])
            return
        if result.get('current_acceptance_error'):
            self._autonomy_phase(record, 'UNKNOWN', result['current_acceptance_error'])
            return
        if result['checks'] and all(row.get('isolation_admission_id') for row in result['checks']):
            record['autonomy'].update(isolation_state='VERIFIED', isolation_reason=None)
            record['autonomy']['checked_inputs'] = {
                row['demand']['check']['check_id']: copy.deepcopy(row['snapshot'])
                for row in result['checks'] if row.get('satisfied') is True}
        finish = result.get('acceptance') or self._finish_autonomy_core()
        failed = next((row for row in result['checks'] if row['state'] == 'EVIDENCE_RECORDED'
                       and row.get('satisfied') is False and row.get('capture_complete') is True
                       and row.get('evidence_id')), None)
        if failed is None or finish['verdict'] == 'PASS':
            self._finish_autonomy_delivery(record, finish)
            return
        with self._lock:
            state = record['autonomy']
            state.update(repair_evidence_id=failed['evidence_id'], repair_verification_id=verification_id)
            self._set_autonomy_phase_locked(record, 'REPAIRING')
            self._persist_projection_locked()

        self._jobs.put(('autonomy_repair', record['task_id']))

    def _resume_autonomy_repair(self, record):
        state = record['autonomy']
        if not self._facade.native_repair_continuation(state['repair_evidence_id'],
                verification_request_id=state['repair_verification_id']):
            self._autonomy_phase(record, 'BLOCKED', 'AUTONOMY_REPAIR_NOT_AUTHORIZED')
            return
        self._execute()

    def _delivery_blob(self, digest):
        if not isinstance(digest, str) or len(digest) != 64 or any(ch not in '0123456789abcdef' for ch in digest):
            raise ServiceError('DELIVERY_CAPTURE_INVALID')
        return self.root / 'delivery-captures' / f'{digest}.json'

    def _read_delivery_blob(self, digest):
        import base64
        from ..runtime.native_paths import reject_reparse_segments, verified_read

        if digest is None:
            return b''
        try:
            path = self._delivery_blob(digest)
            with verified_read(path, reject_reparse_segments) as source:
                raw = source.read(350001)
            if len(raw) > 350000:
                raise ValueError('unbounded capture')
            document = json.loads(raw)
            if set(document) != {'body'}:
                raise ValueError('invalid capture')
            body = base64.b64decode(document['body'], validate=True)
            if len(body) > 256 * 1024 or hashlib.sha256(body).hexdigest() != digest:
                raise ValueError('invalid capture digest')
            return body
        except (OSError, ValueError, TypeError):
            raise ServiceError('DELIVERY_CAPTURE_UNAVAILABLE') from None

    def _capture_delivery_files(self, journal, rows):
        import base64
        from ..runtime.native_paths import reject_reparse_segments

        results = []
        used = 0
        if not rows:
            return results
        with journal._lock:
            journal._check_storage()
            policy = journal._policy()
            for known in rows[:64]:
                name = known['relativePath']
                before_sha, after_sha = known['beforeSha256'], known['afterSha256']
                row = dict(path=name, beforeSha=before_sha, afterSha=after_sha, operation=known['operation'],
                           captureState='UNAVAILABLE', sourceRefs=known['sourceRefs'])
                results.append(row)
                item = journal._records.get(name)
                if not item or not item['confirmed'] or (item['before_sha'], item['after_sha']) != (before_sha, after_sha):
                    row['captureState'] = 'VERSION_CHANGED'
                    continue
                try:
                    before = (base64.b64decode(item['before_base64'], validate=True)
                              if item['before_base64'] is not None else None)
                    after, _ = journal._observe(policy, name)
                    images = [(digest, data) for digest, data in ((before_sha, before), (after_sha, after)) if data is not None]
                    actual = tuple(hashlib.sha256(data).hexdigest() if data is not None else None for data in (before, after))
                    if actual != (before_sha, after_sha):
                        row['captureState'] = 'VERSION_CHANGED'
                        continue
                    size = sum(len(data) for _, data in images)
                    if any(len(data) > 256 * 1024 for _, data in images) or used + size > 2 * 1024 * 1024:
                        row['captureState'] = 'LIMIT'
                        continue
                    try:
                        for _, data in images:
                            data.decode('utf-8')
                    except UnicodeDecodeError:
                        row['captureState'] = 'BINARY'
                        continue
                    for digest, data in images:
                        destination = self._delivery_blob(digest)
                        reject_reparse_segments(destination.parent)
                        destination.parent.mkdir(exist_ok=True)
                        if destination.exists():
                            self._read_delivery_blob(digest)
                        else:
                            self._atomic_json(destination, dict(body=base64.b64encode(data).decode('ascii')))
                    used += size
                    row['captureState'] = 'SEALED'
                except (ValueError, OSError, ServiceError):
                    row['captureState'] = 'UNAVAILABLE'
        return results

    def _finish_autonomy_delivery(self, record, finish):
        with self._lock:
            self._collect_outcome_facts_locked(record)
            facts = record['outcome_facts']
        policy = record['host']['autonomy']
        rows = [row for row in facts.get('fileChanges', ()) if row['settlement'] == 'SETTLED_KNOWN'
                and row['operation'] != 'UNCHANGED']
        if finish['verdict'] != 'PASS':
            deficits = set(finish['residual_deficit'])
            artifact_deficits = {'verification:artifact-only', 'criterion:HUMAN-REVIEW'}
            allowed = (policy['acceptance_contract'] == 'artifact_only_v1' and
                       'verification:artifact-only' in deficits and deficits <= artifact_deficits)
            allowed = allowed and rows and all(
                row['currentObservation'] in {'MATCHES_SETTLED', 'MISSING'} for row in rows)
            allowed = allowed and facts.get('toolActionsComplete') and not any(
                row['settlement'] != 'SETTLED_KNOWN' for row in facts.get('fileChanges', ()))
            if not allowed:
                strict = policy['acceptance_contract'] == 'strict_v1' and self._snapshot.get('reviewAlignment')
                self._autonomy_phase(record, 'WAITING_FOR_REVIEW' if strict else 'BLOCKED', 'MORE_EVIDENCE_REQUIRED')
                return
        journal = self._facade._session.edit_journal
        files = self._capture_delivery_files(journal, rows) if journal is not None else []
        material = dict(version=1, sessionId=record['task_id'], runId=record['run_id'],
            coreVerdict=finish['verdict'], evidenceSnapshotHash=finish['evidence_snapshot_hash'],
            deficits=finish['residual_deficit'], scope=policy['allowed_write_paths'],
            checks=copy.deepcopy(record['host']['draft']['verification_plan']),
            files=files, truncated=len(rows) > len(files))
        content = json.dumps(material, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode('utf-8')
        delivery_id = 'delivery-' + hashlib.sha256(content).hexdigest()
        with self._lock:
            record['delivery_review'] = dict(material, deliveryId=delivery_id, acknowledged=False)
            root = Path(record['payload']['workspacePath']).stat(follow_symlinks=False)
            record['delivery_workspace_identity'] = [root.st_dev, root.st_ino]
            verdict = 'PASS' if finish['verdict'] == 'PASS' else 'UNKNOWN'
            self._snapshot['header'].update(verdict=verdict, execution='FINISHED')
            self._set_autonomy_phase_locked(record, 'DELIVERED' if verdict == 'PASS' else 'DELIVERED_UNVERIFIED', verdict=verdict)
            self._snapshot['revision'] = str(int(self._snapshot['revision']) + 1)
            self._persist_projection_locked()

    @staticmethod
    def _delivery_versions_current(record):
        from ..runtime.native_paths import NativePathPolicy, verified_read

        delivery = record['delivery_review']
        if delivery['truncated']:
            return False
        registrations = record['host']['autonomy']['check_input_paths']
        checked = record['autonomy'].get('checked_inputs', {})
        if set(registrations) != set(checked):
            return False
        scopes = [row['path'] for row in delivery['files']]
        scopes.extend(selector for recipe in registrations.values() for selector in recipe['input_paths'])
        try:
            policy = NativePathPolicy(Path(record['payload']['workspacePath']), tuple(dict.fromkeys(scopes)), ())
            root = policy.workspace_root.stat(follow_symlinks=False)
            if [root.st_dev, root.st_ino] != record.get('delivery_workspace_identity'):
                return False
            versions = {}
            observed_bytes = 0

            def read_version(name):
                nonlocal observed_bytes
                if name not in versions:
                    if len(versions) == 64:
                        raise ValueError('Delivery input count exceeded')
                    path = policy.check(name)
                    if not path.exists():
                        versions[name] = None
                    else:
                        with verified_read(path, lambda path: policy.check(str(path))) as source:
                            before = path.stat(follow_symlinks=False)
                            opened = os.fstat(source.fileno())
                            if opened.st_size > 1024 * 1024 or observed_bytes + opened.st_size > 8 * 1024 * 1024:
                                raise ValueError('Delivery input size exceeded')
                            data = source.read(opened.st_size + 1)
                            closed_view = os.fstat(source.fileno())
                            after = policy.check(name).stat(follow_symlinks=False)
                            identity = lambda info: (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)
                            # Windows can give handles and path queries different creation
                            # times for the same replaced file. Check each view's own stability.
                            if (identity(opened) != identity(after) or identity(before) != identity(after)
                                    or identity(opened) != identity(closed_view)
                                    or before.st_ctime_ns != after.st_ctime_ns
                                    or opened.st_ctime_ns != closed_view.st_ctime_ns
                                    or len(data) != opened.st_size):
                                raise ValueError('Delivery input version changed')
                        observed_bytes += len(data)
                        versions[name] = dict(path=name, sha256=hashlib.sha256(data).hexdigest(),
                                               size_bytes=len(data), mtime_ns=opened.st_mtime_ns)
                return versions[name]

            for row in delivery['files']:
                actual = read_version(row['path'])
                if (actual['sha256'] if actual else None) != row['afterSha']:
                    return False
            for check_id, recipe in registrations.items():
                names = set()
                directory_entries = 0
                for selector in recipe['input_paths']:
                    target = policy.check(selector)
                    if target.is_dir():
                        for parent, directories, files in os.walk(target, followlinks=False):
                            directory_entries += len(directories) + len(files)
                            if directory_entries > 256:
                                return False
                            for directory in directories:
                                policy.check(str(Path(parent) / directory))
                            names.update((Path(parent) / file).relative_to(policy.workspace_root).as_posix() for file in files)
                    else:
                        names.add(selector)
                actual = [version for name in sorted(names) if (version := read_version(name)) is not None]
                if actual != checked[check_id]:
                    return False
        except (OSError, ValueError, TypeError):
            return False
        return True

    def _delivery_summary(self, record, *, verify_current=False):
        delivery = record['delivery_review']
        current = (record['task_id'] == getattr(self, '_facade_task', None) and self._snapshot.get('activeSessionId') == record['task_id']
                   and not delivery.get('invalidated'))
        if current and verify_current:
            current = self._delivery_versions_current(record)
        result = copy.deepcopy(delivery)
        result['currentValidity'] = 'CURRENT' if current else 'HISTORICAL'
        result['rollbackAvailable'] = bool(current and not getattr(self, '_busy', False) and delivery['files'])
        return result

    def _delivery_and_binding_locked(self, payload):
        record = self._tasks.get(payload['sessionId'])
        delivery = record.get('delivery_review') if record else None
        if not delivery or payload['deliveryId'] != delivery['deliveryId']:
            raise ServiceError('DELIVERY_UNKNOWN')
        # Only the immutable display content goes into the acceptance binding.
        material = {key: value for key, value in delivery.items() if key not in {'acknowledged', 'invalidated'}}
        encoded = json.dumps(material, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode('utf-8')
        return record, 'sha256:' + hashlib.sha256(encoded).hexdigest()

    def _present_delivery(self, payload):
        with self._lock:
            record, binding = self._delivery_and_binding_locked(payload)
            token = 'delivery-ref-' + uuid4().hex
            self._delivery_refs[token] = (payload['sessionId'], payload['deliveryId'], time.monotonic() + 600)
            while len(self._delivery_refs) > 1024:
                self._delivery_refs.pop(next(iter(self._delivery_refs)))
            return dict(self._delivery_summary(record, verify_current=True), reviewRef=token, displayBinding=binding)

    def _acknowledge_delivery(self, request):
        with self._lock:
            record, binding = self._delivery_and_binding_locked(request.payload)
            prior = record.get('delivery_acknowledgement')
            if prior and prior['request_id'] == request.request_id and prior['payload'] != request.payload:
                raise ServiceError('REQUEST_CONFLICT')
            if binding != request.payload['displayBinding']:
                raise ServiceError('DELIVERY_DISPLAY_STALE')
            if prior is None:
                record['delivery_acknowledgement'] = dict(request_id=request.request_id, payload=copy.deepcopy(request.payload))
                record['delivery_review']['acknowledged'] = True
                self._write_start_locked(record)
                if self._snapshot.get('activeSessionId') == record['task_id']:
                    self._project_autonomy_locked(record)
                    self._snapshot['revision'] = str(int(self._snapshot['revision']) + 1)
                    self._persist_projection_locked()
            return dict(accepted=True, requestId=request.request_id, deliveryId=request.payload['deliveryId'], acknowledged=True)

    def _delivery_diff(self, token):
        import difflib

        with self._lock:
            member = self._delivery_refs.get(token)
            if member is None or member[2] <= time.monotonic():
                raise ServiceError('REVIEW_REF_UNKNOWN')
            record, _ = self._delivery_and_binding_locked(dict(sessionId=member[0], deliveryId=member[1]))
            files = copy.deepcopy(record['delivery_review']['files'])
            truncated = record['delivery_review']['truncated']
        result, remaining = [], 48 * 1024
        for row in files:
            name = row['path']
            diff = ''
            if row['captureState'] == 'SEALED' and remaining > 0:
                before = self._read_delivery_blob(row['beforeSha']).decode('utf-8')
                after = self._read_delivery_blob(row['afterSha']).decode('utf-8')
                diff = ''.join(difflib.unified_diff(before.splitlines(keepends=True), after.splitlines(keepends=True),
                                                   fromfile=f'a/{name}', tofile=f'b/{name}', n=3))
            cut = (not remaining and row['captureState'] == 'SEALED') or len(diff) > remaining
            result.append(dict(row, tool='apply_patch', status='SEALED', disposition='applied',
                               outcome=None, currentSha=None, changed=row['operation'] != 'UNCHANGED',
                               unifiedDiff=diff[:remaining], diffTruncated=cut))
            remaining -= min(len(diff), remaining)
            truncated |= cut
        return dict(reviewRef=token, files=result, truncated=truncated, entryCount=len(files),
                    conflictPaths=[], missingPaths=[], boundVersions={row['path']: row['afterSha'] for row in files})

    def _verify_completed_work(self, run):
        """Hand normal model completion to the existing Host verifier, once per run.

        Ordinary tool processes remain ordinary facts. This requests and executes
        a new Core-declared check; no past output is promoted to checked evidence.
        Persist before entering the dispatcher so approval/recovery uses its same
        request and cannot silently start a second verification cycle.
        """
        self._facade.drain_inbox()  # Completion is an Owner boundary, before new work.
        if self._facade.execution_control in {"pause", "cancel"}:
            self._publish(self._facade.execution_control.upper())
            return
        normal_finish = (run.outcome == "CORE_DECIDED" and run.termination_reason == "CORE_FINISH_PROPOSAL"
                         and run.core_verdict == "UNKNOWN" and run.acceptance_kind)
        after_stale_feedback = (run.outcome == "STOPPED_FOR_SAFETY"
                                and run.termination_reason == "REPAIR_FEEDBACK_STALE")
        if (not (normal_finish or after_stale_feedback) or self._closed
                or not self._facade.running or self._facade.execution_control != "running"
                or self.config.native_command_config is None):
            return
        with self._lock:
            record = self._tasks.get(self._facade_task)
            if (record is None or self._snapshot["activeSessionId"] != self._facade_task
                    or record.get("run_id") != run.run_id
                    or not (record["host"].get("draft") or {}).get("verification_plan")
                    or record.get("verification_request_id")):
                return
            run_digest = hashlib.sha256(run.run_id.encode()).hexdigest()
            previous = record.get("completion_verification_request_id")
            if not previous and normal_finish:
                request_id = "completion-" + run_digest
                record["completion_verification_request_id"] = request_id
            elif (after_stale_feedback and previous and record["host"].get("native_repair_policy")
                    and record.get("repair_continuation_request_id") == previous
                    and not record.get("repair_verification_request_id")):
                session = self._facade._session
                verification = getattr(session, "_last_verification_state", None)
                declared = [field["value"] for field in record["host"]["draft"]["verification_plan"]
                            if field["value"].get("applicable") is True]
                targets = record.get("candidate", {}).get("writePaths", ())
                if (not verification or verification.get("request_id") != previous
                        or len(declared) != 1 or len(targets) != 1
                        or getattr(session, "_g03_writeback_plan", None) is not None
                        or not repair_write_is_proven(session, verification, declared[0], targets[0])):
                    return
                self._facade.drain_inbox()
                if self._closed or self._facade.execution_control != "running":
                    return
                request_id = "repair-verification-" + run_digest
                record["repair_verification_request_id"] = request_id
                record["repair_verification_check"] = copy.deepcopy(declared[0])
            else:
                return
            record["verification_request_id"] = request_id
            self._write_start_locked(record)
        self._verify(DesktopRequest(request_id, "workbench.verify", {}))

    def _requeue_deferred_mcp_operations(self):
        """Re-queue every DEFERRED MCP operation whose producer is no longer on the wire.

        A deferred operation was refused by the dispatcher for one reason only: the original
        exchange still owned the transport. Nothing about its intent changed, so the record is
        moved back to QUEUED and handed to the owner again. This runs on the owner thread and
        only after a dispatch has returned, which is exactly when the wire is free.
        """
        # **Early-return guards, because this now runs after EVERY owner job.** A closed or
        # closing backend has no owner thread that could ever perform a re-queued operation,
        # and re-queueing there would leave a durable record that says QUEUED on a host that is
        # gone -- a lie a restart would inherit. The facade is the gate: no facade means no
        # producer state to ask, and no place to perform the work.
        if self._closed or self._facade is None:return
        with self._lock:
            deferred=[record for record in tuple(self._mcp_commands.values())
                if record.get("state")=="DEFERRED" and record.get("task_id")==self._facade_task]
        for record in deferred:
            try:in_flight=bool(self._facade is not None and self._facade.native_mcp_in_flight())
            except Exception:in_flight=True
            if in_flight:return
            with self._lock:
                record["state"]="QUEUED";record["reason"]="MCP_EXCHANGE_RETURNED"
                try:self._atomic_json(self._mcp_operation_record_path(record["request_id"]),record)
                except OSError:pass
                target=self._tasks.get(record["task_id"])
                if target is not None:
                    target["mcp_request_id"]=record["request_id"];self._write_start_locked(target)
                self._jobs.put(("mcp_operation",record["request_id"]))

    def _publish(self, execution, run=None, workspace=None):
        if getattr(self,"_closed",False):return
        if run is not None and run.outcome=='ASKED_HUMAN' and str(getattr(run,'termination_reason','')).startswith('APPROVAL_REQUIRED:'):
            request_id=run.termination_reason.split(':',1)[1]
            tickets=[]
            for ticket in self._facade.native_approval_records():
                if ticket.request_id!=request_id or ticket.status!='PENDING':continue
                expiry=datetime.fromisoformat(ticket.expires_at.replace('Z','+00:00'))
                if expiry.tzinfo is None or expiry<=datetime.now(timezone.utc):continue
                tickets.append(dict(requestId=ticket.request_id,toolId=ticket.action,
                    summary=ticket.action+' '+json.dumps(ticket.actual_args,ensure_ascii=False,sort_keys=True)[:8192],
                    argsDigest=ticket.args_digest,expiresAt=ticket.expires_at,authorityRevision=ticket.authority_revision,
                    invocationId=ticket.invocation_id,status=ticket.status))
            if tickets:
                with self._lock:
                    if self._snapshot['activeSessionId']==self._facade_task:
                        self._snapshot['pendingApprovals']=self._actionable_approvals_locked(tickets, self._facade_task)
                        self._snapshot['header'].update(execution='WAITING_FOR_APPROVAL',verdict='UNKNOWN',responseEnded=False,
                            terminationReason=run.termination_reason)
                        self._snapshot['availability']=dict(state='available',reason=None)
                        self._snapshot['revision']=str(int(self._snapshot['revision'])+1)
                        self._update_timeline_locked();self._persist_projection_locked()
        view = self._facade.view()
        reason = getattr(run, "termination_reason", "") if run is not None else ""
        host_autonomy = self._tasks.get(self._facade_task, {}).get('host', {}).get('autonomy')
        strict_review = not host_autonomy or host_autonomy['acceptance_contract'] == 'strict_v1'
        if strict_review and run is not None and run.outcome in {"RESPONSE_ENDED", "CORE_DECIDED"} and getattr(run, "response_artifact_id", ""):
            try:
                self._facade.native_output_review(run.response_artifact_id)
            except Exception as exc:
                with self._lock:
                    self._rows.append(dict(eventId=str(len(self._rows) + 1), kind="OUTPUT_REVIEW_UNAVAILABLE",
                        summary=getattr(exc, "code", "CORE_REVIEW_UNAVAILABLE"), source="core", timestamp=None))
        review_sample = self._facade.native_review_sample()
        # Core I/O belongs here on the owner, never to the snapshot/input thread.
        approvals = self._facade.native_approval_records()
        pending_approvals = [dict(requestId=a.request_id, toolId=a.action,
            summary=a.action + " " + json.dumps(a.actual_args, ensure_ascii=False, sort_keys=True)[:8192],
            argsDigest=a.args_digest, expiresAt=a.expires_at, authorityRevision=a.authority_revision,
            invocationId=a.invocation_id, status=a.status) for a in approvals if a.status == "PENDING"]
        # Bridge execution state is separate from Runtime outcome and Core verdict.
        normalized = {"ASKED_HUMAN": "WAITING_FOR_INPUT", "PAUSE": "PAUSED", "CANCEL": "CANCELLED",
            "RESPONSE_ENDED": "FINISHED", "TERMINATED": "FAILED", "STOPPED_FOR_SAFETY": "BLOCKED"}.get(execution, execution)
        if reason == "USER_CANCEL" or (run is not None and self._facade.execution_control == "cancel"):
            normalized = "CANCELLED"
        elif reason == "USER_PAUSE" or (run is not None and self._facade.execution_control == "pause"):
            normalized = "PAUSED"
        elif execution == "CORE_DECIDED":
            normalized = "FINISHED" if run is not None and run.core_verdict == "PASS" else "BLOCKED"
        if pending_approvals and normalized == "WAITING_FOR_INPUT":
            normalized = "WAITING_FOR_APPROVAL"
        with self._lock:
            s = self._snapshot
            if workspace is not None:
                s["workspace"] = dict(path=workspace, displayName=Path(workspace).name)
            s["revision"] = str(int(s["revision"]) + 1)
            s["availability"] = dict(state="available", reason=None)
            active_record = self._tasks.get(self._facade_task)
            s["verificationAvailable"] = bool(active_record and active_record["host"]["draft"]["verification_plan"] and self.config.native_command_config is not None)
            run_id = view.run_id
            if (not run_id and active_record and s.get("activeSessionId") == self._facade_task
                    and "delegate_coding_batch" in active_record["host"].get("tool_descriptors", {})):
                # Cancellation can close the facade before it publishes its final
                # view. Keep the admitted identity for durable child receipts.
                run_id = active_record.get("run_id")
            s["header"].update(runId=run_id, execution=normalized)
            s["header"]["recoveryRequired"] = False
            s["pendingApprovals"] = ([] if normalized in {"CANCELLED", "FAILED", "BLOCKED", "UNKNOWN", "PAUSED"}
                else self._actionable_approvals_locked(pending_approvals, self._facade_task))
            s["mcpRefs"] = self._mcp_refs()
            if run is None and execution in {"PAUSE", "CANCEL"}:
                s["header"]["terminationReason"] = "USER_PAUSE" if execution == "PAUSE" else "USER_CANCEL"
            for summary in s["sessions"]:
                if summary["taskId"] == s["header"]["taskId"]:
                    summary.update(runId=run_id, state=normalized)
            s["artifacts"] = [dict(artifactId=a["artifact_id"], name=a["artifact_id"], path=None,
                sizeBytes=a["size_bytes"], readable=a["readable"], stream=a["stream"], totalBytes=a["total_bytes"],
                partial=a["partial"], sha256=a["digest"], missingReason=a["missing_reason"] or None) for a in self._facade.artifact_catalogue()]
            if active_record:
                from ..runtime.raw_artifacts import TypedRawArtifactStorage, RawArtifactRefused
                raw_root = Path(active_record["host"]["artifact_root"]) / "raw"
                if raw_root.is_dir():
                    try:
                        for artifact in self._public_raw_catalogue(raw_root):
                            s["artifacts"].append(dict(artifactId=artifact.artifact_id, name=artifact.stream + " · " + artifact.artifact_id,
                                path=None, sizeBytes=artifact.size_bytes, readable=True, storageKind="raw_bytes",
                                stream=artifact.stream, partial=not artifact.capture_complete, sha256=artifact.sha256))
                    except RawArtifactRefused as exc:
                        self._rows.append(dict(eventId="raw-error-" + uuid4().hex, kind="RAW_ARTIFACT_UNAVAILABLE", summary=exc.code, source="runtime", timestamp=None))
            if run is not None:
                s["header"].update(verdict=run.core_verdict if run.core_verdict in {"PASS", "REPAIR_REQUIRED", "BLOCKED"} else "UNKNOWN",
                    responseEnded=run.outcome == "RESPONSE_ENDED", terminationReason=reason or None)
                if getattr(run, "acceptance_kind", None):
                    s["criteria"] = list(run.criterion_acceptance)
                if run.core_verdict == "PASS" and getattr(run, "acceptance_kind", None):
                    s["header"]["acceptanceKind"] = run.acceptance_kind
                else:
                    s["header"].pop("acceptanceKind", None)
                    s["header"].pop("acceptanceSourceRef", None)
                s["pendingQuestions"] = [dict(questionId=run.question_id, content=run.user_question)] if run.user_question and not pending_approvals else []
                public_text = getattr(run, "public_text", "")
                response_artifact = getattr(run, "response_artifact_id", "")
                if public_text:
                    if self._facade_task in self._activity_projectors:
                        try:
                            self._activity_projectors[self._facade_task].response(public_text, response_artifact,
                                final=run.outcome in {"RESPONSE_ENDED", "CORE_DECIDED"})
                        except Exception:
                            self._activity_errors[self._facade_task] = "ACTIVITY_UNAVAILABLE"
                    settled_row = dict(eventId=str(len(self._rows) + 1), kind="assistant_response",
                        summary=public_text[:32768], source="runtime", timestamp=None,
                        artifactId=response_artifact or None, truncated=len(public_text) > 32768)
                    if self._stream_row is not None and self._stream_row < len(self._rows):
                        settled_row["eventId"] = self._rows[self._stream_row]["eventId"]
                        self._rows[self._stream_row] = settled_row
                        self._stream_row = None
                    else:
                        self._rows.append(settled_row)
            elif s["header"]["verdict"] is None:
                s["header"]["verdict"] = "UNKNOWN"
            self._rows.append(dict(eventId=str(len(self._rows) + 1), kind=execution, summary=execution, source="runtime", timestamp=None))
            self._update_timeline_locked()
            record = next((r for r in self._starts.values() if r["task_id"] == self._facade_task), None)
            if record is not None:
                record.update(last_state=normalized, run_id=run_id, response_ended=s["header"].get("responseEnded", False))
                if record.get("outcome_version") == 1:
                    sample = self._preserve_review_sample_locked(record, review_sample)
                    self._project_review_batch_locked(record, sample)
                    self._collect_outcome_facts_locked(record)
                self._write_start_locked(record)
            if self._facade_task in self._activity_journals and normalized in {"FINISHED", "FAILED", "CANCELLED", "BLOCKED", "PAUSED"}:
                journal = self._activity_journals[self._facade_task]
                projection = self._activity_projectors[self._facade_task]
                try:
                    journal.finish_live("completed" if normalized == "FINISHED" else "cancelled" if normalized == "CANCELLED" else "interrupted", turn_id=projection.turn_id)
                except Exception:
                    self._activity_errors[self._facade_task] = "ACTIVITY_UNAVAILABLE"
            self._persist_projection_locked()

    def _has_native_live_jobs(self):
        return bool(self._facade is not None and getattr(self._facade,'has_native_live_jobs',False))

    def _tick_native_jobs(self):
        facade=self._facade
        if facade is None or not self._has_native_live_jobs():return
        changed=facade.native_job_tick()
        if changed:
            with self._lock:
                selected=self._snapshot['activeSessionId']==self._facade_task
                execution=self._snapshot['header']['execution']
            if selected:self._publish(execution)

    def _work(self):
        while True:
            if self._closed:
                self._close_on_owner()
                return
            try:
                self._tick_native_jobs()
                action, req = self._jobs.get(timeout=.25)
            except queue.Empty:continue
            except Exception as exc:
                with self._lock:
                    self._snapshot['availability']=dict(state='unavailable',reason=getattr(exc,'code','JOB_POLL_UNKNOWN'))
                    self._snapshot['header']['verdict']='UNKNOWN'
                # Retain the facade and owned handles; never replace a failed owner.
                try:action,req=self._jobs.get(timeout=.25)
                except queue.Empty:continue
            if action == "close":
                self._close_on_owner()
                return
            if self._closed:
                self._close_on_owner()
                return
            try:
                if action == "start":
                    self._start(req)
                elif action == "related_start":
                    with self._lock:
                        self._archive_selected_locked()
                        self._busy = True
                        record = self._starts[req.request_id]
                        summaries = self._snapshot["sessions"]
                        self._snapshot = empty_snapshot("CORE_ADMISSION_PENDING")
                        self._snapshot.update(activeSessionId=record["task_id"], lineage=copy.deepcopy(record["lineage"]), sessions=summaries + [dict(
                            sessionId=record["task_id"], taskId=record["task_id"], runId=None, title=req.payload["prompt"][:120], state="QUEUED", updatedAt=None)])
                        self._snapshot["header"].update(taskId=record["task_id"], execution="STARTING")
                        self._rows = [dict(eventId="intent-" + record["task_id"], kind="USER_INTENT", summary=req.payload["prompt"], source="runtime", timestamp=None)]
                        self._project_autonomy_locked(record)
                        self._persist_projection_locked()
                    self._start(req)
                elif action == 'autonomy_repair':
                    self._resume_autonomy_repair(self._tasks[req])
                elif action == "recover":
                    self._recover(req)
                elif action == "approval":
                    self._decide_approval(req)
                elif action == "review":
                    self._decide_review(req)
                elif action == "refresh_reviews":
                    self._refresh_reviews(req)
                elif action == "review_capture":
                    self._capture_review(req)
                elif action == "verification_start":
                    self._start_verification(req)
                elif action == "verification":
                    self._verify(req)
                elif action == "inspector_query":
                    self._perform_inspector_query(req)
                elif action == "workbench":
                    self._perform_workbench(req)
                elif action == "file_action":
                    self._perform_file_action(req)
                elif action == "mcp_operation":
                    self._perform_mcp_operation(req)
                elif action == "mcp_operation_retry":
                    # The Exact approval for a Host MCP operation was decided. Re-drive the
                    # SAME record so Core can now consume the granted claim and perform the
                    # wire operation -- never a new request, so the request id and the durable
                    # record stay the ones the caller issued.
                    self._perform_mcp_operation(req)
                else:
                    applied = self._facade.drain_inbox()
                    with self._lock:
                        for item in applied:
                            outcome = getattr(item.outcome, "value", item.outcome)
                            self._rows.append(dict(eventId=str(len(self._rows) + 1), kind="INBOX_" + outcome,
                                summary=f"{item.request_id}: {item.detail}", source="runtime", timestamp=None))
                    if any(getattr(x.outcome, "value", x.outcome) == "APPLIED" and getattr(x.kind, "value", x.kind) in {"answer", "control"} for x in applied):
                        if self._facade.running and self._facade.execution_control == "running":
                            self._execute()
                        else:
                            self._publish(self._facade.execution_control.upper())
                    elif applied:
                        self._publish(self._snapshot["header"]["execution"])
            except Exception as exc:
                with self._lock:
                    self._record_owner_exception_locked(exc, action, req)
            finally:
                with self._lock:
                    self._busy = not self._jobs.empty()
                # **A deferral needs a wake-up even when no model run is executing.** The
                # _execute path re-queues deferred operations when a dispatch returns, but a
                # consumer operation performed directly by the owner (or one pump tick) can also
                # leave a record deferred, and then nothing else would ever look at it again.
                # This site runs after every job, so it is what bounds the wait by the wire and
                # not by luck.
                self._requeue_deferred_mcp_operations()

    def _recover(self, job):
        request, record, path = job
        self._atomic_json(path, dict(request_id=request.request_id, task_id=record["task_id"], state="CLAIMED", verb="resume"))
        if state := record.get('autonomy'):
            self._guard_autonomy_lease(record)
            self._bind_facade(record)
            if record.get('workbench_request_id'):
                self._perform_workbench(record['workbench_request_id'])
            elif record.get('verification_request_id'):
                self._verify(request)
            elif state.get('repair_evidence_id'):
                self._resume_autonomy_repair(record)
            elif record.get('completed_verification_request_id') and state['phase'] in {'VERIFYING', 'WAITING_FOR_APPROVAL'}:
                result = self._verify(request, completed_only=True)
                self._autonomy_after_verification(record, record['completed_verification_request_id'], result)
            elif state['phase'] not in {'BRIEF_READY', 'BRIEF_ACCEPTED', 'DELIVERED', 'DELIVERED_UNVERIFIED', 'READ_COMPLETE', 'CANCELLED'}:
                if self._facade.execution_control == 'pause':
                    self._facade.submit_message(kind='control', content='resume', request_id=request.request_id, control_verb='resume')
                    self._facade.drain_inbox()
                self._execute()
            self._atomic_json(path, dict(request_id=request.request_id, task_id=record['task_id'], state='APPLIED', verb='resume'))
            return
        completed = record.get("completed_verification_request_id")
        if completed and record.get("verification_request_id") not in (None, completed):
            raise ServiceError("VERIFICATION_CHECKPOINT_CHANGED")
        self._bind_facade(record, verification_only=bool(completed or record.get("verification_request_id") or record.get("workbench_request_id")))
        if record.get("workbench_request_id"):
            self._perform_workbench(record["workbench_request_id"])
            self._atomic_json(path,dict(request_id=request.request_id,task_id=record["task_id"],state="APPLIED",verb="resume_workbench"))
            return
        if completed:
            result = self._verify(request, completed_only=True)
            error = result.get("current_acceptance_error")
            self._atomic_json(path, dict(request_id=request.request_id, task_id=record["task_id"],
                state="REFUSED" if error else "APPLIED", verb="resume_review", code=error))
            return
        if record.get("verification_request_id"):
            self._verify(request)
            self._atomic_json(path, dict(request_id=request.request_id, task_id=record["task_id"], state="APPLIED", verb="resume_verification"))
            return
        if self._facade.execution_control == "cancel":
            raise ServiceError("TASK_ENDED_NEW_ADMISSION_REQUIRED")
        if self._facade.execution_control == "pause":
            self._facade.submit_message(kind="control", content="resume", request_id=request.request_id, control_verb="resume")
            self._facade.drain_inbox()
        self._execute()
        self._atomic_json(path, dict(request_id=request.request_id, task_id=record["task_id"], state="APPLIED", verb="resume"))

    def _decide_approval(self, request):
        with self._lock:
            record = self._approval_commands[request.request_id]
            self._record_approval_state_locked(record, "CLAIMED")
        target = self._tasks.get(record.get("task_id") or self._snapshot["activeSessionId"])
        if target is None:
            raise ServiceError("NO_SESSION")
        try:
            if self._facade is None or self._facade_task != target["task_id"]:
                self._bind_facade(target, verification_only=bool(target.get("verification_request_id") or target.get("workbench_request_id")))
            decision = self._facade.native_decide_approval(request_id=record["payload"]["requestId"],
                decision=record["payload"]["decision"])
        except Exception as exc:
            self._record_approval_state_locked(record, "REFUSED", code=getattr(exc, "code", "APPROVAL_DECISION_UNAVAILABLE"))
            if target.get("workbench_request_id"):
                # Refresh the persisted inspector operation after Core's refusal.
                # It rechecks the original preimage and cannot use a refused decision.
                self._perform_workbench(target["workbench_request_id"])
            else:self._publish(self._snapshot["header"]["execution"])
            return
        self._record_approval_state_locked(record, "DECIDED", core_status=decision.status)
        # This re-enters the persisted batch cursor. It never asks for a new model action.
        task = self._tasks.get(self._facade_task)
        # **Which MCP operation did this ticket belong to?** Not "the last one queued": two
        # operations can be pending at once (one deferred behind an in-flight exchange, one
        # whose grant is being decided), and handing the decision to the wrong record would
        # either re-drive an operation whose own ticket is still undecided -- a second
        # dispatch under a grant it never received -- or strand the real one. The association
        # is the ticket's Core-derived invocation id, recorded on each operation's own durable
        # record when the ticket was published.
        mcp_target = self._mcp_operation_for_ticket(record["payload"]["requestId"])
        if mcp_target is not None:
            task = self._tasks.get(mcp_target.get("task_id"))
            if task is not None:
                task["mcp_request_id"] = mcp_target["request_id"]; self._write_start_locked(task)
            self._jobs.put(("mcp_operation_retry", mcp_target["request_id"]))
        elif task and task.get("workbench_request_id"):
            self._perform_workbench(task["workbench_request_id"])
        elif task and task.get("verification_request_id"):
            self._verify(request)
        elif task and task.get("mcp_request_id"):
            # The decided ticket was a Host MCP operation's grant. Re-drive that same record
            # so Core consumes the claim it just issued and performs the wire operation.
            self._jobs.put(("mcp_operation_retry", task["mcp_request_id"]))
        elif self._facade.running and self._facade.execution_control == "running":
            self._execute()
        else:
            self._publish(self._facade.execution_control.upper())

    def _decide_review(self, request):
        from .contracts import project_review_alignment, _ra03_equal, validate_review_display
        from ..runtime.real_core_client_v05 import CoreV05Refused
        command = self._review_commands[request.request_id]
        path = self._review_root / (hashlib.sha256(request.request_id.encode()).hexdigest() + ".json")
        task = self._tasks[command["task_id"]]
        review_id, decision_name = command["payload"]["reviewId"], command["payload"]["decision"]
        submitted = False
        try:
            if decision_name != "reject" and not command.get("presentationMembership"):
                raise ServiceError("REVIEW_DISPLAY_BINDING_REQUIRED")
            if self._facade_task != command["task_id"] or self._snapshot.get("activeSessionId") != command["task_id"]:
                raise ServiceError("REVIEW_SESSION_MISMATCH")
            if command.get("queuedProjectionId") and command["queuedProjectionId"] != self._snapshot.get("reviewProjectionId"):
                raise ServiceError("REVIEW_PROJECTION_CHANGED")
            presentation = None
            if decision_name == "accept":
                presentation = self._load_review_presentation(command["presentationMembership"], task)
                validate_review_display(presentation, command["payload"].get("displayBinding"))
                self._assert_review_sources_current(command["presentationMembership"])
            fresh = self._facade.native_review_sample()
            with self._lock:
                fresh = self._preserve_review_sample_locked(task, fresh)
                rows = project_review_alignment(fresh, session_id=task["task_id"], projection_id="review-preflight-" + uuid4().hex)
                target = next((r for r in rows if r["reviewId"] == review_id), None)
                issued = command["target"]
                if (target is None or target["canReject"] is not True
                        or any(not _ra03_equal(target.get(k), issued.get(k)) for k in ("identity", "reviewId", "criterionId", "criterion",
                            "artifacts", "declaredWorkspaceSelectors", "workspaceSnapshotDigest", "expiresAt", "supersedesReviewId"))):
                    raise ServiceError("REVIEW_CURRENT_TARGET_UNAVAILABLE")
                command["state"] = "CLAIMED"
                self._atomic_json(path, command)
            if decision_name == "accept":
                def preserve_recapture(capture, sample):
                    with self._lock:
                        command["revalidationCaptureSourceRef"] = self._review_source_locked("OWNER_REVIEW_DECISION_CAPTURE", capture)
                        command["revalidationSampleSourceRef"] = self._review_source_locked("OWNER_REVIEW_DECISION_SAMPLE", sample)
                        self._atomic_json(path, command)
                def mark_submitted():
                    nonlocal submitted
                    # Source/candidate/session may not change while the Owner recaptures.
                    with self._lock:
                        if (self._snapshot.get("activeSessionId") != command["task_id"]
                                or self._snapshot.get("reviewProjectionId") != command["queuedProjectionId"]):
                            raise ServiceError("REVIEW_PROJECTION_CHANGED")
                        self._load_review_presentation(command["presentationMembership"], task)
                    submitted = True
                receipt = self._facade.native_decide_review(request_id=request.request_id,
                    presentation=presentation, display_binding=command["payload"]["displayBinding"],
                    on_capture=preserve_recapture, on_submit=mark_submitted)
            else:
                submitted = True
                receipt = self._facade.native_decide_output(request_id=request.request_id,
                    review_id=review_id, decision=decision_name)
            if (getattr(receipt, "review_id", None) != review_id
                    or getattr(receipt, "criterion_id", None) != command["target"]["criterionId"]):
                raise ServiceError("REVIEW_DECISION_BINDING_MISMATCH")
            trusted = next((r for r in fresh["reviews"] if r["review_id"] == review_id), {})
            received = receipt.model_dump(mode="json")
            if not _ra03_equal({k: v for k, v in received.items() if k != "state"}, {k: v for k, v in trusted.items() if k != "state"}):
                raise ServiceError("REVIEW_DECISION_BINDING_MISMATCH")
            with self._lock:
                history = self._record_review_decision_locked(task, request.request_id, decision_name, receipt)
                command.update(state="DECIDED", core_state=receipt.state, decisionSourceRef=history["sourceRef"])
                self._atomic_json(path, command)
        except Exception as exc:
            code = getattr(exc, "code", "UNKNOWN_DECISION_RESULT")
            no_effect_refusals = {"REVIEW_BINDING_STALE", "REVIEW_EXPIRED", "REVIEW_WORKSPACE_STALE",
                "REVIEW_SUPERSEDED", "ARTIFACT_INTEGRITY_FAILED", "ARTIFACT_UNREADABLE"}
            known_refusal = not submitted or isinstance(exc, CoreV05Refused) and code in no_effect_refusals
            with self._lock:
                if known_refusal:
                    task.setdefault("review_histories", {}).setdefault(review_id, {}).update(resultUnknown=False)
                    self._write_start_locked(task)
                else:
                    self._record_review_unknown_locked(task, request.request_id, review_id, decision_name, code)
                command.update(state="REFUSED" if known_refusal else "UNKNOWN", code=code)
                self._atomic_json(path, command)
                self._rows.append(dict(eventId="review-command-" + uuid4().hex,
                    kind="OUTPUT_REVIEW_REFUSED" if known_refusal else "OUTPUT_REVIEW_UNKNOWN",
                    summary=code, source="core" if isinstance(exc, CoreV05Refused) else "runtime", timestamp=None))
        # Even a recorded decision is not an acceptance verdict. Read current list
        # and independent acceptance, preserving the receipt across read failures.
        sample = self._facade.native_review_sample()
        with self._lock:
            if self._snapshot.get("activeSessionId") != task["task_id"] or self._facade_task != task["task_id"]:
                return
            sample = self._preserve_review_sample_locked(task, sample)
            self._project_review_batch_locked(task, sample)
            self._snapshot["revision"] = str(int(self._snapshot["revision"]) + 1)
            self._update_timeline_locked()
            self._persist_projection_locked()

    def close(self):
        model = None
        with self._lock:
            if not self._closed:
                self._closed=True
                self._staged_images.clear()
                self._task_images.clear()
                session = getattr(self._facade, "_session", None)
                model = getattr(session, "model", None)
                self._jobs.put(("close",None))
        # Wake an active provider read before waiting for the owner. Only the
        # owner can settle the interrupted attempt and prove actual disposal.
        cancel = getattr(model, "cancel", None)
        if callable(cancel):
            cancel()
        if threading.get_ident()==self._worker.ident:
            if not self._close_done.is_set():self._close_on_owner()
        elif not self._close_done.wait(self._close_wait_seconds()):
            self._close_error="SHUTDOWN_OUTCOME_UNKNOWN"
        if self._close_error or not self._close_done.is_set():
            raise ServiceError("SHUTDOWN_OUTCOME_UNKNOWN")
        for journal in self._activity_journals.values():
            try:
                journal.close()
            except Exception:
                pass  # Display failure cannot turn confirmed execution shutdown into UNKNOWN.

    def _close_wait_seconds(self):
        return min(60,max(10,self.config.model_request_bounds.wall_seconds+5))

    def _close_on_owner(self):
        """Only the existing owner disposes Session/Core and its owned trees."""
        try:
            facade=self._facade
            if facade is not None:
                session=getattr(facade,"_session",None)
                self._closing_session=session
                try:self._closing_owned_refs=self._capture_owned_close_refs(session)
                except Exception:
                    self._close_error="SHUTDOWN_OUTCOME_UNKNOWN"
                    self._closing_owned_refs=(("unknown",session,None),)
                code=facade.stop()
                if code not in (0,None) or session is not None and (
                    not session.closed or getattr(session,"has_native_live_jobs",False)) or not self._owned_close_proven():
                    raise ServiceError("SHUTDOWN_OUTCOME_UNKNOWN")
            self._closing_session=None
            self._closing_owned_refs=()
        except BaseException:
            self._close_error="SHUTDOWN_OUTCOME_UNKNOWN"
        finally:
            self._close_done.set()

    def _capture_owned_close_refs(self,session):
        """Finite named registries only; never create a registry or look up a PID."""
        if session is None:return ()
        from ..runtime.native_jobs import NativeJobRegistry
        from ..runtime.tool_adapters import _OwnedProcessTree,_SHARED_JOB_REGISTRY
        from ..runtime.jobs import JobRegistry
        from ..runtime.extension_wiring import ExtensionToolFamily
        from ..runtime.extension_adapter import ExtensionToolAdapter
        from ..runtime.extension_processes import McpProcess
        from ..runtime.extension_http import HttpMcpSession
        from ..runtime.budgeted_hooks import AdvisoryHookProcessAdapter, BudgetedHookProcessAdapter
        from ..runtime.native_commands import NativeCommandAdapter
        from ..runtime.native_mcp import NativeMcpAdapter,OwnedMcpStdio,ExactMcpHttp
        refs=[];seen=set()
        def add(kind,obj,process=None):
            key=(kind,id(obj))
            if key in seen:return
            if len(refs)>=128:raise ServiceError("SHUTDOWN_OUTCOME_UNKNOWN")
            seen.add(key);refs.append((kind,obj,process))
        def tree_ref(tree):
            if isinstance(tree,_OwnedProcessTree):add("owned_tree",tree,tree._process)
            else:add("unknown",tree)
        peer=getattr(getattr(session,"core",None),"_proc",None)
        if peer is not None:add("core_peer",peer)
        native=getattr(session,"native_jobs",None)
        if native is not None:
            if not isinstance(native,NativeJobRegistry):add("unknown",native)
            else:
                with native.lock:jobs=tuple(native.jobs.values())
                if len(jobs)>128:raise ServiceError("SHUTDOWN_OUTCOME_UNKNOWN")
                for job in jobs:tree_ref(job.tree)
        workspace=getattr(session,"workspace",None)
        legacy=_SHARED_JOB_REGISTRY.get(str(Path(workspace).resolve())) if workspace is not None else None
        if legacy is not None:
            if not isinstance(legacy,JobRegistry):add("unknown",legacy)
            else:
                with legacy._lock:jobs=tuple(legacy._jobs.values())
                if len(jobs)>128:raise ServiceError("SHUTDOWN_OUTCOME_UNKNOWN")
                for job in jobs:
                    # Legacy shutdown pops the registry and loses JobObject errors.
                    # Preserve both original refs; a parent exit is not tree proof.
                    add("unproven_tree",job.process,job.job_object)
        family=getattr(session,"extension_tools",None)
        if family is not None:
            if not isinstance(family,ExtensionToolFamily):add("unknown",family)
            else:
                adapters=tuple(family.adapters.values())+tuple(family.internal_hook_adapters.values())+tuple(family.internal_mcp_adapters.values())
                if len(adapters)>128:raise ServiceError("SHUTDOWN_OUTCOME_UNKNOWN")
                for adapter in adapters:
                    if isinstance(adapter,NativeMcpAdapter):
                        add('local_closed',adapter)
                        producer=adapter.producer
                        if producer is not None:
                            add('local_closed',producer)
                            transport=producer.transport
                            if isinstance(transport,OwnedMcpStdio):tree_ref(transport.tree)
                            elif isinstance(transport,ExactMcpHttp):add('local_closed',transport)
                            elif transport is not None:add('unknown',transport)
                    elif isinstance(adapter, AdvisoryHookProcessAdapter):
                        add("local_closed", adapter)
                        if adapter.last_capture is not None and not adapter.last_capture.reclaimed:
                            add("unknown", adapter.last_capture)
                    elif isinstance(adapter,BudgetedHookProcessAdapter):
                        add("local_closed",adapter)
                        command=adapter.command
                        if not isinstance(command,NativeCommandAdapter):add("unknown",command);continue
                        with command._lock:tree=command._tree;capture=command.last_capture
                        if tree is not None:tree_ref(tree)
                        elif capture is not None and capture.reclaimed is not True:add("unknown",capture)
                    elif isinstance(adapter,ExtensionToolAdapter):
                        add("local_closed",adapter)
                        transport=adapter.session
                        if transport is None and adapter.process is None:continue
                        if isinstance(transport,McpProcess):
                            if transport.process is not None:add("unproven_tree",transport.process)
                        elif isinstance(transport,HttpMcpSession):add("local_closed",transport)
                        else:add("unknown",transport or adapter.process)
                    else:add("unknown",adapter)
        return tuple(refs)

    def _owned_close_proven(self):
        for kind,obj,process in self._closing_owned_refs:
            if kind=="owned_tree":
                if obj.reclaimed_known is not True or process is not None and process.poll() is None:return False
            elif kind=="core_peer":
                if obj.poll()!=0:return False
            elif kind=="local_closed":
                if obj.closed is not True:return False
            else:return False
        return True



