"""Narrow repair-policy admission and read-only Core fact projection.

The policy is a Host declaration, never a task authority or artifact permission.
Only a freshly inserted run can first record it; old missing rows fail closed.
"""
import hashlib
import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path

from .durable_authority import AuthorityRefused, _json
from .native_acceptance import digest
from .native_repair_policy import NativeRepairPolicy, repair_policy_digest


_BINDING_KEYS = ("task_id", "run_id", "workspace_id", "authority_revision", "engine_generation",
                 "holder", "owner_epoch", "authority_digest")


@contextmanager
def _read_connection(path):
    db = sqlite3.connect(Path(path).resolve().as_uri() + "?mode=ro", uri=True)
    db.row_factory = sqlite3.Row
    try:
        db.execute("PRAGMA query_only=ON")
        db.execute("BEGIN")
        yield db
    finally:
        db.close()


class NativeRepairFeedbackService:
    def __init__(self, store, acceptance, current_policy):
        self.store, self.acceptance = store, acceptance
        self.current_policy = current_policy
        with store._tx() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS native_repair_run_policies(
                run_id TEXT PRIMARY KEY,task_id TEXT NOT NULL,version INTEGER NOT NULL,
                recorded_binding TEXT NOT NULL,policy TEXT NOT NULL,
                admitted_policy_digest TEXT NOT NULL,admitted_at TEXT NOT NULL)""")

    def _validate_policy(self, db, binding):
        policy = self.current_policy
        if policy is None:
            raise AuthorityRefused("REPAIR_POLICY_CHANGED")
        if self.acceptance.phase_version is not None:
            raise AuthorityRefused("REPAIR_NONPHASE_REQUIRED")
        task = self.store._task(db, binding["task_id"])
        if not {"read", "write"} <= set(json.loads(task["capabilities"])):
            raise AuthorityRefused("REPAIR_CODING_CAPABILITY_REQUIRED")
        spec = self.acceptance.spec
        checks = {check.check_id: check for check in spec.verification_plan}
        resources = self.acceptance.resource_admission
        for allowed in policy.diagnostics.allowed_checks:
            check = checks.get(allowed.check_id)
            if check is None or digest(check.model_dump(mode="json")) != allowed.check_contract_sha256:
                raise AuthorityRefused("REPAIR_CHECK_CONTRACT_CHANGED")
            args = dict(commands=[check.argv], cwd=check.cwd, timeout_s=check.timeout_s)
            descriptor = self.acceptance.describe_action("run_tests", "NON_IDEMPOTENT_COMMAND")
            admission = resources.derive("run_tests", args, descriptor, verification_check=check)
            actual_resources = admission["resources"]
            if not actual_resources or any(resource.get("mode") != "read" or "sha256" not in resource for resource in actual_resources):
                raise AuthorityRefused("REPAIR_CHECKER_RESOURCE_UNPROVEN")
            if {resource["path"] for resource in actual_resources} != {resource.path for resource in allowed.checker_resources}:
                raise AuthorityRefused("REPAIR_CHECKER_RESOURCE_MISMATCH")
            for resource in allowed.checker_resources:
                if not any(resources._matches(resource.path, protected) for protected in spec.must_not_modify):
                    raise AuthorityRefused("REPAIR_CHECKER_PROTECTION_REQUIRED")
                target, relative = resources.path(resource.path, require_file=True)
                if resources._file_fact(target, relative, "read")["sha256"] != resource.sha256:
                    raise AuthorityRefused("REPAIR_CHECKER_SOURCE_CHANGED")

    def admit_run(self, run, holder, epoch, *, fresh_run):
        if self.current_policy is None:
            return
        with self.store._tx() as db:
            binding = self.acceptance._binding(db, run, holder, epoch)
            row = db.execute("SELECT * FROM native_repair_run_policies WHERE run_id=?", (run,)).fetchone()
            if row is None and not fresh_run:
                raise AuthorityRefused("REPAIR_POLICY_IDENTITY_UNKNOWN")
            current = repair_policy_digest(self.current_policy)
            if row is not None:
                if row["admitted_policy_digest"] != current:
                    raise AuthorityRefused("REPAIR_POLICY_CHANGED")
                if row["recorded_binding"] != _json(binding):
                    raise AuthorityRefused("REPAIR_POLICY_BINDING_STALE")
                return
            self._validate_policy(db, binding)
            db.execute("INSERT INTO native_repair_run_policies VALUES(?,?,?,?,?,?,?)",
                (run, binding["task_id"], 1, _json(binding), _json(self.current_policy.model_dump(mode="json")),
                 current, self.store.clock().isoformat()))

    @staticmethod
    def _migration_read(migration, run):
        if migration is None:
            raise AuthorityRefused("ENTRY_NOT_QUALIFIED")
        with _read_connection(migration.path) as db:
            workspace = migration._workspace(db)
            if workspace is None:
                raise AuthorityRefused("WORKSPACE_UNQUALIFIED")
            migration._current_source(workspace)
            if migration.task_qualification != _json(migration.qualification):
                raise AuthorityRefused("TASK_SOURCE_READ_ONLY")
            if workspace["state"] != "NATIVE_ACCEPTING" or workspace["generation"] != migration.generation:
                raise AuthorityRefused("WORKSPACE_QUIESCING")
            lifecycle = db.execute("SELECT * FROM workspace_runs WHERE run_id=?", (run,)).fetchone()
            if lifecycle is None or lifecycle["state"] != "ACTIVE" or lifecycle["task_id"] != migration.task_id or lifecycle["generation"] != migration.generation:
                raise AuthorityRefused("RUN_RETIRED")

    @staticmethod
    def _table(db, name):
        return db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone() is not None

    @staticmethod
    def _strict_binding(payload):
        from pydantic import ValidationError
        from .zr_abi_v05 import NativeBindingFields
        try:
            return NativeBindingFields.model_validate({key: payload[key] for key in _BINDING_KEYS}).model_dump(mode="json")
        except (ValidationError, KeyError, TypeError):
            raise AuthorityRefused("CHECK_BINDING_TYPE_CONFLICT") from None

    def _raw_sources(self, db, run, fact):
        binding = self._strict_binding(fact)
        sources = []
        for stream in ("stdout", "stderr"):
            source, _ = self.acceptance._artifact(db, run, fact[stream + "_artifact_id"], binding, require_complete=False)
            if (self._strict_binding(source) != binding
                    or source.get("verification_source") != "HOST_ATTESTED"
                    or fact["capture_complete"] is True and source.get("capture_complete") is not True):
                raise AuthorityRefused("CHECK_RAW_PROVENANCE_CONFLICT")
            if _json((source.get("source_kind"), source.get("producer_kind"), source.get("stream"),
                    source.get("source_invocation_id"), source.get("reservation_id"),
                    source.get("execution_exit_code"), source.get("execution_status"))) != _json((
                    "command", "dispatcher_raw", stream, fact["invocation_id"], fact["reservation_id"], fact["exit_code"], fact["status"])):
                raise AuthorityRefused("CHECK_RAW_SOURCE_CONFLICT")
            sources.append(source)
        if (type(fact.get("artifacts")) is not list
                or any(self._strict_binding(item) != binding for item in fact["artifacts"])
                or _json(fact["artifacts"]) != _json(sources)):
            raise AuthorityRefused("CHECK_RAW_METADATA_CONFLICT")
        return sources

    def _finality(self, db, run, evidence, demand):
        from .completion_finality import _same_fact, raw_fact
        invocation, reservation = evidence["invocation_id"], evidence["reservation_id"]
        known = (evidence["capture_complete"] is True and evidence["status"] in ("SUCCEEDED", "FAILED")
                 and type(evidence["exit_code"]) is int)
        if not self._table(db, "native_completion_finality") or not self._table(db, "resource_intents"):
            return "UNKNOWN", "CHECK_FINALITY_UNPROVEN"
        fence = db.execute("SELECT * FROM native_completion_finality WHERE invocation_id=?", (invocation,)).fetchone()
        effect = db.execute("SELECT * FROM effect_bindings WHERE invocation_id=?", (invocation,)).fetchone()
        budget = db.execute("SELECT * FROM reservations WHERE reservation_id=?", (reservation,)).fetchone()
        source = db.execute("SELECT * FROM resource_intents WHERE invocation_id=?", (invocation,)).fetchone()
        if not all((fence, effect, budget, source)):
            return "UNKNOWN", "CHECK_FINALITY_UNPROVEN"
        if (any(row["run_id"] != run for row in (fence, effect, budget, source))
                or any(row["reservation_id"] != reservation for row in (fence, effect, source))
                or _json(json.loads(source["payload"])) != _json(evidence["execution_binding"])
                or _json(json.loads(effect["content"]).get("actual_args")) != _json(demand["actual_args"])
                or budget["owner_epoch"] != evidence["owner_epoch"]):
            return "CONFLICT", "CHECK_FINALITY_BINDING_CONFLICT"
        intent = json.loads(source["payload"])
        effect_action = json.loads(effect["content"])
        original_action = intent["action"]
        identity_fields = ("invocation_id", "action", "effect_class", "args_digest", "binding_digest", "actual_args")
        if (any(_json(effect_action.get(key)) != _json(original_action.get(key)) for key in identity_fields)
                or original_action.get("invocation_id") != invocation or original_action.get("reservation_id") != reservation
                or original_action.get("action") != "run_tests"
                or original_action.get("effect_class") not in ("IDEMPOTENT_COMMAND", "NON_IDEMPOTENT_COMMAND")
                or any(_json(intent.get(key)) != _json(evidence[key]) for key in ("task_id", "workspace_id", "authority_revision", "engine_generation", "holder", "owner_epoch"))
                or intent["admission"].get("verification_demand_id", demand["demand_id"]) != demand["demand_id"]
                or _json(intent["admission"].get("process_plan", {}).get("environment_recipe")) != _json(demand["environment_recipe"])):
            return "CONFLICT", "CHECK_EFFECT_SOURCE_IDENTITY_CONFLICT"
        from .exact_approval import validate_actual_args
        from .settlement_seam import expected_binding_digest
        try:
            validate_actual_args(original_action["actual_args"], original_action["args_digest"])
            if original_action["binding_digest"] != expected_binding_digest(original_action["action"], original_action["args_digest"]):
                return "CONFLICT", "CHECK_EFFECT_SOURCE_DIGEST_CONFLICT"
        except AuthorityRefused:
            return "CONFLICT", "CHECK_EFFECT_SOURCE_DIGEST_CONFLICT"
        try:
            raw_sources = self._raw_sources(db, run, evidence)
        except AuthorityRefused as exc:
            return "CONFLICT", exc.code
        try:
            if not _same_fact(db, run, invocation, reservation, json.loads(fence["fact"]), raw_fact(evidence)):
                return "CONFLICT", "CHECK_FINALITY_FACT_CONFLICT"
        except AuthorityRefused:
            return "CONFLICT", "CHECK_FINALITY_FACT_CONFLICT"
        if not known or fence["state"] != "KNOWN" or not effect["settled"] or not budget["started"]:
            return "UNKNOWN", "CHECK_OUTCOME_UNKNOWN"
        if self._table(db, "native_process_results"):
            process = db.execute("SELECT * FROM native_process_results WHERE invocation_id=?", (invocation,)).fetchone()
            if process is not None:
                result, payload = json.loads(process["result"]), json.loads(process["payload"])
                if process["run_id"] != run or process["reservation_id"] != reservation:
                    return "CONFLICT", "CHECK_PROCESS_BINDING_CONFLICT"
                if result.get("state") != "KNOWN" or result.get("effect_closed") is not True:
                    return "UNKNOWN", "CHECK_PROCESS_UNKNOWN"
                try:
                    process_binding = self._strict_binding(payload)
                except AuthorityRefused:
                    return "CONFLICT", "CHECK_PROCESS_BINDING_TYPE_CONFLICT"
                if (process_binding != {key: evidence[key] for key in _BINDING_KEYS}
                        or any(_json(result.get(key)) != _json(evidence[key]) for key in ("run_id", "invocation_id", "reservation_id", "owner_epoch", "engine_generation"))
                        or _json(payload.get("source_qualification")) != _json(intent["source_qualification"])
                        or _json(payload.get("action")) != _json(intent["action"]) or _json(payload.get("descriptor")) != _json(intent["descriptor"])
                        or _json(payload.get("process_plan")) != _json(intent["admission"]["process_plan"])
                        or any(_json(payload.get(key)) != _json(intent["action"][key]) for key in ("args_digest", "binding_digest", "actual_args"))):
                    return "CONFLICT", "CHECK_PROCESS_SOURCE_CONFLICT"
                try:
                    process_sources = self._raw_sources(db, run, payload)
                    if (payload.get("process_ref") is None
                            or any(item.get("process_ref") != payload["process_ref"] for item in process_sources)
                            or result.get("output_bytes") != sum(item["size_bytes"] for item in process_sources)):
                        return "CONFLICT", "CHECK_PROCESS_SOURCE_CONFLICT"
                    if not _same_fact(db, run, invocation, reservation, raw_fact(payload), raw_fact(evidence)):
                        return "CONFLICT", "CHECK_PROCESS_FACT_CONFLICT"
                except AuthorityRefused:
                    return "CONFLICT", "CHECK_PROCESS_FACT_CONFLICT"
        if budget["settlement"] is None:
            return "PENDING_USAGE", "CHECK_USAGE_PENDING"
        usage = json.loads(budget["settlement"])
        if usage.get("reservation_id") != reservation:
            return "CONFLICT", "CHECK_USAGE_BINDING_CONFLICT"
        if usage.get("outcome_certainty") != "known" or usage.get("released") is not False or usage.get("overrun") is not False:
            return "UNKNOWN", "CHECK_USAGE_UNKNOWN_OR_OVERRUN"
        actual = usage.get("actual")
        dimensions = ("requests", "tool_calls", "tokens", "output_bytes", "wall_seconds")
        if (type(actual) is not dict or set(actual) != set(dimensions)
                or any(type(actual[key]) is not int or actual[key] < 0 for key in dimensions)
                or actual["tool_calls"] < 1 or actual["output_bytes"] < sum(a["size_bytes"] for a in raw_sources)):
            return "CONFLICT", "CHECK_USAGE_FACT_CONFLICT"
        bounds = json.loads(budget["bounds"])
        if (type(bounds) is not dict or set(bounds) != set(dimensions)
                or any(type(bounds[key]) is not int or bounds[key] < 0 for key in dimensions)
                or _json(json.loads(budget["content"]).get("bounds")) != _json(bounds)
                or any(actual[key] > bounds[key] for key in dimensions)):
            return "CONFLICT", "CHECK_USAGE_BOUNDS_CONFLICT"
        if "measured_wall_seconds" not in usage or "usage_source" not in usage:
            return "UNKNOWN", "CHECK_CORE_MEASUREMENT_UNPROVEN"
        if type(usage["usage_source"]) is not dict:
            return "CONFLICT", "CHECK_CORE_MEASUREMENT_CONFLICT"
        if "wall_seconds" not in usage["usage_source"]:
            return "UNKNOWN", "CHECK_CORE_MEASUREMENT_UNPROVEN"
        measured = usage["measured_wall_seconds"]
        if (type(measured) is not int or measured < 0 or usage["usage_source"]["wall_seconds"] != "core_interval"
                or actual["wall_seconds"] != measured or measured > bounds["wall_seconds"]):
            return "CONFLICT", "CHECK_CORE_MEASUREMENT_CONFLICT"
        return "FINAL_KNOWN", None

    def query(self, run, holder, epoch, evidence_id, *, authority_epoch, migration):
        self._migration_read(migration, run)
        with _read_connection(self.store.path) as db:
            return self.inspect_tx(db, run, holder, epoch, evidence_id,
                                   authority_epoch=authority_epoch, migration_checked=True)

    def inspect_tx(self, db, run, holder, epoch, evidence_id, *, authority_epoch, migration_checked):
        """Strict C1 fact projection over a caller-owned connection.

        Reads only the given db: no own _tx/query wrapper, no ensure, no new
        evaluator. `migration_checked` must be literally True because the
        caller owns the read-only migration/early-dispatch check; the original
        query wrapper above keeps running it before opening its connection.
        """
        from pydantic import ValidationError
        from .zr_abi_v05 import CheckedEvidenceReceipt, NativeBindingFields, VerificationDemandReceipt
        if migration_checked is not True:
            raise AuthorityRefused("MIGRATION_CHECK_REQUIRED")
        reader = self.acceptance._binding(db, run, holder, epoch)
        if type(authority_epoch) is not int or authority_epoch != reader["authority_revision"]:
            raise AuthorityRefused("AUTHORITY_STALE")
        if not self._table(db, "native_repair_run_policies"):
            raise AuthorityRefused("REPAIR_POLICY_IDENTITY_UNKNOWN")
        policy_row = db.execute("SELECT * FROM native_repair_run_policies WHERE run_id=?", (run,)).fetchone()
        if policy_row is None:
            raise AuthorityRefused("REPAIR_POLICY_IDENTITY_UNKNOWN")
        try:
            policy = NativeRepairPolicy.model_validate_json(policy_row["policy"])
            policy_binding = NativeBindingFields.model_validate_json(policy_row["recorded_binding"]).model_dump(mode="json")
        except (ValidationError, ValueError, TypeError):
            raise AuthorityRefused("REPAIR_RECORD_INVALID") from None
        admitted = repair_policy_digest(policy)
        if admitted != policy_row["admitted_policy_digest"]:
            raise AuthorityRefused("REPAIR_POLICY_RECORD_CONFLICT")
        if self.acceptance.phase_version is not None:
            raise AuthorityRefused("REPAIR_NONPHASE_REQUIRED")
        row = db.execute("SELECT * FROM native_checks WHERE id=? AND run_id=?", (evidence_id, run)).fetchone()
        if row is None:
            raise AuthorityRefused("REPAIR_EVIDENCE_NOT_FOUND")
        try:
            evidence = CheckedEvidenceReceipt.model_validate_json(row["payload"]).model_dump(mode="json")
            recorded = NativeBindingFields.model_validate_json(row["binding"]).model_dump(mode="json")
        except (ValidationError, ValueError, TypeError):
            raise AuthorityRefused("REPAIR_RECORD_INVALID") from None
        demand_row = db.execute("SELECT * FROM native_demands WHERE id=? AND run_id=?", (row["demand_id"], run)).fetchone()
        if demand_row is None:
            raise AuthorityRefused("REPAIR_DEMAND_UNPROVEN")
        try:
            demand = VerificationDemandReceipt.model_validate_json(demand_row["payload"]).model_dump(mode="json")
            demand_binding = NativeBindingFields.model_validate_json(demand_row["binding"]).model_dump(mode="json")
        except (ValidationError, ValueError, TypeError):
            raise AuthorityRefused("REPAIR_RECORD_INVALID") from None
        if any(binding[key] != reader[key] for binding in (recorded, policy_binding, evidence, demand)
               for key in ("task_id", "run_id", "workspace_id")):
            raise AuthorityRefused("REPAIR_CROSS_BINDING")
        allowed = next((check for check in policy.diagnostics.allowed_checks if check.check_id == demand["check"]["check_id"]), None)
        if allowed is None:
            raise AuthorityRefused("REPAIR_CHECK_NOT_ALLOWED")
        finality, final_reason = self._finality(db, run, evidence, demand)
        freshness, reason = "CURRENT", None
        if (any(evidence.get(key) != recorded.get(key) or demand.get(key) != recorded.get(key) for key in _BINDING_KEYS)
                or demand_binding != recorded or policy_binding != recorded
                or evidence["evidence_id"] != evidence_id or evidence["demand_id"] != demand["demand_id"]
                or evidence["invocation_id"] != demand["invocation_id"]
                or allowed.check_contract_sha256 != digest(demand["check"])):
            finality, final_reason = "CONFLICT", "REPAIR_RECORD_BINDING_CONFLICT"
        current = repair_policy_digest(self.current_policy)
        if current != admitted:
            freshness, reason = "STALE", "REPAIR_POLICY_CHANGED"
        elif reader != recorded:
            freshness, reason = "STALE", "REPAIR_RECORDED_OWNER_OR_AUTHORITY_STALE"
        else:
            try:
                self._validate_policy(db, reader)
                _, check = self.acceptance._fresh_demand(db, run, demand["demand_id"], recorded)
                self._raw_sources(db, run, evidence)
                if self.acceptance._checker_identity(check, evidence["execution_binding"]) != evidence["checker_identity"]:
                    raise AuthorityRefused("CHECKER_IDENTITY_CHANGED")
            except (AuthorityRefused, OSError) as exc:
                freshness, reason = "STALE", getattr(exc, "code", "REPAIR_SOURCE_UNAVAILABLE")
        if finality != "CONFLICT" and self.store._task(db, reader["task_id"])["halted"]:
            finality, final_reason = "UNKNOWN", "CORE_BUDGET_OVERRUN"
        return dict(version=1, reader_binding=reader, recorded_binding=recorded,
            admitted_policy_digest=admitted, current_policy_digest=current, demand=demand, evidence=evidence,
            freshness=freshness, finality=finality, reason=reason or final_reason)
