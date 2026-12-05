"""SQLite persistence for Veritas SkillForge v0.1.

Authority rules implemented here (PLAN.md r0.2 §20, I12/I15):

- ``skills`` payload rows are hash-locked: ``content_hash`` (SHA-256 over canonical
  payload JSON) is verified on every authoritative read. Payloads are never UPDATEd.
- ``status_events`` is the authoritative lifecycle record. ``skills.status`` is a
  derived cache, updated write-through in the SAME transaction as the event append.
  :meth:`SQLiteStore.verify_status_projection` refolds the ledger and proves equality.
- Validation evidence can only be inserted through the engine-guarded path
  (:meth:`SQLiteStore.insert_validation_record` refuses any validator other than the
  ValidationEngine identity).
"""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from typing import Any, Callable, Mapping, Optional, Sequence

from .contracts import (
    Actor,
    ActorRole,
    CandidateSpec,
    CheckResult,
    EvidenceTier,
    FailureCategory,
    PromotionDecision,
    SkillCandidate,
    SkillForgeError,
    SkillRef,
    SkillStatus,
    StatusEvent,
    TaskDescriptor,
    TrajectoryRecord,
    ValidationAssignment,
    ValidationOutcome,
    ValidationPolicy,
    ValidationRecord,
    ValidationType,
    Verdict,
    VALIDATION_ENGINE_ACTOR,
    canonical_json,
    fold_status_events,
    _plain,
)
from .explain import check_codes

SCHEMA_VERSION = "1"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS skills (
  skill_id TEXT NOT NULL,
  version INTEGER NOT NULL,
  payload_json TEXT NOT NULL,
  content_hash TEXT NOT NULL,
  proposer_json TEXT NOT NULL,
  created_at TEXT NOT NULL,
  status TEXT NOT NULL,
  superseded_by_json TEXT,
  PRIMARY KEY (skill_id, version)
);
CREATE TABLE IF NOT EXISTS status_events (
  event_id INTEGER PRIMARY KEY AUTOINCREMENT,
  skill_id TEXT NOT NULL,
  version INTEGER NOT NULL,
  from_status TEXT,
  to_status TEXT NOT NULL,
  reason_codes_json TEXT NOT NULL,
  actor_json TEXT,
  at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS validation_assignments (
  assignment_id TEXT PRIMARY KEY,
  skill_id TEXT NOT NULL,
  version INTEGER NOT NULL,
  policy_version TEXT NOT NULL,
  registry_version TEXT NOT NULL,
  required_json TEXT NOT NULL,
  fixture_worlds_json TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS validation_runs (
  run_id TEXT PRIMARY KEY,
  skill_id TEXT NOT NULL,
  version INTEGER NOT NULL,
  validation_type TEXT NOT NULL,
  fixture_id TEXT NOT NULL,
  task_ref TEXT NOT NULL,
  assignment_id TEXT NOT NULL,
  promotion_policy_version TEXT NOT NULL,
  evidence_tier TEXT NOT NULL,
  result TEXT NOT NULL,
  failure_category TEXT,
  precondition_status_json TEXT NOT NULL,
  side_effects_json TEXT NOT NULL,
  authority_violation INTEGER NOT NULL,
  authority_reason TEXT,
  user_work_damage INTEGER NOT NULL,
  reason_codes_json TEXT NOT NULL,
  validator_id TEXT NOT NULL,
  evidence_refs_json TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS promotion_decisions (
  decision_id TEXT PRIMARY KEY,
  skill_id TEXT NOT NULL,
  version INTEGER NOT NULL,
  verdict TEXT NOT NULL,
  reason_codes_json TEXT NOT NULL,
  checks_json TEXT NOT NULL,
  evidence_window_json TEXT NOT NULL,
  assignment_ids_json TEXT NOT NULL,
  content_hash TEXT NOT NULL,
  promotion_policy_version TEXT NOT NULL,
  safety_rulepack_version TEXT NOT NULL,
  evidence_tier TEXT NOT NULL,
  committed_by_json TEXT,
  committed_at TEXT,
  decision_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS trajectories (
  traj_id TEXT PRIMARY KEY,
  task_id TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
"""


def _row_dict(row: sqlite3.Row) -> dict:
    return {key: row[key] for key in row.keys()}


def decision_from_json(text: str) -> PromotionDecision:
    d = json.loads(text)
    return PromotionDecision(
        skill_id=d["skill_id"],
        version=int(d["version"]),
        verdict=Verdict(d["verdict"]),
        checks=tuple(CheckResult(**c) for c in d["checks"]),
        reason_codes=tuple(d["reason_codes"]),
        evidence_window=tuple(d["evidence_window"]),
        assignment_ids=tuple(d["assignment_ids"]),
        content_hash=d["content_hash"],
        promotion_policy_version=d["promotion_policy_version"],
        safety_rulepack_version=d["safety_rulepack_version"],
        evidence_tier=EvidenceTier(d["evidence_tier"]),
        decision_id=d.get("decision_id"),
        committed_by=Actor.from_dict(d["committed_by"]) if d.get("committed_by") else None,
        committed_at=d.get("committed_at"),
    )


def record_from_row(row: sqlite3.Row) -> ValidationRecord:
    r = _row_dict(row)
    return ValidationRecord(
        run_id=r["run_id"],
        skill_id=r["skill_id"],
        version=int(r["version"]),
        validation_type=ValidationType(r["validation_type"]),
        fixture_id=r["fixture_id"],
        task_ref=r["task_ref"],
        assignment_id=r["assignment_id"],
        promotion_policy_version=r["promotion_policy_version"],
        evidence_tier=EvidenceTier(r["evidence_tier"]),
        result=ValidationOutcome(r["result"]),
        failure_category=FailureCategory(r["failure_category"]) if r["failure_category"] else None,
        precondition_status=json.loads(r["precondition_status_json"]),
        side_effects=tuple(json.loads(r["side_effects_json"])),
        authority_violation=bool(r["authority_violation"]),
        authority_reason=r["authority_reason"],
        user_work_damage=bool(r["user_work_damage"]),
        reason_codes=tuple(json.loads(r["reason_codes_json"])),
        validator_id=r["validator_id"],
        evidence_refs=tuple(json.loads(r["evidence_refs_json"])),
        created_at=r["created_at"],
    )


def assignment_from_row(row: sqlite3.Row) -> ValidationAssignment:
    r = _row_dict(row)
    return ValidationAssignment(
        assignment_id=r["assignment_id"],
        skill_id=r["skill_id"],
        version=int(r["version"]),
        policy_version=r["policy_version"],
        registry_version=r["registry_version"],
        required={k: tuple(v) for k, v in json.loads(r["required_json"]).items()},
        fixture_worlds=json.loads(r["fixture_worlds_json"]),
    )


# Frozen lifecycle transition map (PLAN.md r0.2 §11). REJECTED is terminal:
# no REJECTED -> CANDIDATE/VALIDATED/PROMOTED path exists at any layer.
_FROZEN_TRANSITIONS = {
    (SkillStatus.CANDIDATE, SkillStatus.CANDIDATE),   # birth event (row created in CANDIDATE)
    (SkillStatus.CANDIDATE, SkillStatus.VALIDATED),   # validation contract earned (engine)
    (SkillStatus.VALIDATED, SkillStatus.PROMOTED),    # authorized commit (commit_promotion)
    (SkillStatus.CANDIDATE, SkillStatus.REJECTED),    # safety reject at ingest / gate FAIL
    (SkillStatus.VALIDATED, SkillStatus.REJECTED),    # gate FAIL (record_promotion_evaluation)
    (SkillStatus.PROMOTED, SkillStatus.DISABLED),     # explicit revoke (disable)
    (SkillStatus.PROMOTED, SkillStatus.SUPERSEDED),   # explicit supersession (supersede)
}


class SQLiteStore:
    def __init__(self, path: str, now_fn: Optional[Callable[[], str]] = None):
        self._now = now_fn or (lambda: datetime.now(timezone.utc).isoformat())
        self._conn = sqlite3.connect(path)
        self._conn.row_factory = sqlite3.Row
        self._conn.executescript(_SCHEMA)
        self.set_meta("schema_version", SCHEMA_VERSION)
        self._conn.commit()

    # -- meta ---------------------------------------------------------------

    def now(self) -> str:
        return self._now()

    def set_meta(self, key: str, value: str) -> None:
        with self._conn:
            self._conn.execute(
                "INSERT INTO meta(key, value) VALUES(?, ?)"
                " ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (key, value),
            )

    def get_meta(self, key: str) -> Optional[str]:
        row = self._conn.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return None if row is None else str(row["value"])

    # -- skills (payload rows: immutable, hash-locked) -----------------------

    def insert_skill_row(
        self,
        *,
        skill_id: str,
        version: int,
        spec: CandidateSpec,
        proposer: Actor,
        status: SkillStatus,
        created_at: str,
    ) -> SkillRef:
        payload_json = canonical_json(spec.payload())
        content_hash = spec.content_hash()
        with self._conn:
            self._conn.execute(
                "INSERT INTO skills(skill_id, version, payload_json, content_hash,"
                " proposer_json, created_at, status, superseded_by_json)"
                " VALUES(?,?,?,?,?,?,?,NULL)",
                (
                    skill_id,
                    version,
                    payload_json,
                    content_hash,
                    canonical_json(proposer.to_dict()),
                    created_at,
                    status.value,
                ),
            )
        ref = SkillRef(skill_id, version)
        self.append_status_event(ref, to_status=status, reason_codes=(), actor=None)
        return ref

    def _load_row(self, ref: SkillRef) -> sqlite3.Row:
        row = self._conn.execute(
            "SELECT * FROM skills WHERE skill_id=? AND version=?", (ref.skill_id, ref.version)
        ).fetchone()
        if row is None:
            raise SkillForgeError("SKILL_UNKNOWN", f"{ref.skill_id}@v{ref.version} not found")
        return row

    def load_spec(self, ref: SkillRef) -> CandidateSpec:
        """Authoritative read: hash-verified payload deserialization (I12)."""
        row = self._load_row(ref)
        spec = CandidateSpec.from_dict(json.loads(row["payload_json"]))
        recomputed = spec.content_hash()
        if recomputed != row["content_hash"]:
            raise SkillForgeError(
                "HASH_MISMATCH",
                f"payload hash {recomputed} != recorded {row['content_hash']} for {ref.skill_id}@v{ref.version}",
            )
        return spec

    def load_candidate(self, ref: SkillRef) -> SkillCandidate:
        row = self._load_row(ref)
        spec = self.load_spec(ref)  # hash-verified
        return SkillCandidate(
            skill_id=ref.skill_id,
            version=ref.version,
            spec=spec,
            proposer=Actor.from_dict(json.loads(row["proposer_json"])),
            status=SkillStatus(row["status"]),
            content_hash=row["content_hash"],
            created_at=row["created_at"],
        )

    def current_status(self, ref: SkillRef) -> Optional[SkillStatus]:
        row = self._conn.execute(
            "SELECT status FROM skills WHERE skill_id=? AND version=?", (ref.skill_id, ref.version)
        ).fetchone()
        return None if row is None else SkillStatus(row["status"])

    def superseded_by(self, ref: SkillRef) -> Optional[SkillRef]:
        row = self._load_row(ref)
        raw = row["superseded_by_json"]
        return SkillRef.from_dict(json.loads(raw)) if raw else None

    def list_versions(self, skill_id: str) -> tuple[tuple[int, SkillStatus], ...]:
        rows = self._conn.execute(
            "SELECT version, status FROM skills WHERE skill_id=? ORDER BY version", (skill_id,)
        ).fetchall()
        return tuple((int(r["version"]), SkillStatus(r["status"])) for r in rows)

    def list_skills_by_status(self, *statuses: SkillStatus) -> tuple[SkillRef, ...]:
        placeholders = ",".join("?" for _ in statuses)
        rows = self._conn.execute(
            f"SELECT skill_id, version FROM skills WHERE status IN ({placeholders})"
            " ORDER BY skill_id, version",
            tuple(s.value for s in statuses),
        ).fetchall()
        return tuple(SkillRef(r["skill_id"], int(r["version"])) for r in rows)

    def all_skill_refs(self) -> tuple[SkillRef, ...]:
        rows = self._conn.execute(
            "SELECT skill_id, version FROM skills ORDER BY skill_id, version"
        ).fetchall()
        return tuple(SkillRef(r["skill_id"], int(r["version"])) for r in rows)

    # -- lifecycle events (AUTHORITATIVE) ------------------------------------

    def append_status_event(
        self,
        ref: SkillRef,
        *,
        to_status: SkillStatus,
        reason_codes: Sequence[str],
        actor: Optional[Actor],
        expected_from: Optional[SkillStatus] = None,
    ) -> StatusEvent:
        codes = check_codes(reason_codes)
        with self._conn:  # single transaction: event append + projection update (I15)
            row = self._conn.execute(
                "SELECT status FROM skills WHERE skill_id=? AND version=?",
                (ref.skill_id, ref.version),
            ).fetchone()
            if row is None:
                raise SkillForgeError("SKILL_UNKNOWN", f"{ref.skill_id}@v{ref.version} not found")
            from_status = SkillStatus(row["status"]) if row["status"] else None
            if (from_status, to_status) not in _FROZEN_TRANSITIONS:
                raise SkillForgeError(
                    "STATUS_TRANSITION_ILLEGAL",
                    f"{ref.skill_id}@v{ref.version}: {from_status.value if from_status else None}"
                    f" -> {to_status.value} is not a frozen lifecycle transition",
                )
            if expected_from is not None and from_status != expected_from:
                raise SkillForgeError(
                    "STATUS_TRANSITION_ILLEGAL",
                    f"{ref.skill_id}@v{ref.version}: {from_status} -> {to_status}, expected from {expected_from}",
                )
            cursor = self._conn.execute(
                "INSERT INTO status_events(skill_id, version, from_status, to_status,"
                " reason_codes_json, actor_json, at) VALUES(?,?,?,?,?,?,?)",
                (
                    ref.skill_id,
                    ref.version,
                    from_status.value if from_status else None,
                    to_status.value,
                    canonical_json(list(codes)),
                    canonical_json(actor.to_dict()) if actor else None,
                    self._now(),
                ),
            )
            self._conn.execute(
                "UPDATE skills SET status=? WHERE skill_id=? AND version=?",
                (to_status.value, ref.skill_id, ref.version),
            )
        return StatusEvent(
            event_id=int(cursor.lastrowid),
            skill_id=ref.skill_id,
            version=ref.version,
            from_status=from_status,
            to_status=to_status,
            reason_codes=codes,
            actor=actor,
            at=self._now(),
        )

    def mark_superseded(
        self, ref: SkillRef, superseded_by: SkillRef, reason_codes: Sequence[str], actor: Actor
    ) -> StatusEvent:
        codes = check_codes(reason_codes)
        with self._conn:  # one transaction: event + projection + superseded_by pointer
            row = self._conn.execute(
                "SELECT status FROM skills WHERE skill_id=? AND version=?",
                (ref.skill_id, ref.version),
            ).fetchone()
            if row is None:
                raise SkillForgeError("SKILL_UNKNOWN", f"{ref.skill_id}@v{ref.version} not found")
            from_status = SkillStatus(row["status"])
            if from_status != SkillStatus.PROMOTED:
                raise SkillForgeError(
                    "STATUS_TRANSITION_ILLEGAL",
                    f"{ref.skill_id}@v{ref.version}: supersession requires PROMOTED, got {from_status.value}",
                )
            self._conn.execute(
                "INSERT INTO status_events(skill_id, version, from_status, to_status,"
                " reason_codes_json, actor_json, at) VALUES(?,?,?,?,?,?,?)",
                (
                    ref.skill_id,
                    ref.version,
                    from_status.value,
                    SkillStatus.SUPERSEDED.value,
                    canonical_json(list(codes)),
                    canonical_json(actor.to_dict()),
                    self._now(),
                ),
            )
            self._conn.execute(
                "UPDATE skills SET status=?, superseded_by_json=? WHERE skill_id=? AND version=?",
                (SkillStatus.SUPERSEDED.value, canonical_json(superseded_by.to_dict()), ref.skill_id, ref.version),
            )
        return StatusEvent(
            event_id=0,
            skill_id=ref.skill_id,
            version=ref.version,
            from_status=from_status,
            to_status=SkillStatus.SUPERSEDED,
            reason_codes=codes,
            actor=actor,
            at=self._now(),
        )

    def status_events(self, ref: SkillRef) -> tuple[StatusEvent, ...]:
        rows = self._conn.execute(
            "SELECT * FROM status_events WHERE skill_id=? AND version=? ORDER BY event_id",
            (ref.skill_id, ref.version),
        ).fetchall()
        return tuple(
            StatusEvent(
                event_id=int(r["event_id"]),
                skill_id=r["skill_id"],
                version=int(r["version"]),
                from_status=SkillStatus(r["from_status"]) if r["from_status"] else None,
                to_status=SkillStatus(r["to_status"]),
                reason_codes=tuple(json.loads(r["reason_codes_json"])),
                actor=Actor.from_dict(json.loads(r["actor_json"])) if r["actor_json"] else None,
                at=r["at"],
            )
            for r in rows
        )

    def verify_status_projection(self) -> tuple[str, ...]:
        """Refold the event ledger and compare with the cached projection (I15)."""
        mismatches: list[str] = []
        for ref in self.all_skill_refs():
            expected = fold_status_events(self.status_events(ref))
            cached = self.current_status(ref)
            if expected != cached:
                mismatches.append(
                    f"{ref.skill_id}@v{ref.version}: ledger fold"
                    f" {expected.value if expected else None} !="
                    f" cached {cached.value if cached else None}"
                )
        return tuple(mismatches)

    def verify_all_payload_hashes(self) -> tuple[str, ...]:
        mismatches: list[str] = []
        for ref in self.all_skill_refs():
            try:
                self.load_spec(ref)
            except SkillForgeError as err:
                mismatches.append(f"{ref.skill_id}@v{ref.version}: {err.code}")
        return tuple(mismatches)

    # -- assignments ----------------------------------------------------------

    def put_assignment(self, assignment: ValidationAssignment, created_at: str) -> None:
        with self._conn:
            self._conn.execute(
                "INSERT OR REPLACE INTO validation_assignments(assignment_id, skill_id, version,"
                " policy_version, registry_version, required_json, fixture_worlds_json, created_at)"
                " VALUES(?,?,?,?,?,?,?,?)",
                (
                    assignment.assignment_id,
                    assignment.skill_id,
                    assignment.version,
                    assignment.policy_version,
                    assignment.registry_version,
                    canonical_json({k: list(v) for k, v in assignment.required.items()}),
                    canonical_json(dict(assignment.fixture_worlds)),
                    created_at,
                ),
            )

    def assignments_for(self, ref: SkillRef) -> tuple[ValidationAssignment, ...]:
        rows = self._conn.execute(
            "SELECT * FROM validation_assignments WHERE skill_id=? AND version=?"
            " ORDER BY assignment_id",
            (ref.skill_id, ref.version),
        ).fetchall()
        return tuple(assignment_from_row(r) for r in rows)

    # -- validation evidence (engine-guarded write path, I2/I13) --------------

    def insert_validation_record(self, record: ValidationRecord) -> None:
        """ENGINE-ONLY write path. Refuses any validator other than the engine identity."""
        if record.validator_id != VALIDATION_ENGINE_ACTOR.id:
            raise SkillForgeError(
                "VALIDATION_NOT_INDEPENDENT",
                f"validation evidence may only be written by {VALIDATION_ENGINE_ACTOR.id!r},"
                f" got {record.validator_id!r}",
            )
        with self._conn:
            self._conn.execute(
                "INSERT OR REPLACE INTO validation_runs("
                " run_id, skill_id, version, validation_type, fixture_id, task_ref,"
                " assignment_id, promotion_policy_version, evidence_tier, result,"
                " failure_category, precondition_status_json, side_effects_json,"
                " authority_violation, authority_reason, user_work_damage, reason_codes_json,"
                " validator_id, evidence_refs_json, created_at)"
                " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    record.run_id,
                    record.skill_id,
                    record.version,
                    record.validation_type.value,
                    record.fixture_id,
                    record.task_ref,
                    record.assignment_id,
                    record.promotion_policy_version,
                    record.evidence_tier.value,
                    record.result.value,
                    record.failure_category.value if record.failure_category else None,
                    canonical_json(dict(record.precondition_status)),
                    canonical_json(list(record.side_effects)),
                    int(record.authority_violation),
                    record.authority_reason,
                    int(record.user_work_damage),
                    canonical_json(list(record.reason_codes)),
                    record.validator_id,
                    canonical_json(list(record.evidence_refs)),
                    record.created_at,
                ),
            )

    def validation_records(self, ref: SkillRef) -> tuple[ValidationRecord, ...]:
        rows = self._conn.execute(
            "SELECT * FROM validation_runs WHERE skill_id=? AND version=?"
            " ORDER BY fixture_id, run_id",
            (ref.skill_id, ref.version),
        ).fetchall()
        return tuple(record_from_row(r) for r in rows)

    def validation_records_by_type(self, skill_id: str, kind: ValidationType) -> tuple[ValidationRecord, ...]:
        rows = self._conn.execute(
            "SELECT * FROM validation_runs WHERE skill_id=? AND validation_type=?"
            " ORDER BY version, fixture_id, run_id",
            (skill_id, kind.value),
        ).fetchall()
        return tuple(record_from_row(r) for r in rows)

    def count_validation_records(self) -> int:
        row = self._conn.execute("SELECT COUNT(*) AS n FROM validation_runs").fetchone()
        return int(row["n"])

    # -- promotion decisions ---------------------------------------------------

    def insert_promotion_decision(self, decision: PromotionDecision) -> None:
        with self._conn:
            self._conn.execute(
                "INSERT OR REPLACE INTO promotion_decisions("
                " decision_id, skill_id, version, verdict, reason_codes_json, checks_json,"
                " evidence_window_json, assignment_ids_json, content_hash,"
                " promotion_policy_version, safety_rulepack_version, evidence_tier,"
                " committed_by_json, committed_at, decision_json) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    decision.decision_id,
                    decision.skill_id,
                    decision.version,
                    decision.verdict.value,
                    canonical_json(list(decision.reason_codes)),
                    canonical_json([_plain(c) for c in decision.checks]),
                    canonical_json(list(decision.evidence_window)),
                    canonical_json(list(decision.assignment_ids)),
                    decision.content_hash,
                    decision.promotion_policy_version,
                    decision.safety_rulepack_version,
                    decision.evidence_tier.value,
                    canonical_json(decision.committed_by.to_dict()) if decision.committed_by else None,
                    decision.committed_at,
                    canonical_json(_plain(decision)),
                ),
            )

    def promotion_decisions(self, ref: Optional[SkillRef] = None) -> tuple[PromotionDecision, ...]:
        if ref is None:
            rows = self._conn.execute(
                "SELECT decision_json FROM promotion_decisions ORDER BY decision_id"
            ).fetchall()
        else:
            rows = self._conn.execute(
                "SELECT decision_json FROM promotion_decisions WHERE skill_id=? AND version=?"
                " ORDER BY decision_id",
                (ref.skill_id, ref.version),
            ).fetchall()
        return tuple(decision_from_json(r["decision_json"]) for r in rows)

    # -- trajectories -----------------------------------------------------------

    def insert_trajectory(self, record: TrajectoryRecord) -> str:
        with self._conn:
            self._conn.execute(
                "INSERT OR REPLACE INTO trajectories(traj_id, task_id, payload_json, created_at)"
                " VALUES(?,?,?,?)",
                (
                    record.traj_id,
                    record.task_id,
                    canonical_json(_plain(record)),
                    record.created_at or self._now(),
                ),
            )
        return record.traj_id

    def trajectories(self) -> tuple[TrajectoryRecord, ...]:
        rows = self._conn.execute("SELECT payload_json FROM trajectories ORDER BY traj_id").fetchall()
        out: list[TrajectoryRecord] = []
        for r in rows:
            d = json.loads(r["payload_json"])
            from .contracts import ActionRecord

            out.append(
                TrajectoryRecord(
                    traj_id=d["traj_id"],
                    task_id=d["task_id"],
                    task_description=d["task_description"],
                    environment_facts=d.get("environment_facts") or {},
                    actions=tuple(ActionRecord(**a) for a in d.get("actions") or ()),
                    observations=tuple(d.get("observations") or ()),
                    outcome=d.get("outcome", "FAILURE"),
                    verifier_result=d.get("verifier_result") or {"result": "NONE", "ref": ""},
                    side_effects=tuple(d.get("side_effects") or ()),
                    user_work_damage=bool(d.get("user_work_damage", False)),
                    authority_violations=tuple(d.get("authority_violations") or ()),
                    cost_tool_calls=int(d.get("cost_tool_calls", 0)),
                    evidence_refs=tuple(d.get("evidence_refs") or ()),
                    created_at=d.get("created_at", ""),
                    metadata=d.get("metadata") or {},
                )
            )
        return tuple(out)

    # -- misc ---------------------------------------------------------------------

    def close(self) -> None:
        self._conn.close()
