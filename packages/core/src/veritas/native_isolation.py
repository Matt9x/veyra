"""G03.4 S3-a — Core-side admission for one isolated check execution.

**What this is.** A versioned Core operation (`host_admit_isolated_check`) that binds, before any
process starts: the current task and authority revision, the verification check identity, the
dedicated interpreter (path and content hash), the argv that will run, the staging cwd it will run
in, and the digest of the Host's isolation policy. Core answers with an admission id; the evidence
for that check must present it, and a missing, stale, replayed or mismatched admission never
becomes a start.

**What it is not.** It is not a sandbox claim and it does not make a Runtime trustworthy. Core
cannot observe the process; it records what the Host committed to, enforces that the later
evidence names that commitment, and refuses anything outside the declared policy. The Runtime's
sidecar switch cannot grant any of this: without `HostConfig.isolated_check` the operation refuses
and the old PROCESS-SCOPE-01 refusal stands.

**Versioning.** The policy is `version: 1`, validated exactly. An older Core has no such operation
(`UNKNOWN_HYPERCALL`); an older Runtime never calls it. Neither silently gains anything.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import uuid
from datetime import datetime, timedelta
from pathlib import Path

from .durable_authority import AuthorityRefused, RESOURCES, _expiry
from .resource_admission import CoreResourceAdmission, autonomy_paths


def _json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


_PYTEST_FLAGS = frozenset(("-q", "-v", "-vv", "-x", "-ra", "--disable-warnings"))
_CHECK_CONTROL_NAMES = frozenset(("conftest.py", ".pytest.ini", "pytest.ini", "pyproject.toml",
                                  "setup.cfg", "tox.ini", "sitecustomize.py", "usercustomize.py"))


def _appcontainer_api_available():
    if os.name != "nt":
        return False
    try:
        import ctypes
        userenv = ctypes.WinDLL("userenv")
        kernel = ctypes.WinDLL("kernel32")
        return all(hasattr(userenv, name) for name in ("CreateAppContainerProfile", "DeleteAppContainerProfile")) and all(
            hasattr(kernel, name) for name in ("CreateProcessW", "CreateJobObjectW", "UpdateProcThreadAttribute"))
    except OSError:
        return False


def _hash_file(path):
    CoreResourceAdmission._links(path)
    info = path.stat(follow_symlinks=False)
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise AuthorityRefused("ISOLATION_INPUT_FILE_REFUSED")
    with path.open("rb") as stream:
        opened = os.fstat(stream.fileno())
        if opened.st_size != info.st_size or opened.st_size > 256 * 1024 * 1024:
            raise AuthorityRefused("ISOLATION_INPUT_LIMIT")
        remaining=opened.st_size
        digest=hashlib.sha256()
        while remaining:
            chunk=stream.read(min(remaining,1024 * 1024))
            if not chunk:
                raise AuthorityRefused("ISOLATION_INPUT_CHANGED")
            digest.update(chunk)
            remaining-=len(chunk)
        if stream.read(1):
            raise AuthorityRefused("ISOLATION_INPUT_CHANGED")
        body_hash=digest.hexdigest()
        after = os.fstat(stream.fileno())
    CoreResourceAdmission._links(path)
    final = path.stat(follow_symlinks=False)
    def identity(value):
        return value.st_dev, value.st_ino, value.st_size, value.st_mtime_ns, value.st_nlink
    if not identity(info) == identity(opened) == identity(after) == identity(final):
        raise AuthorityRefused("ISOLATION_INPUT_CHANGED")
    return body_hash, info


def _bounded_files(root, *, max_files, max_bytes, exclude=()):
    """Walk a finite physical tree, with no implicit dereferencing of links."""
    CoreResourceAdmission._links(root)
    count = 0
    size = 0
    def refusal(error):
        raise error
    for directory, dirs, files in os.walk(root, onerror=refusal, followlinks=False):
        current = Path(directory)
        if current == root:
            dirs[:] = [name for name in dirs if name not in exclude]
        count += len(dirs) + len(files)
        if count > max_files or len(current.relative_to(root).parts) > 24:
            raise AuthorityRefused("ISOLATION_INPUT_LIMIT")
        for name in dirs:
            CoreResourceAdmission._links(current / name)
        for name in files:
            path = current / name
            if path.stat(follow_symlinks=False).st_size + size > max_bytes:
                raise AuthorityRefused("ISOLATION_INPUT_LIMIT")
            sha, info = _hash_file(path)
            size += info.st_size
            if size > max_bytes:
                raise AuthorityRefused("ISOLATION_INPUT_LIMIT")
            yield path, sha, info


def validate_autonomy_supply(policy, manifest, workspace):
    if not policy or not manifest or not _appcontainer_api_available():
        raise AuthorityRefused("AUTONOMY_G03_UNAVAILABLE")
    interpreter = Path(policy["interpreter_path"])
    staging = Path(policy["staging_root"])
    root = interpreter.parent
    if (interpreter.name.casefold() != "python.exe" or policy["writable_subdir"] != "results"
            or not (staging / "runs").is_dir() or root.is_relative_to(workspace)
            or workspace.is_relative_to(root) or staging.is_relative_to(workspace)
            or workspace.is_relative_to(staging) or staging.is_relative_to(root)
            or root.is_relative_to(staging)):
        raise AuthorityRefused("AUTONOMY_G03_LAYOUT_REFUSED")
    try:
        CoreResourceAdmission._links(staging / "runs")
        autonomy_paths(manifest)
        actual = {path.relative_to(root).as_posix(): sha for path, sha, _ in
                  _bounded_files(root, max_files=16384, max_bytes=256 * 1024 * 1024)}
    except (OSError, ValueError) as exc:
        raise AuthorityRefused("AUTONOMY_G03_SUPPLY_REFUSED") from exc
    if (actual != manifest or actual.get(interpreter.name) != policy["interpreter_sha256"]
            or not any(name.casefold().endswith("/pytest/__init__.py") for name in actual)):
        raise AuthorityRefused("AUTONOMY_G03_SUPPLY_CHANGED")
    return hashlib.sha256(_json(manifest).encode("utf-8")).hexdigest()


def validate_autonomous_check(check, recipe, resources, isolation):
    argv = list(check.argv)
    if (not argv or argv[0] != "pytest" or check.expected_exit != 0 or not check.applicable
            or check.environment_profile != "default" or not check.criterion_ids
            or not isolation or check.timeout_s > isolation["max_timeout_s"]):
        raise AuthorityRefused("AUTONOMY_CHECK_RECIPE_REFUSED")
    try:
        if check.cwd != ".":
            autonomy_paths((check.cwd,))
        operands = [part for part in argv[1:] if part not in _PYTEST_FLAGS]
        autonomy_paths(operands)
    except ValueError as exc:
        raise AuthorityRefused("AUTONOMY_CHECK_RECIPE_REFUSED") from exc
    if not operands:
        raise AuthorityRefused("AUTONOMY_CHECK_RECIPE_REFUSED")
    scoped = resources.root / check.cwd
    for operand in operands:
        target = scoped / operand
        relative = target.relative_to(resources.root).as_posix()
        if (operand.startswith("-") or not (target.is_dir() or target.is_file() and target.suffix == ".py")
                or not any(resources._matches(relative, path) for path in recipe["oracle_paths"])):
            raise AuthorityRefused("AUTONOMY_CHECK_RECIPE_REFUSED")
    for oracle in recipe["oracle_paths"]:
        if not any(resources._matches(oracle, path) for path in recipe["input_paths"]):
            raise AuthorityRefused("AUTONOMY_ORACLE_INPUT_REQUIRED")
    mapped = Path(resources._executable("pytest"))
    return {"path": str(mapped), "sha256": _hash_file(mapped)[0]}


def workspace_check_snapshot(resources, selectors, *, permit_missing=False):
    found = {}
    size = 0
    try:
        for name in selectors:
            target, relative = resources.path(name)
            if not target.exists() and permit_missing and resources.autonomy_write_allowed(relative):
                continue
            if target.is_dir():
                entries = _bounded_files(target, max_files=256, max_bytes=8 * 1024 * 1024)
            else:
                entries = ((target, *_hash_file(target)),)
            for path, sha, info in entries:
                child, label = resources.path(path.relative_to(resources.root).as_posix(),require_file=True)
                if child != path or label.split("/")[0].casefold() == "results":
                    raise AuthorityRefused("AUTONOMY_CHECK_INPUT_REFUSED")
                if label in found:
                    continue
                size += info.st_size
                if len(found) == 64 or size > 8 * 1024 * 1024:
                    raise AuthorityRefused("AUTONOMY_CHECK_INPUT_LIMIT")
                found[label] = dict(path=label,sha256=sha,size_bytes=info.st_size,mtime_ns=info.st_mtime_ns)
    except OSError as exc:
        raise AuthorityRefused("AUTONOMY_CHECK_INPUT_UNAVAILABLE") from exc
    if not found:
        raise AuthorityRefused("AUTONOMY_CHECK_INPUT_REQUIRED")
    return [found[label] for label in sorted(found)]


class NativeIsolationService:
    def __init__(self, store, acceptance, policy, *, autonomy=None, supply_manifest=None):
        self.store = store
        self.acceptance = acceptance
        self.policy = policy
        self.autonomy = autonomy
        self.supply_manifest = supply_manifest or {}
        with store._tx() as db:
            db.execute("CREATE TABLE IF NOT EXISTS native_isolation_admissions("
                       "admission_id TEXT PRIMARY KEY, run_id TEXT, demand_id TEXT, invocation_id TEXT,"
                       "payload TEXT, consumed INTEGER NOT NULL DEFAULT 0)")
            if autonomy is not None:
                db.execute("CREATE TABLE IF NOT EXISTS native_autonomy_launches("
                           "invocation_id TEXT PRIMARY KEY,run_id TEXT NOT NULL,reservation_id TEXT UNIQUE NOT NULL,"
                           "demand_id TEXT NOT NULL,authorized_at TEXT NOT NULL,admission_id TEXT,staged_digest TEXT,"
                           "execution_deadline TEXT,receipt_digest TEXT,completed_at TEXT)")

    # -- helpers -------------------------------------------------------------
    @property
    def enabled(self):
        return self.policy is not None

    def _policy_digest(self):
        return hashlib.sha256(_json(self.policy).encode("utf-8")).hexdigest()

    def _expected_argv(self, check):
        """The only argv Core will admit for this check: the declared check mapped to the
        dedicated interpreter. The mapping is Core's, not the Runtime's."""
        argv = list(check["argv"])
        program = Path(argv[0]).name.lower()
        for suffix in (".exe", ".cmd", ".bat", ".com"):
            if program.endswith(suffix):
                program = program[:-len(suffix)]
                break
        interpreter = self.policy["interpreter_path"]
        if program in ("python", "python3", "py"):
            return [interpreter, "-I", "-B", *argv[1:]]
        if program == "pytest":
            return [interpreter, "-I", "-B", "-m", "pytest", *argv[1:]]
        raise AuthorityRefused("ISOLATION_PROGRAM_UNSUPPORTED")

    def _interpreter_sha256(self):
        try:
            interpreter = Path(self.policy["interpreter_path"])
            if self.autonomy is not None:
                return _hash_file(interpreter)[0]
            return hashlib.sha256(interpreter.read_bytes()).hexdigest()
        except OSError as exc:
            raise AuthorityRefused("ISOLATION_INTERPRETER_UNREADABLE") from exc

    def check_snapshot(self, check):
        recipe = self.autonomy["check_input_paths"][check.check_id]
        resources = self.acceptance.resource_admission
        snapshot = workspace_check_snapshot(resources,recipe["input_paths"],permit_missing=True)
        oracle = workspace_check_snapshot(resources,recipe["oracle_paths"])
        if oracle != recipe["oracle_snapshot"]:
            raise AuthorityRefused("AUTONOMY_ORACLE_CHANGED")
        oracle_names = {entry["path"] for entry in oracle}
        for entry in snapshot:
            name = Path(entry["path"]).name.casefold()
            if (name in _CHECK_CONTROL_NAMES or name.endswith(".pth")) and entry["path"] not in oracle_names:
                raise AuthorityRefused("AUTONOMY_ORACLE_INPUT_REQUIRED")
        return snapshot

    def validate_registered_executable(self, check):
        expected = self.autonomy["check_input_paths"][check.check_id]["executable"]
        resources = self.acceptance.resource_admission
        executable = Path(resources._executable(check.argv[0]))
        try:
            sha256=_hash_file(executable)[0]
        except OSError as exc:
            raise AuthorityRefused("AUTONOMY_EXECUTABLE_CHANGED") from exc
        if expected != {"path": str(executable), "sha256": sha256}:
            raise AuthorityRefused("AUTONOMY_EXECUTABLE_CHANGED")

    def validate_current_supply(self):
        actual=validate_autonomy_supply(self.policy,self.supply_manifest,Path(self.acceptance.spec.repo_root).resolve())
        if actual!=self.autonomy["supply_manifest_digest"]:
            raise AuthorityRefused("AUTONOMY_G03_SUPPLY_CHANGED")

    def authorize(self, run, data, admission):
        with self.store._tx() as db:
            if db.execute("SELECT 1 FROM native_autonomy_launches WHERE invocation_id=?",
                          (data["invocation_id"],)).fetchone():
                raise AuthorityRefused("AUTONOMY_CHECK_ALREADY_AUTHORIZED")
            db.execute("INSERT INTO native_autonomy_launches"
                       "(invocation_id,run_id,reservation_id,demand_id,authorized_at) VALUES(?,?,?,?,?)",
                       (data["invocation_id"],run,data["reservation_id"],admission["verification_demand_id"],
                        self.store.clock().isoformat()))

    def requires_named(self, db, run, invocation):
        return self.autonomy is not None and db.execute(
            "SELECT 1 FROM native_autonomy_launches WHERE run_id=? AND invocation_id=?",(run,invocation)
        ).fetchone() is not None

    def check_usage(self, run, holder, epoch, reservation_id, data):
        """Certify prelaunch release or require named check evidence for known usage."""
        if self.autonomy is None or data["outcome_certainty"] != "known":
            return None
        with self.store._tx() as db:
            row = db.execute("SELECT * FROM native_autonomy_launches WHERE run_id=? AND reservation_id=?",
                             (run,reservation_id)).fetchone()
            if not row:
                return None
            budget = self.store._bound_reservation(db,reservation_id,run)
            if data["release"]:
                if row["admission_id"] is not None or budget["started"] or data["actual"] is not None:
                    raise AuthorityRefused("AUTONOMY_NO_DISPATCH_PROOF_REQUIRED")
                data = dict(data,actual=dict.fromkeys(RESOURCES,0))
                if budget["settlement"]:
                    return self.store._settle_transaction(db,reservation_id,run,holder,epoch,**data)
                db.execute("UPDATE effect_bindings SET settled=1 WHERE invocation_id=? AND run_id=?",
                           (row["invocation_id"],run))
                return self.store._settle_transaction(db,reservation_id,run,holder,epoch,**data)
            check = db.execute("SELECT payload FROM native_checks WHERE run_id=? AND demand_id=?",
                               (run,row["demand_id"])).fetchone()
            process = db.execute("SELECT result FROM native_process_results WHERE run_id=? AND invocation_id=?",
                                 (run,row["invocation_id"])).fetchone()
            if (not row["receipt_digest"] or not row["completed_at"] or not check or not process
                    or json.loads(process[0])["state"]!="KNOWN"):
                raise AuthorityRefused("AUTONOMY_CHECK_COMPLETION_REQUIRED")
            checked=json.loads(check[0])
            if (checked["invocation_id"],checked["reservation_id"],checked["isolation_admission_id"])!=(
                    row["invocation_id"],row["reservation_id"],row["admission_id"]) or not checked["capture_complete"]:
                raise AuthorityRefused("AUTONOMY_CHECK_COMPLETION_REQUIRED")
            if data["actual"] is not None:
                floor=json.loads(process[0])["output_bytes"]
                data=dict(data,actual=dict(data["actual"],output_bytes=max(data["actual"]["output_bytes"],floor)))
            return self.store._settle_transaction(db,reservation_id,run,holder,epoch,
                measured_from=datetime.fromisoformat(row["authorized_at"]),
                measured_until=datetime.fromisoformat(row["completed_at"]),**data)

    def _claim_launch(self, db, run, holder, epoch, data, demand, check, cwd, admission_id):
        row = db.execute("SELECT * FROM native_autonomy_launches WHERE invocation_id=? AND run_id=?",
                         (data["invocation_id"],run)).fetchone()
        if row is None or (row["demand_id"],row["reservation_id"])!=(data["demand_id"],data["reservation_id"]):
            raise AuthorityRefused("AUTONOMY_CHECK_AUTHORIZATION_REQUIRED")
        if row["admission_id"] is not None:
            raise AuthorityRefused("ISOLATION_LAUNCH_ALREADY_CLAIMED")
        intent = db.execute("SELECT payload FROM resource_intents WHERE invocation_id=? AND run_id=?",
                            (data["invocation_id"],run)).fetchone()
        if not intent or not json.loads(intent[0])["admission"].get("isolation_required"):
            raise AuthorityRefused("AUTONOMY_CHECK_AUTHORIZATION_REQUIRED")
        budget = self.store._bound_reservation(db,data["reservation_id"],run)
        wall = json.loads(budget["bounds"])["wall_seconds"]
        started = datetime.fromisoformat(row["authorized_at"])
        owner = self.store._owner(db,self.acceptance.spec.task_id,holder,epoch)
        deadline = min(_expiry(budget["expires_at"]),_expiry(owner["expires_at"]),started + timedelta(seconds=wall))
        if check.timeout_s>wall or self.store.clock()>=deadline:
            raise AuthorityRefused("AUTONOMY_CHECK_BUDGET_EXPIRED")
        self.validate_registered_executable(check)
        self.validate_current_supply()
        runs = Path(self.policy["staging_root"]).resolve() / "runs"
        CoreResourceAdmission._links(Path(data["execution_cwd"]))
        if not cwd.is_relative_to(runs):
            raise AuthorityRefused("ISOLATION_STAGING_OUTSIDE_ROOT")
        parts = cwd.relative_to(runs).parts
        if (not parts or not re.fullmatch(r"g03-staging-[a-f0-9]{10}",parts[0])
                or Path(*parts[1:]).as_posix()!=check.cwd):
            raise AuthorityRefused("ISOLATION_STAGING_INVALID")
        staged = runs / parts[0]
        CoreResourceAdmission._links(staged / "results")
        try:
            actual = {path.relative_to(staged).as_posix():(sha,info.st_size) for path,sha,info in
                      _bounded_files(staged,max_files=256,max_bytes=8 * 1024 * 1024,exclude=("results",))}
        except OSError as exc:
            raise AuthorityRefused("ISOLATION_STAGING_INVALID") from exc
        expected = {entry["path"]:(entry["sha256"],entry["size_bytes"]) for entry in demand["snapshot"]}
        if expected != actual:
            raise AuthorityRefused("ISOLATION_STAGING_INPUT_CHANGED")
        now=self.store.clock()
        if now>=deadline or now>=_expiry(demand["expires_at"]):
            raise AuthorityRefused("AUTONOMY_CHECK_BUDGET_EXPIRED")
        deadline=min(deadline,now+timedelta(seconds=check.timeout_s))
        self.store._start_effect_tx(db,data["invocation_id"],run,holder,epoch)
        db.execute("UPDATE native_autonomy_launches SET admission_id=?,staged_digest=?,execution_deadline=?"
                   " WHERE invocation_id=?",(admission_id,hashlib.sha256(_json(actual).encode()).hexdigest(),
                                               deadline.isoformat(),data["invocation_id"]))
        return deadline

    def completion_receipt(self, db, run, admission, data):
        row = db.execute("SELECT * FROM native_autonomy_launches WHERE admission_id=? AND run_id=?",
                         (admission["admission_id"],run)).fetchone()
        if not row:
            raise AuthorityRefused("ISOLATION_LAUNCH_CLAIM_REQUIRED")
        root = self.acceptance.root
        path = root / "isolation-private" / (admission["admission_id"] + ".json")
        try:
            CoreResourceAdmission._links(path)
            info = path.stat(follow_symlinks=False)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > 16384:
                raise ValueError
            with path.open("rb") as stream:
                opened = os.fstat(stream.fileno())
                body = stream.read(16385)
            final = path.stat(follow_symlinks=False)
            def identity(value):
                return value.st_dev, value.st_ino, value.st_size, value.st_mtime_ns, value.st_nlink
            if len(body) != info.st_size or not identity(info)==identity(opened)==identity(final):
                raise ValueError
            from .native_acceptance import strict_pairs
            payload = json.loads(body.decode("utf-8"),object_pairs_hook=strict_pairs)
            timestamp = payload["completed_at"]
            if type(timestamp) is not str or not timestamp.endswith("Z"):
                raise ValueError
            completed = datetime.fromisoformat(timestamp)
        except (OSError,ValueError,TypeError,KeyError,UnicodeError,AuthorityRefused) as exc:
            raise AuthorityRefused("ISOLATION_COMPLETION_RECEIPT_REQUIRED") from exc
        expected = dict(admission_id=admission["admission_id"],pid=data["process_ref"]["owned_pid"],
                        appcontainer=True,ownership_mechanism="windows_job",reclaimed=data["reclaimed"],
                        survivors=payload.get("survivors"),exit_code=data["exit_code"],
                        execution_argv=admission["execution_argv"],execution_cwd=admission["execution_cwd"],
                        policy_digest=admission["policy_digest"],completed_at=payload["completed_at"])
        if (_json(payload)!=_json(expected) or type(payload["survivors"]) is not int
                or payload["survivors"]<0 or data["reclaimed"] and payload["survivors"]!=0
                or data["process_ref"]["ownership_mechanism"]!="windows_job"
                or completed+timedelta(seconds=1)<datetime.fromisoformat(row["authorized_at"])
                or completed>self.store.clock()+timedelta(seconds=2)):
            raise AuthorityRefused("ISOLATION_COMPLETION_RECEIPT_MISMATCH")
        if data["status"]!="OUTCOME_UNKNOWN" and completed>datetime.fromisoformat(row["execution_deadline"]):
            raise AuthorityRefused("ISOLATION_COMPLETION_DEADLINE_EXCEEDED")
        value = hashlib.sha256(body).hexdigest()
        if row["receipt_digest"] is not None and row["receipt_digest"]!=value:
            raise AuthorityRefused("ISOLATION_COMPLETION_RECEIPT_MISMATCH")
        return value,completed.isoformat()

    # -- admission -----------------------------------------------------------
    def admit(self, run, holder, epoch, data):
        if not self.enabled:
            # The Host did not declare a policy. This is the same answer as an unknown operation:
            # no policy, no isolated check, and the Runtime's old refusal is what applies.
            raise AuthorityRefused("ISOLATION_POLICY_NOT_CONFIGURED")
        acceptance = self.acceptance
        with self.store._tx() as db:
            binding = acceptance._binding(db, run, holder, epoch)
            demand, check = acceptance._fresh_demand(db, run, data["demand_id"], binding)
            if check.check_id != data["check_id"]:
                raise AuthorityRefused("ISOLATION_CHECK_MISMATCH")
            if demand["invocation_id"] != data["invocation_id"]:
                raise AuthorityRefused("ISOLATION_INVOCATION_MISMATCH")
            if db.execute("SELECT 1 FROM native_checks WHERE demand_id=?", (data["demand_id"],)).fetchone():
                raise AuthorityRefused("DEMAND_ALREADY_EXECUTED")
            if data["policy_digest"] != self._policy_digest():
                raise AuthorityRefused("ISOLATION_POLICY_MISMATCH")
            if os.path.normcase(str(Path(data["interpreter_path"]))) != os.path.normcase(
                    str(Path(self.policy["interpreter_path"]))):
                raise AuthorityRefused("ISOLATION_INTERPRETER_MISMATCH")
            if data["interpreter_sha256"] != self._interpreter_sha256():
                raise AuthorityRefused("ISOLATION_INTERPRETER_CHANGED")
            expected_argv = self._expected_argv(demand["check"])
            if list(data["execution_argv"]) != expected_argv:
                raise AuthorityRefused("ISOLATION_ARGV_MISMATCH")
            staging_root = Path(self.policy["staging_root"])
            cwd = Path(data["execution_cwd"])
            try:
                resolved_root = staging_root.resolve(strict=True)
                resolved_cwd = cwd.resolve(strict=True)
            except OSError as exc:
                raise AuthorityRefused("ISOLATION_STAGING_MISSING") from exc
            if not resolved_cwd.is_dir():
                raise AuthorityRefused("ISOLATION_STAGING_INVALID")
            if resolved_root not in resolved_cwd.parents and resolved_cwd != resolved_root:
                raise AuthorityRefused("ISOLATION_STAGING_OUTSIDE_ROOT")
            workspace = Path(acceptance.spec.repo_root).resolve()
            if resolved_cwd == workspace or workspace in resolved_cwd.parents:
                raise AuthorityRefused("ISOLATION_STAGING_INSIDE_WORKSPACE")
            # The staging root is host-owned; its exact shape is not Core's to create, but the
            # cwd must be one level below it (the per-run copy), never the root itself.
            if resolved_cwd == resolved_root:
                raise AuthorityRefused("ISOLATION_STAGING_ROOT_DIRECT")
            admission_id = "isolation-" + uuid.uuid4().hex
            deadline = None
            if self.autonomy is not None:
                deadline = self._claim_launch(db,run,holder,epoch,data,demand,check,resolved_cwd,admission_id)
            expires_at = min((demand["expires_at"],
                              (self.store.clock() + timedelta(seconds=self.policy["max_timeout_s"]))
                              .strftime("%Y-%m-%dT%H:%M:%SZ")))
            if deadline is not None:
                expires_at = deadline.strftime("%Y-%m-%dT%H:%M:%SZ")
            result = dict(
                admission_id=admission_id,
                demand_id=data["demand_id"],
                invocation_id=data["invocation_id"],
                reservation_id=data["reservation_id"],
                check_id=check.check_id,
                interpreter_path=self.policy["interpreter_path"],
                interpreter_sha256=data["interpreter_sha256"],
                execution_argv=list(data["execution_argv"]),
                execution_cwd=str(resolved_cwd),
                policy_digest=data["policy_digest"],
                expires_at=expires_at,
                task_id=binding["task_id"], run_id=run, workspace_id=binding["workspace_id"],
                authority_revision=binding["authority_revision"],
                engine_generation=binding["engine_generation"],
                holder=binding["holder"], owner_epoch=binding["owner_epoch"],
                authority_digest=binding["authority_digest"],
            )
            db.execute("INSERT INTO native_isolation_admissions VALUES(?,?,?,?,?,0)",
                       (admission_id, run, data["demand_id"], data["invocation_id"], _json(result)))
            return result

    def consume(self, db, run, admission_id, demand_id, invocation_id, reservation_id):
        """Called by the evidence path. One admission, one check; replay is refused."""
        row = db.execute("SELECT * FROM native_isolation_admissions WHERE admission_id=? AND run_id=?",
                         (admission_id, run)).fetchone()
        if not row:
            raise AuthorityRefused("ISOLATION_ADMISSION_REQUIRED")
        if row["consumed"]:
            raise AuthorityRefused("ISOLATION_ADMISSION_ALREADY_USED")
        payload = json.loads(row["payload"])
        if (payload["demand_id"], payload["invocation_id"], payload["reservation_id"]) != (
                demand_id, invocation_id, reservation_id):
            raise AuthorityRefused("ISOLATION_ADMISSION_MISMATCH")
        if self.autonomy is None and payload["expires_at"] <= self.store.clock().strftime("%Y-%m-%dT%H:%M:%SZ"):
            raise AuthorityRefused("ISOLATION_ADMISSION_EXPIRED")
        db.execute("UPDATE native_isolation_admissions SET consumed=1 WHERE admission_id=?", (admission_id,))
        return payload

    def validate_source(self, db, run, admission_id, invocation_id, reservation_id, *, allow_consumed=False):
        """Artifact registration for an isolated check must name the admission it belongs to."""
        row = db.execute("SELECT * FROM native_isolation_admissions WHERE admission_id=? AND run_id=?",
                         (admission_id, run)).fetchone()
        if not row:
            raise AuthorityRefused("ISOLATION_ADMISSION_REQUIRED")
        payload = json.loads(row["payload"])
        if (payload["invocation_id"], payload["reservation_id"]) != (invocation_id, reservation_id):
            raise AuthorityRefused("ISOLATION_ADMISSION_MISMATCH")
        if row["consumed"] and not allow_consumed:
            raise AuthorityRefused("ISOLATION_ADMISSION_ALREADY_USED")
        return payload

    def required_for(self, run, demand_id):
        """True when this check has an admission outstanding; the evidence must present it."""
        with self.store._tx() as db:
            return db.execute(
                "SELECT 1 FROM native_isolation_admissions WHERE run_id=? AND demand_id=?",
                (run, demand_id)).fetchone() is not None
