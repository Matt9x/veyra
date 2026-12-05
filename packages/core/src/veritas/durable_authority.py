"""Core-owned durable authority. Host admission is separate from guest execution.

Each mutation uses BEGIN IMMEDIATE; SQLite, rather than a process-local dictionary,
owns reservation identity, quota occupation, run generation and owner epochs.
"""
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
import math
from pathlib import Path
import sqlite3
import uuid

from .authority import ActionClass, BudgetBounds, TaskDraft, HumanConfirmation, admit_task, canonical_digest

RESOURCES = tuple(BudgetBounds.model_fields)


class AuthorityRefused(RuntimeError):
    def __init__(self, code, detail=''):
        self.code, self.detail = code, detail
        super().__init__(code + (': ' + detail if detail else ''))


def _json(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False)


def _identity(value):
    if type(value) is not str or not value or value.strip() != value:
        raise AuthorityRefused('INVALID_IDENTITY')
    return value


def _integer(value, minimum=1):
    if type(value) is not int or value < minimum:
        raise AuthorityRefused('INVALID_INTEGER')
    return value


def _bounds(value):
    try:
        return BudgetBounds.model_validate(value).model_dump()
    except Exception as exc:
        raise AuthorityRefused('INVALID_BOUNDS') from exc


def _expiry(value):
    try:
        if type(value) is not str or len(value) != 20 or not value.endswith('Z'):
            raise ValueError()
        parsed = datetime.strptime(value, '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc)
        if parsed.strftime('%Y-%m-%dT%H:%M:%SZ') != value:
            raise ValueError()
        return parsed
    except ValueError as exc:
        raise AuthorityRefused('INVALID_EXPIRY') from exc


class DurableAuthorityStore:
    def __init__(self, path: Path, *, clock=None):
        self.path = Path(path)
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._tx() as db:
            db.executescript('''
                CREATE TABLE IF NOT EXISTS tasks (
                    task_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL,
                    revision INTEGER NOT NULL, generation INTEGER NOT NULL,
                    budget TEXT NOT NULL, capabilities TEXT NOT NULL,
                    authority TEXT NOT NULL, halted INTEGER NOT NULL DEFAULT 0,
                    migration TEXT NOT NULL DEFAULT 'NATIVE_ACCEPTING');
                CREATE TABLE IF NOT EXISTS owners (
                    task_id TEXT PRIMARY KEY, holder TEXT NOT NULL,
                    epoch INTEGER NOT NULL, expires_at TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS runs (
                    run_id TEXT PRIMARY KEY, task_id TEXT NOT NULL,
                    revision INTEGER NOT NULL, generation INTEGER NOT NULL,
                    holder TEXT NOT NULL, epoch INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS reservations (
                    reservation_id TEXT PRIMARY KEY, run_id TEXT NOT NULL,
                    idem TEXT NOT NULL, content TEXT NOT NULL, bounds TEXT NOT NULL,
                    expires_at TEXT NOT NULL, parent_id TEXT, child_id TEXT,
                    started INTEGER NOT NULL DEFAULT 0, settlement TEXT,
                    started_at TEXT, settlement_request TEXT, owner_epoch INTEGER,
                    UNIQUE(run_id, idem));
                CREATE TABLE IF NOT EXISTS children (
                    child_id TEXT PRIMARY KEY, parent_id TEXT NOT NULL,
                    bounds TEXT NOT NULL, capabilities TEXT NOT NULL,
                    closed INTEGER NOT NULL DEFAULT 0);
                CREATE TABLE IF NOT EXISTS effect_bindings (
                    invocation_id TEXT PRIMARY KEY, run_id TEXT NOT NULL,
                    reservation_id TEXT UNIQUE NOT NULL, content TEXT NOT NULL,
                    settled INTEGER NOT NULL DEFAULT 0);
                CREATE TABLE IF NOT EXISTS coding_batches (
                    batch_id TEXT PRIMARY KEY, invocation_id TEXT UNIQUE NOT NULL,
                    run_id TEXT NOT NULL, epoch INTEGER NOT NULL, payload TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS coding_members (
                    child_id TEXT PRIMARY KEY, batch_id TEXT NOT NULL,
                    parent_key TEXT UNIQUE NOT NULL, payload TEXT NOT NULL);
            ''')
            columns={r[1] for r in db.execute('PRAGMA table_info(reservations)')}
            for name in ('started_at','settlement_request'):
                if name not in columns:
                    db.execute(f'ALTER TABLE reservations ADD COLUMN {name} TEXT')
            if 'owner_epoch' not in columns:
                db.execute('ALTER TABLE reservations ADD COLUMN owner_epoch INTEGER')

    @contextmanager
    def _tx(self):
        db = sqlite3.connect(self.path, timeout=30, isolation_level=None)
        db.row_factory = sqlite3.Row
        try:
            db.execute('PRAGMA busy_timeout=30000')
            db.execute('BEGIN IMMEDIATE')
            yield db
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    def _future(self, value):
        if _expiry(value) <= self.clock():
            raise AuthorityRefused('EXPIRED')

    @staticmethod
    def _task(db, task_id):
        row = db.execute('SELECT * FROM tasks WHERE task_id=?', (_identity(task_id),)).fetchone()
        if row is None:
            raise AuthorityRefused('TASK_UNKNOWN')
        return row

    def register_task(self, *, task_id, workspace_id, authority_revision, engine_generation,
                      budget, capabilities, authority=None):
        """Trusted HOST admission only; deliberately absent from guest dispatch.

        The host must supply explicit finite quota and authority. Existing tasks cannot
        be overwritten or quietly reset by restarting the peer.
        """
        task_id, workspace_id = _identity(task_id), _identity(workspace_id)
        revision, generation = _integer(authority_revision), _integer(engine_generation)
        budget = _bounds(budget)
        if type(capabilities) is not list or any(type(c) is not str or not c for c in capabilities):
            raise AuthorityRefused('INVALID_CAPABILITIES')
        values = (task_id, workspace_id, revision, generation, _json(budget),
                  _json(sorted(set(capabilities))), _json(authority or {}))
        with self._tx() as db:
            old = db.execute('SELECT * FROM tasks WHERE task_id=?', (task_id,)).fetchone()
            if old:
                prior = tuple(old[k] for k in ('task_id', 'workspace_id', 'revision', 'generation',
                                               'budget', 'capabilities', 'authority'))
                if prior != values:
                    raise AuthorityRefused('ADMISSION_CONFLICT')
                return
            db.execute('INSERT INTO tasks(task_id,workspace_id,revision,generation,budget,capabilities,authority) '
                       'VALUES (?,?,?,?,?,?,?)', values)

    def admit_host_draft(self, *, draft: TaskDraft, confirmation: HumanConfirmation | None,
                        task_id, workspace_id, budget, capabilities, engine_generation=1):
        """Call only from trusted user-input host; guest frames cannot supply confirmation."""
        outcome = admit_task(draft, confirmation, task_id=task_id,
                             admission_id='admission-' + canonical_digest(dict(
                                 draft=draft.model_dump(mode='json'),
                                 confirmation=confirmation.model_dump(mode='json') if confirmation else None)),
                             engine_generation=engine_generation)
        if not outcome.admitted:
            raise AuthorityRefused(str(outcome.refusal), outcome.reason)
        authority = outcome.authority
        self.register_task(task_id=task_id, workspace_id=workspace_id,
                           authority_revision=authority.authority_revision,
                           engine_generation=authority.engine_generation, budget=budget,
                           capabilities=capabilities, authority=authority.model_dump(mode='json'))
        return authority

    def acquire_owner(self, task_id, holder, *, expires_at):
        holder = _identity(holder)
        self._future(expires_at)
        with self._tx() as db:
            self._task(db, task_id)
            old = db.execute('SELECT * FROM owners WHERE task_id=?', (task_id,)).fetchone()
            if old and old['holder'] != holder:
                # In-flight runs retain their execution identity even after expiry.
                raise AuthorityRefused('SECOND_ACTOR_REFUSED')
            epoch = old['epoch'] if old and _expiry(old['expires_at']) > self.clock() else (old['epoch'] + 1 if old else 1)
            db.execute('INSERT INTO owners VALUES (?,?,?,?) ON CONFLICT(task_id) DO UPDATE SET '
                       'holder=excluded.holder,epoch=excluded.epoch,expires_at=excluded.expires_at',
                       (task_id, holder, epoch, expires_at))
            if old and epoch != old['epoch']:
                db.execute('UPDATE runs SET epoch=? WHERE task_id=? AND holder=?', (epoch,task_id,holder))
            return dict(task_id=task_id, holder=holder, epoch=epoch, expires_at=expires_at)

    def _owner(self, db, task_id, holder, epoch):
        _identity(holder)
        _integer(epoch)
        row = db.execute('SELECT * FROM owners WHERE task_id=?', (task_id,)).fetchone()
        if not row or row['holder'] != holder:
            raise AuthorityRefused('SECOND_ACTOR_REFUSED')
        if row['epoch'] != epoch:
            raise AuthorityRefused('STALE_EPOCH')
        self._future(row['expires_at'])
        return row

    def bind_run(self, task_id, run_id, holder, epoch, *, engine_generation=None):
        _identity(run_id)
        with self._tx() as db:
            task = self._task(db, task_id)
            self._owner(db, task_id, holder, epoch)
            if engine_generation is not None and engine_generation != task['generation']:
                raise AuthorityRefused('ENGINE_GENERATION_IMMUTABLE')
            old = db.execute('SELECT * FROM runs WHERE run_id=?', (run_id,)).fetchone()
            values = (run_id, task_id, task['revision'], task['generation'], holder, epoch)
            if old:
                if tuple(old) != values:
                    raise AuthorityRefused('RUN_BINDING_CONFLICT')
                return dict(old)
            if task['migration'] not in ('NATIVE_ACCEPTING', 'LEGACY_ACCEPTING'):
                raise AuthorityRefused('QUIESCING')
            db.execute('INSERT INTO runs VALUES (?,?,?,?,?,?)', values)
            return dict(run_id=run_id, task_id=task_id, authority_revision=task['revision'],
                        engine_generation=task['generation'], holder=holder, epoch=epoch)

    def _run(self, db, run_id, holder, epoch, *, settlement=False):
        row = db.execute('SELECT * FROM runs WHERE run_id=?', (_identity(run_id),)).fetchone()
        if not row:
            raise AuthorityRefused('RUN_UNKNOWN')
        if settlement:
            _integer(epoch)
            owner=db.execute('SELECT * FROM owners WHERE task_id=?',(row['task_id'],)).fetchone()
            if not owner or owner['holder']!=holder or epoch>owner['epoch']:
                raise AuthorityRefused('SECOND_ACTOR_REFUSED')
        else:
            self._owner(db, row['task_id'], holder, epoch)
        if row['holder'] != holder or not settlement and row['epoch'] != epoch:
            raise AuthorityRefused('RUN_BINDING_STALE')
        task = self._task(db, row['task_id'])
        if task['revision'] != row['revision']:
            raise AuthorityRefused('AUTHORITY_STALE')
        if task['generation'] != row['generation']:
            raise AuthorityRefused('ENGINE_GENERATION_IMMUTABLE')
        return row, task

    @staticmethod
    def _occupied(rows):
        total = dict.fromkeys(RESOURCES, 0)
        for row in rows:
            settlement = json.loads(row['settlement']) if row['settlement'] else None
            value = json.loads(row['bounds'])
            if settlement:
                if settlement['released']:
                    value = dict.fromkeys(RESOURCES, 0)
                elif settlement['outcome_certainty'] == 'known':
                    value = settlement['actual']
                elif settlement.get('measured_wall_seconds',0)>value['wall_seconds']:
                    value=dict(value,wall_seconds=settlement['measured_wall_seconds'])
            for key in RESOURCES:
                total[key] += value[key]
        return total

    def _task_occupied(self,db,task_id):
        roots=db.execute('SELECT r.* FROM reservations r JOIN runs u ON u.run_id=r.run_id '
                         'WHERE u.task_id=? AND r.parent_id IS NULL',(task_id,)).fetchall()
        total=dict.fromkeys(RESOURCES,0)
        for root in roots:
            held=self._occupied([root])
            if not root['settlement']:
                children=db.execute('SELECT * FROM reservations WHERE parent_id=?',(root['reservation_id'],)).fetchall()
                actual=self._occupied(children)
                held={k:max(held[k],actual[k]) for k in RESOURCES}
            for k in RESOURCES:
                total[k]+=held[k]
        return total

    def reserve(self, *, run_id, holder, epoch, idempotency_key, action_class, bounds, expires_at,
                parent_reservation_id=None, child_session_id=None):
        bounds = _bounds(bounds)
        _identity(idempotency_key)
        if action_class not in tuple(c.value for c in ActionClass):
            raise AuthorityRefused('INVALID_ACTION_CLASS')
        if action_class in ('model_request','summary') and bounds['requests']<1:
            raise AuthorityRefused('REQUEST_BUDGET_REQUIRED')
        if action_class in ('tool_call','sdk_callback') and bounds['tool_calls']<1:
            raise AuthorityRefused('TOOL_BUDGET_REQUIRED')
        content = dict(bounds=bounds, action_class=action_class, expires_at=expires_at,
                       parent_reservation_id=parent_reservation_id, child_session_id=child_session_id)
        with self._tx() as db:
            run, task = self._run(db, run_id, holder, epoch)
            prior = db.execute('SELECT * FROM reservations WHERE run_id=? AND idem=?',
                               (run_id, idempotency_key)).fetchone()
            if prior:
                if prior['content'] != _json(content):
                    raise AuthorityRefused('IDEMPOTENCY_CONFLICT')
                return self._reservation(prior)
            self._future(expires_at)
            if task['halted']:
                raise AuthorityRefused('BUDGET_OVERRUN')
            if task['migration'] in ('DRAINED', 'ROLLBACK_QUIESCING'):
                raise AuthorityRefused('QUIESCING')
            if idempotency_key.startswith('coding-parent:'):
                member = db.execute(
                    'SELECT m.payload FROM coding_members m JOIN coding_batches b ON b.batch_id=m.batch_id '
                    'JOIN effect_bindings e ON e.invocation_id=b.invocation_id '
                    'WHERE m.parent_key=? AND b.run_id=? AND b.epoch=? AND e.settled=0',
                    (idempotency_key, run_id, epoch),
                ).fetchone()
                if (not member or action_class != 'subagent' or child_session_id is not None
                        or parent_reservation_id is not None or bounds != json.loads(member['payload'])['bounds']):
                    raise AuthorityRefused('CHILD_COHORT_BINDING_REQUIRED')
            if parent_reservation_id is not None or child_session_id is not None:
                child = db.execute('SELECT * FROM children WHERE child_id=? AND parent_id=?',
                                   (child_session_id, parent_reservation_id)).fetchone()
                parent = self._bound_reservation(db, parent_reservation_id, run_id)
                if not child or child['closed'] or parent['settlement']:
                    raise AuthorityRefused('CHILD_UNKNOWN_OR_CLOSED')
                if db.execute('SELECT 1 FROM coding_members WHERE child_id=?', (child_session_id,)).fetchone():
                    self._coding_member(db, run_id, epoch, parent, child_session_id)
                    if action_class not in ('model_request', 'tool_call', 'summary'):
                        raise AuthorityRefused('CHILD_ACTION_CLASS_REFUSED')
                    if _expiry(expires_at) > _expiry(parent['expires_at']):
                        raise AuthorityRefused('CHILD_RESERVATION_EXPIRY_EXCEEDED')
                capacity = json.loads(child['bounds'])
                rows = db.execute('SELECT * FROM reservations WHERE child_id=?', (child_session_id,)).fetchall()
            else:
                capacity = json.loads(task['budget'])
                rows = db.execute('SELECT r.* FROM reservations r JOIN runs u ON u.run_id=r.run_id '
                                  'WHERE u.task_id=? AND r.parent_id IS NULL', (task['task_id'],)).fetchall()
                if action_class == 'model_request':
                    authority = json.loads(task['authority'])
                    metadata = authority.get('execution_metadata') if isinstance(authority,dict) else None
                    autonomy = metadata.get('autonomy') if isinstance(metadata,dict) else None
                    if autonomy and sum(json.loads(r['content'])['action_class']=='model_request'
                                        and (not r['settlement'] or not json.loads(r['settlement'])['released'])
                                        for r in rows) >= autonomy['max_turns']:
                        raise AuthorityRefused('AUTONOMY_TURN_LIMIT')
            occupied = self._occupied(rows) if parent_reservation_id is not None else self._task_occupied(db,task['task_id'])
            if any(occupied[k] + bounds[k] > capacity[k] for k in RESOURCES):
                raise AuthorityRefused('BUDGET_EXHAUSTED')
            reservation_id = 'reservation-' + uuid.uuid4().hex
            db.execute('INSERT INTO reservations(reservation_id,run_id,idem,content,bounds,expires_at,parent_id,child_id,owner_epoch) '
                       'VALUES (?,?,?,?,?,?,?,?,?)', (reservation_id, run_id, idempotency_key, _json(content),
                                                   _json(bounds), expires_at, parent_reservation_id, child_session_id,epoch))
            return self._reservation(db.execute('SELECT * FROM reservations WHERE reservation_id=?',
                                                (reservation_id,)).fetchone())

    @staticmethod
    def _reservation(row):
        return dict(reservation_id=row['reservation_id'], run_id=row['run_id'],
                    idempotency_key=row['idem'], **json.loads(row['content']))

    @staticmethod
    def _bound_reservation(db, reservation_id, run_id):
        row = db.execute('SELECT * FROM reservations WHERE reservation_id=? AND run_id=?',
                         (_identity(reservation_id), run_id)).fetchone()
        if not row:
            raise AuthorityRefused('RESERVATION_UNKNOWN')
        return row

    def dispatch_started(self, reservation_id, run_id, holder, epoch):
        with self._tx() as db:
            _, task = self._run(db, run_id, holder, epoch)
            row = self._bound_reservation(db, reservation_id, run_id)
            if row['owner_epoch'] != epoch:
                raise AuthorityRefused('RESERVATION_OWNER_STALE')
            if row['started']:
                raise AuthorityRefused('DISPATCH_ALREADY_STARTED')
            if row['settlement']:
                raise AuthorityRefused('ALREADY_SETTLED')
            self._future(row['expires_at'])
            if task['halted'] or task['migration'] in ('DRAINED', 'ROLLBACK_QUIESCING'):
                raise AuthorityRefused('DISPATCH_HALTED')
            if db.execute('SELECT 1 FROM children WHERE parent_id=?', (reservation_id,)).fetchone():
                raise AuthorityRefused('PARENT_IS_CHILD_CONTAINER')
            db.execute('UPDATE reservations SET started=1,started_at=? WHERE reservation_id=?',
                       (self.clock().isoformat(),reservation_id))
            return dict(reservation_id=reservation_id, dispatch_started=True, replay_allowed=False)

    def settle(self, reservation_id, run_id, holder, epoch, *, actual, outcome_certainty, release=False):
        with self._tx() as db:
            return self._settle_transaction(db,reservation_id,run_id,holder,epoch,actual=actual,
                                            outcome_certainty=outcome_certainty,release=release)

    def _settle_transaction(self, db, reservation_id, run_id, holder, epoch, *, actual, outcome_certainty, release=False,
                            measured_from=None, measured_until=None):
        if type(release) is not bool or outcome_certainty not in ('known', 'unknown'):
            raise AuthorityRefused('INVALID_SETTLEMENT')
        if actual is not None:
            actual = _bounds(actual)
        if outcome_certainty == 'unknown' and (actual is not None or release):
            raise AuthorityRefused('UNKNOWN_USAGE_MUST_REMAIN_RESERVED')
        if outcome_certainty == 'known' and not release and actual is None:
            raise AuthorityRefused('ACTUAL_REQUIRED')
        request=_json(dict(actual=actual,outcome_certainty=outcome_certainty,release=release))
        _, task = self._run(db, run_id, holder, epoch,settlement=True)
        row = self._bound_reservation(db, reservation_id, run_id)
        if row['owner_epoch'] != epoch:
            raise AuthorityRefused('RESERVATION_OWNER_STALE')
        if row['settlement']:
            if row['settlement_request'] != request:
                raise AuthorityRefused('SETTLEMENT_CONFLICT')
            return json.loads(row['settlement'])
        effect = db.execute('SELECT * FROM effect_bindings WHERE reservation_id=?', (reservation_id,)).fetchone()
        if effect and not effect['settled'] and outcome_certainty == 'known':
            raise AuthorityRefused('EFFECT_NOT_SETTLED')
        if db.execute('SELECT 1 FROM children WHERE parent_id=?', (reservation_id,)).fetchone():
            raise AuthorityRefused('USE_CLOSE_PARENT')
        if release and row['started']:
            raise AuthorityRefused('DISPATCHED_CANNOT_RELEASE')
        if not release and not row['started']:
            raise AuthorityRefused('DISPATCH_NOT_RECORDED')
        bounds = json.loads(row['bounds'])
        measured_wall=0
        if row['started']:
            if not row['started_at']:
                raise AuthorityRefused('DISPATCH_TIME_UNKNOWN')
            start=measured_from or datetime.fromisoformat(row['started_at'])
            measured_wall=max(0,math.ceil(((measured_until or self.clock())-start).total_seconds()))
            if actual is not None:
                actual=dict(actual,wall_seconds=measured_wall)
                action_class=json.loads(row['content'])['action_class']
                if action_class in ('model_request','summary'):
                    actual['requests']=max(actual['requests'],1)
                if action_class in ('tool_call','sdk_callback'):
                    actual['tool_calls']=max(actual['tool_calls'],1)
                if effect and effect['settled']:
                    read_capture=json.loads(effect['content']).get('read_result')
                    if read_capture and read_capture['capture_complete']:
                        actual['output_bytes']=max(actual['output_bytes'],read_capture['output_bytes'])
        result = dict(reservation_id=reservation_id, actual=actual, outcome_certainty=outcome_certainty,
                      released=release, measured_wall_seconds=measured_wall,
                      usage_source=dict(wall_seconds='core_interval',other_resources='runtime_report'),
                      overrun=bool(measured_wall>bounds['wall_seconds'] or actual and any(actual[k] > bounds[k] for k in RESOURCES)))
        db.execute('UPDATE reservations SET settlement=?,settlement_request=? WHERE reservation_id=?',
                   (_json(result),request,reservation_id))
        occupied = self._task_occupied(db,task['task_id'])
        if result['overrun'] or any(occupied[k] > json.loads(task['budget'])[k] for k in RESOURCES):
            db.execute('UPDATE tasks SET halted=1 WHERE task_id=?', (task['task_id'],))
        return result

    def claim_effect(self, reservation_id, run_id, holder, epoch, content, *, start_dispatch=True):
        """Durable pre-authorization claim; a crash cannot reuse its reservation."""
        with self._tx() as db:
            _, task = self._run(db, run_id, holder, epoch)
            row = self._bound_reservation(db, reservation_id, run_id)
            if row['owner_epoch'] != epoch:
                raise AuthorityRefused('RESERVATION_OWNER_STALE')
            if row['settlement'] or task['halted'] or row['started']:
                raise AuthorityRefused('RESERVATION_NOT_DISPATCHABLE')
            if task['migration'] in ('DRAINED','ROLLBACK_QUIESCING'):
                raise AuthorityRefused('DISPATCH_HALTED')
            self._future(row['expires_at'])
            from .settlement_seam import CAPABILITY_BY_EFFECT
            capability=CAPABILITY_BY_EFFECT.get(content['effect_class'])
            allowed=json.loads(task['capabilities'])
            if row['child_id']:
                child=db.execute('SELECT * FROM children WHERE child_id=?',(row['child_id'],)).fetchone()
                allowed=json.loads(child['capabilities']) if child and not child['closed'] else []
            if capability is None or capability not in allowed:
                raise AuthorityRefused('CAPABILITY_EXPANSION')
            if json.loads(row['content'])['action_class'] not in ('tool_call', 'sdk_callback'):
                raise AuthorityRefused('WRONG_RESERVATION_CLASS')
            if json.loads(row['bounds'])['tool_calls'] < 1:
                raise AuthorityRefused('TOOL_BUDGET_REQUIRED')
            if db.execute('SELECT 1 FROM children WHERE parent_id=?', (reservation_id,)).fetchone():
                raise AuthorityRefused('PARENT_IS_CHILD_CONTAINER')
            invocation_id = _identity(content['invocation_id'])
            existing=db.execute('SELECT * FROM effect_bindings WHERE invocation_id=?',(invocation_id,)).fetchone()
            if existing:
                if (not start_dispatch and existing['run_id']==run_id and existing['reservation_id']==reservation_id
                        and not existing['settled'] and existing['content']==_json(content)):
                    return
                raise AuthorityRefused('INVOCATION_ALREADY_BOUND')
            try:
                db.execute('INSERT INTO effect_bindings VALUES (?,?,?,?,0)',
                           (invocation_id,run_id,reservation_id,_json(content)))
            except sqlite3.IntegrityError as exc:
                raise AuthorityRefused('INVOCATION_ALREADY_BOUND') from exc
            if start_dispatch:
                db.execute('UPDATE reservations SET started=1,started_at=? WHERE reservation_id=?',
                           (self.clock().isoformat(),reservation_id))

    def _start_effect_tx(self,db,invocation_id,run_id,holder,epoch):
        _,task=self._run(db,run_id,holder,epoch)
        effect=db.execute('SELECT * FROM effect_bindings WHERE invocation_id=? AND run_id=?',(invocation_id,run_id)).fetchone()
        if not effect:raise AuthorityRefused('INVOCATION_UNKNOWN')
        row=self._bound_reservation(db,effect['reservation_id'],run_id)
        if row['owner_epoch']!=epoch:raise AuthorityRefused('RESERVATION_OWNER_STALE')
        if effect['settled'] or row['settlement'] or row['started']:raise AuthorityRefused('RESERVATION_NOT_DISPATCHABLE')
        if task['halted'] or task['migration'] in ('DRAINED','ROLLBACK_QUIESCING'):raise AuthorityRefused('DISPATCH_HALTED')
        self._future(row['expires_at'])
        db.execute('UPDATE reservations SET started=1,started_at=? WHERE reservation_id=?',
                   (self.clock().isoformat(),effect['reservation_id']))

    def start_effect(self,invocation_id,run_id,holder,epoch):
        with self._tx() as db:self._start_effect_tx(db,invocation_id,run_id,holder,epoch)

    def denied_effect(self, invocation_id, run_id, holder, epoch):
        """Core permission refused execution, so no external dispatch was authorized."""
        with self._tx() as db:
            self._run(db,run_id,holder,epoch)
            effect=db.execute('SELECT * FROM effect_bindings WHERE invocation_id=? AND run_id=?',
                              (invocation_id,run_id)).fetchone()
            if not effect:
                raise AuthorityRefused('INVOCATION_UNKNOWN')
            result=dict(reservation_id=effect['reservation_id'],actual=dict.fromkeys(RESOURCES,0),
                        outcome_certainty='known',released=True,overrun=False,
                        reason='CORE_PERMISSION_REFUSED_DISPATCH')
            db.execute('UPDATE effect_bindings SET settled=1 WHERE invocation_id=?',(invocation_id,))
            db.execute('UPDATE reservations SET started=0,settlement=? WHERE reservation_id=?',
                       (_json(result),effect['reservation_id']))

    def effect_settled(self, invocation_id, run_id, holder, epoch, *, read_result=None):
        with self._tx() as db:
            self._run(db, run_id, holder, epoch,settlement=True)
            row = db.execute('SELECT * FROM effect_bindings WHERE invocation_id=? AND run_id=?',
                             (invocation_id,run_id)).fetchone()
            if not row:
                raise AuthorityRefused('INVOCATION_UNKNOWN')
            reservation=self._bound_reservation(db,row['reservation_id'],run_id)
            if reservation['owner_epoch']!=epoch:
                raise AuthorityRefused('RESERVATION_OWNER_STALE')
            content=json.loads(row['content'])
            if read_result is not None:
                if 'read_result' in content and content['read_result']!=read_result:
                    raise AuthorityRefused('SETTLEMENT_CONFLICT')
                content['read_result']=read_result
            db.execute('UPDATE effect_bindings SET settled=1,content=? WHERE invocation_id=?',
                       (_json(content),invocation_id))

    def validate_effect(self, run_id, holder, epoch, data):
        with self._tx() as db:
            self._run(db,run_id,holder,epoch,settlement=True)
            row=db.execute('SELECT * FROM effect_bindings WHERE invocation_id=? AND run_id=?',
                           (data['invocation_id'],run_id)).fetchone()
            if not row:
                raise AuthorityRefused('INVOCATION_UNKNOWN')
            reservation=self._bound_reservation(db,row['reservation_id'],run_id)
            if reservation['owner_epoch']!=epoch:
                raise AuthorityRefused('RESERVATION_OWNER_STALE')
            claimed=json.loads(row['content'])
            if claimed['action']!=data['tool'] or any(claimed[k]!=data[k] for k in ('args_digest','binding_digest','effect_class')):
                raise AuthorityRefused('SETTLEMENT_CONFLICT')

    def check_run(self, run_id, holder, epoch, authority_revision, *, settlement=False):
        with self._tx() as db:
            _, task = self._run(db, run_id, holder, epoch,settlement=settlement)
            if type(authority_revision) is not int or authority_revision != task['revision']:
                raise AuthorityRefused('AUTHORITY_STALE')
            return dict(task)

    def ready_to_finish(self, run_id, holder, epoch):
        with self._tx() as db:
            _,task=self._run(db, run_id, holder, epoch)
            if task['halted']:
                raise AuthorityRefused('BUDGET_OVERRUN')
            rows = db.execute('SELECT * FROM reservations WHERE run_id=?', (run_id,)).fetchall()
            if any(not r['settlement'] or json.loads(r['settlement'])['outcome_certainty']=='unknown' for r in rows):
                raise AuthorityRefused('PENDING_BUDGET_OR_EFFECT')
            if db.execute('SELECT 1 FROM effect_bindings WHERE run_id=? AND settled=0', (run_id,)).fetchone():
                raise AuthorityRefused('PENDING_BUDGET_OR_EFFECT')

    def check_coding_conflicts(self, run_id, holder, epoch, invocation_id, paths, *, batch_issuer=None):
        with self._tx() as db:
            self._run(db, run_id, holder, epoch)
            self._coding_conflicts(db, invocation_id, paths, batch_issuer=batch_issuer)

    def check_coding_budget_and_scope(self, run_id, holder, epoch, invocation_id, slices, bounds, floor):
        with self._tx() as db:
            _, task = self._run(db, run_id, holder, epoch)
            if not {'read', 'write'} <= set(json.loads(task['capabilities'])):
                raise AuthorityRefused('CAPABILITY_EXPANSION')
            previously_issued = db.execute(
                'SELECT COUNT(*) FROM coding_members m JOIN coding_batches b ON b.batch_id=m.batch_id '
                'JOIN runs r ON r.run_id=b.run_id WHERE r.task_id=? AND b.invocation_id!=?',
                (task['task_id'], invocation_id),
            ).fetchone()[0]
            if previously_issued + len(slices) > 3:
                raise AuthorityRefused('CHILD_TASK_LIMIT')
            occupied = self._task_occupied(db, task['task_id'])
            budget = json.loads(task['budget'])
            if any(occupied[key] + bounds[key] * len(slices) + floor[key] > budget[key] for key in RESOURCES):
                raise AuthorityRefused('CHILD_BUDGET_EXHAUSTED')
            self._coding_conflicts(db, invocation_id, [name for child in slices for name in child['paths']])
            return db.execute('SELECT COUNT(*) FROM effect_bindings WHERE run_id=? AND invocation_id!=?',
                              (run_id, invocation_id)).fetchone()[0]

    @staticmethod
    def _coding_conflicts(db, invocation_id, paths, *, batch_issuer=None):
        from .resource_admission import coding_overlap

        active = db.execute(
            'SELECT b.payload FROM coding_batches b JOIN effect_bindings e ON e.invocation_id=b.invocation_id '
            'JOIN reservations r ON r.reservation_id=e.reservation_id '
            'WHERE b.invocation_id!=? AND (r.settlement IS NULL OR json_extract(r.settlement,\'$.outcome_certainty\')=\'unknown\')',
            (batch_issuer or invocation_id,),
        )
        held = [name for row in active for child in json.loads(row[0])['children'] for name in child['paths']]
        if db.execute("SELECT 1 FROM sqlite_master WHERE name='resource_intents'").fetchone():
            prior_intents = db.execute(
                'SELECT i.payload FROM resource_intents i JOIN reservations r ON r.reservation_id=i.reservation_id '
                'WHERE i.invocation_id!=? AND (r.settlement IS NULL OR json_extract(r.settlement,\'$.outcome_certainty\')=\'unknown\')',
                (invocation_id,),
            )
            held.extend(item['path'] for row in prior_intents
                        for item in json.loads(row[0])['admission']['resources']
                        if item.get('mode') == 'write')
        if any(coding_overlap(path, other) for path in paths for other in held):
            raise AuthorityRefused('CHILD_SCOPE_OVERLAP')

    def bind_coding_batch(self, run_id, holder, epoch, invocation_id, admission):
        """Bind a cohort to the one authorized delegation invocation."""
        with self._tx() as db:
            _, task = self._run(db, run_id, holder, epoch)
            effect = db.execute('SELECT * FROM effect_bindings WHERE invocation_id=? AND run_id=?',
                                (invocation_id, run_id)).fetchone()
            if not effect or json.loads(effect['content'])['action'] != 'delegate_coding_batch':
                raise AuthorityRefused('CHILD_BATCH_AUTHORIZATION_REQUIRED')
            reservation = self._bound_reservation(db, effect['reservation_id'], run_id)
            if reservation['owner_epoch'] != epoch or reservation['child_id'] or not reservation['started']:
                raise AuthorityRefused('CHILD_BATCH_AUTHORIZATION_REQUIRED')
            batch_id = 'coding-' + hashlib.sha256(_json([run_id, epoch, invocation_id]).encode()).hexdigest()
            children = []
            for index, scope in enumerate(admission['slices']):
                child_id = f'{batch_id}-{index}'
                scope_digest = hashlib.sha256(_json(scope['paths']).encode('utf-8')).hexdigest()
                children.append(dict(scope, scope_digest=scope_digest, child_id=child_id,
                                     parent_key=f'coding-parent:{child_id}', bounds=_bounds(admission['bounds'])))
                if admission.get('check') is not None:
                    children[-1]['check'] = admission['check']
            cohort = dict(batch_id=batch_id, parent_run_id=run_id, owner_epoch=epoch,
                          authority_revision=task['revision'], invocation_id=invocation_id,
                          fork_seq=admission['fork_seq'], expires_at=reservation['expires_at'], children=children)
            payload = _json(cohort)
            prior = db.execute('SELECT payload FROM coding_batches WHERE batch_id=?', (batch_id,)).fetchone()
            if prior:
                if prior['payload'] != payload:
                    raise AuthorityRefused('CHILD_COHORT_CHANGED')
                return cohort
            if effect['settled'] or reservation['settlement']:
                raise AuthorityRefused('CHILD_BATCH_AUTHORIZATION_REQUIRED')
            self._coding_conflicts(db, invocation_id, [path for row in children for path in row['paths']])
            db.execute('INSERT INTO coding_batches VALUES (?,?,?,?,?)', (batch_id, invocation_id, run_id, epoch, payload))
            db.executemany('INSERT INTO coding_members VALUES (?,?,?,?)',
                           [(row['child_id'], batch_id, row['parent_key'], _json(row)) for row in children])
            return cohort

    def coding_batch(self, run_id, holder, epoch, invocation_id):
        with self._tx() as db:
            self._run(db, run_id, holder, epoch)
            row = db.execute('SELECT payload FROM coding_batches WHERE invocation_id=? AND run_id=? AND epoch=?',
                             (invocation_id, run_id, epoch)).fetchone()
            if not row:
                raise AuthorityRefused('CHILD_COHORT_BINDING_REQUIRED')
            return json.loads(row['payload'])

    def coding_merge_member(self, run_id, holder, epoch, batch_id, child_id):
        with self._tx() as db:
            self._run(db, run_id, holder, epoch)
            row = db.execute(
                'SELECT m.payload AS member, b.invocation_id, r.settlement FROM coding_members m '
                'JOIN coding_batches b ON b.batch_id=m.batch_id '
                'JOIN effect_bindings e ON e.invocation_id=b.invocation_id '
                'JOIN children c ON c.child_id=m.child_id '
                'JOIN reservations r ON r.reservation_id=c.parent_id '
                'WHERE m.child_id=? AND b.batch_id=? AND b.run_id=? AND b.epoch=? '
                'AND c.closed=1 AND e.settled=0 AND r.idem=m.parent_key AND r.owner_epoch=?',
                (child_id, batch_id, run_id, epoch, epoch),
            ).fetchone()
            if not row or not row['settlement']:
                raise AuthorityRefused('CHILD_MERGE_USAGE_UNKNOWN')
            result = json.loads(row['settlement'])
            if result['outcome_certainty'] != 'known' or result['overrun'] or result['released']:
                raise AuthorityRefused('CHILD_MERGE_USAGE_UNKNOWN')
            return json.loads(row['member']), row['invocation_id']

    @staticmethod
    def _coding_member(db, run_id, epoch, parent, child_id):
        row = db.execute(
            'SELECT m.payload FROM coding_members m JOIN coding_batches b ON b.batch_id=m.batch_id '
            'JOIN effect_bindings e ON e.invocation_id=b.invocation_id '
            'WHERE m.child_id=? AND b.run_id=? AND b.epoch=? AND m.parent_key=? AND e.settled=0',
            (child_id, run_id, epoch, parent['idem']),
        ).fetchone()
        if (not row or parent['owner_epoch'] != epoch
                or json.loads(parent['content'])['action_class'] != 'subagent'):
            raise AuthorityRefused('CHILD_COHORT_BINDING_REQUIRED')
        return json.loads(row['payload'])

    def require_coding_child(self, run_id, holder, epoch, parent_id, child_id):
        with self._tx() as db:
            self._run(db, run_id, holder, epoch)
            parent = self._bound_reservation(db, parent_id, run_id)
            return self._coding_member(db, run_id, epoch, parent, child_id)

    def coding_child_for_reservation(self, run_id, holder, epoch, reservation_id):
        with self._tx() as db:
            self._run(db, run_id, holder, epoch)
            reservation = self._bound_reservation(db, reservation_id, run_id)
            if not reservation['child_id']:
                return None
            if reservation['owner_epoch'] != epoch:
                raise AuthorityRefused('RESERVATION_OWNER_STALE')
            parent = self._bound_reservation(db, reservation['parent_id'], run_id)
            return self._coding_member(db, run_id, epoch, parent, reservation['child_id'])

    def allocate_coding_child(self, parent_reservation_id, run_id, holder, epoch, *, child_session_id,
                              bounds, capabilities, depth=1):
        member = self.require_coding_child(run_id, holder, epoch, parent_reservation_id, child_session_id)
        expected = ['command', 'read', 'write'] if member.get('check') is not None else ['read', 'write']
        if _bounds(bounds) != member['bounds'] or sorted(capabilities) != expected:
            raise AuthorityRefused('CHILD_COHORT_BINDING_REQUIRED')
        return self.allocate_child(parent_reservation_id, run_id, holder, epoch, child_session_id=child_session_id,
                                   bounds=bounds, capabilities=capabilities, depth=depth)

    def allocate_child(self, parent_reservation_id, run_id, holder, epoch, *, child_session_id,
                       bounds, capabilities, depth=1):
        _identity(child_session_id)
        bounds = _bounds(bounds)
        if type(depth) is not int or depth != 1:
            raise AuthorityRefused('DEPTH_EXCEEDED')
        if type(capabilities) is not list or any(type(c) is not str for c in capabilities):
            raise AuthorityRefused('INVALID_CAPABILITIES')
        with self._tx() as db:
            _, task = self._run(db, run_id, holder, epoch)
            parent = self._bound_reservation(db, parent_reservation_id, run_id)
            if parent['parent_id'] or parent['started'] or parent['settlement'] or task['halted']:
                raise AuthorityRefused('INVALID_PARENT')
            self._future(parent['expires_at'])
            if not set(capabilities) <= set(json.loads(task['capabilities'])):
                raise AuthorityRefused('CAPABILITY_EXPANSION')
            if db.execute('SELECT 1 FROM coding_members WHERE child_id=?', (child_session_id,)).fetchone():
                member = self._coding_member(db, run_id, epoch, parent, child_session_id)
                expected = ['command', 'read', 'write'] if member.get('check') is not None else ['read', 'write']
                if bounds != member['bounds'] or sorted(capabilities) != expected:
                    raise AuthorityRefused('CHILD_COHORT_BINDING_REQUIRED')
            old = db.execute('SELECT * FROM children WHERE child_id=?', (child_session_id,)).fetchone()
            values = (child_session_id, parent_reservation_id, _json(bounds), _json(sorted(set(capabilities))))
            if old:
                if tuple(old)[:4] != values or old['closed']:
                    raise AuthorityRefused('CHILD_IDENTITY_CONFLICT')
                return dict(child_session_id=child_session_id, parent_reservation_id=parent_reservation_id, bounds=bounds)
            held = dict.fromkeys(RESOURCES, 0)
            for c in db.execute('SELECT * FROM children WHERE parent_id=?', (parent_reservation_id,)):
                value = self._occupied(db.execute('SELECT * FROM reservations WHERE child_id=?', (c['child_id'],))) if c['closed'] else json.loads(c['bounds'])
                for k in RESOURCES:
                    held[k] += value[k]
            capacity = json.loads(parent['bounds'])
            if any(held[k] + bounds[k] > capacity[k] for k in RESOURCES):
                raise AuthorityRefused('BUDGET_EXHAUSTED')
            db.execute('INSERT INTO children(child_id,parent_id,bounds,capabilities) VALUES (?,?,?,?)', values)
            return dict(child_session_id=child_session_id, parent_reservation_id=parent_reservation_id, bounds=bounds)

    def close_child(self, child_session_id, run_id, holder, epoch):
        with self._tx() as db:
            self._run(db, run_id, holder, epoch)
            child = db.execute('SELECT * FROM children WHERE child_id=?', (_identity(child_session_id),)).fetchone()
            if not child:
                raise AuthorityRefused('CHILD_UNKNOWN')
            self._bound_reservation(db, child['parent_id'], run_id)
            rows = db.execute('SELECT * FROM reservations WHERE child_id=?', (child_session_id,)).fetchall()
            if any(not r['settlement'] or json.loads(r['settlement'])['outcome_certainty'] == 'unknown' for r in rows):
                raise AuthorityRefused('CHILD_IN_FLIGHT_OR_UNKNOWN')
            db.execute('UPDATE children SET closed=1 WHERE child_id=?', (child_session_id,))
            return dict(child_session_id=child_session_id, closed=True, actual=self._occupied(rows))

    def close_parent(self, reservation_id, run_id, holder, epoch):
        with self._tx() as db:
            _, task = self._run(db, run_id, holder, epoch)
            parent = self._bound_reservation(db, reservation_id, run_id)
            children = db.execute('SELECT * FROM children WHERE parent_id=?', (reservation_id,)).fetchall()
            if not children or any(not c['closed'] for c in children):
                raise AuthorityRefused('CHILDREN_NOT_TERMINAL')
            rows = db.execute('SELECT * FROM reservations WHERE parent_id=?', (reservation_id,)).fetchall()
            actual = self._occupied(rows)
            bounds = json.loads(parent['bounds'])
            result = dict(reservation_id=reservation_id, actual=actual, outcome_certainty='known', released=False,
                          overrun=any(actual[k] > bounds[k] for k in RESOURCES))
            if parent['settlement'] and json.loads(parent['settlement']) != result:
                raise AuthorityRefused('SETTLEMENT_CONFLICT')
            db.execute('UPDATE reservations SET settlement=? WHERE reservation_id=?', (_json(result), reservation_id))
            if result['overrun']:
                db.execute('UPDATE tasks SET halted=1 WHERE task_id=?', (task['task_id'],))
            return result

    def quiesce(self, task_id, holder, epoch, *, rollback=False):
        with self._tx() as db:
            task = self._task(db, task_id)
            self._owner(db, task_id, holder, epoch)
            if task['migration'] not in ('NATIVE_ACCEPTING', 'LEGACY_ACCEPTING', 'QUIESCING', 'ROLLBACK_QUIESCING'):
                raise AuthorityRefused('INVALID_MIGRATION')
            state = 'ROLLBACK_QUIESCING' if rollback else 'QUIESCING'
            db.execute('UPDATE tasks SET migration=? WHERE task_id=?', (state, task_id))
            return dict(migration_state=state)

    def mark_drained(self, task_id, holder, epoch):
        with self._tx() as db:
            task = self._task(db, task_id)
            self._owner(db, task_id, holder, epoch)
            if task['migration'] not in ('QUIESCING', 'ROLLBACK_QUIESCING'):
                raise AuthorityRefused('INVALID_MIGRATION')
            rows = db.execute('SELECT r.* FROM reservations r JOIN runs u ON u.run_id=r.run_id WHERE u.task_id=?',
                              (task_id,)).fetchall()
            if any(r['settlement'] and json.loads(r['settlement'])['outcome_certainty'] == 'unknown' for r in rows):
                raise AuthorityRefused('UNKNOWN_EFFECTS_UNRESOLVED')
            if any(not r['settlement'] for r in rows):
                raise AuthorityRefused('NOT_DRAINED')
            db.execute("UPDATE tasks SET migration='DRAINED' WHERE task_id=?", (task_id,))
            return dict(migration_state='DRAINED')

    def accept_native(self, task_id, holder, epoch):
        with self._tx() as db:
            task = self._task(db, task_id)
            self._owner(db, task_id, holder, epoch)
            if task['migration'] != 'DRAINED':
                raise AuthorityRefused('NOT_DRAINED')
            db.execute("UPDATE tasks SET migration='NATIVE_ACCEPTING' WHERE task_id=?", (task_id,))
            return dict(migration_state='NATIVE_ACCEPTING')

    def verify_owner(self, task_id, holder, epoch):
        with self._tx() as db:
            self._task(db, task_id)
            self._owner(db, task_id, holder, epoch)
            return dict(valid=True, epoch=epoch)

    def view(self, task_id):
        with self._tx() as db:
            task = self._task(db, task_id)
            return dict(task_id=task_id, authority_revision=task['revision'], engine_generation=task['generation'],
                        budget=json.loads(task['budget']), occupied=self._task_occupied(db,task_id), halted=bool(task['halted']),
                        migration_state=task['migration'], authority=json.loads(task['authority']))
