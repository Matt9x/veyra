"""Core durable exact-action approval; no model/renderer confirmation flags."""
from datetime import timedelta
import hashlib
import json
import uuid

from .durable_authority import AuthorityRefused,_json,_expiry


def validate_actual_args(args,args_digest):
    if type(args) is not dict:raise AuthorityRefused('APPROVAL_ACTUAL_ARGS_REQUIRED')
    try:raw=json.dumps(args,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode('utf-8')
    except (TypeError,ValueError) as exc:raise AuthorityRefused('INVALID_ACTUAL_ARGS') from exc
    if len(raw)>65536:raise AuthorityRefused('APPROVAL_ARGS_TOO_LARGE')
    if hashlib.sha256(raw).hexdigest()[:32]!=args_digest:raise AuthorityRefused('ARGS_DIGEST_MISMATCH')


class ExactApprovalService:
    def __init__(self,store):
        self.store=store
        with store._tx() as db:
            db.execute('''CREATE TABLE IF NOT EXISTS exact_approvals (
                request_id TEXT PRIMARY KEY,run_id TEXT NOT NULL,invocation_id TEXT UNIQUE NOT NULL,
                action TEXT NOT NULL,binding TEXT NOT NULL,expires_at TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'PENDING',decision TEXT,decided_at TEXT,consumed_at TEXT)''')

    @staticmethod
    def _record(row):
        action=json.loads(row['action']);binding=json.loads(row['binding'])
        return dict(request_id=row['request_id'],run_id=row['run_id'],**action,**binding,
                    expires_at=row['expires_at'],status=row['status'],decision=row['decision'])

    def _binding(self,db,run_id,holder,epoch,descriptor,profile_hash):
        _,task=self.store._run(db,run_id,holder,epoch)
        return dict(task_id=task['task_id'],workspace_id=task['workspace_id'],authority_revision=task['revision'],
            engine_generation=task['generation'],holder=holder,owner_epoch=epoch,
            descriptor_identity=hashlib.sha256(_json(descriptor).encode()).hexdigest(),
            descriptor_snapshot=descriptor,profile_hash=profile_hash)

    def request(self,run_id,holder,epoch,action,descriptor,profile_hash,ttl_seconds):
        validate_actual_args(action.get('actual_args'),action['args_digest'])
        with self.store._tx() as db:
            binding=self._binding(db,run_id,holder,epoch,descriptor,profile_hash)
            prior=db.execute('SELECT * FROM exact_approvals WHERE invocation_id=?',(action['invocation_id'],)).fetchone()
            if prior:
                if prior['action']!=_json(action) or prior['binding']!=_json(binding):raise AuthorityRefused('APPROVAL_BINDING_CHANGED')
                self._check_status(prior,require_allowed=False)
                return self._record(prior)
            reservation=self.store._bound_reservation(db,action['reservation_id'],run_id)
            owner=db.execute('SELECT * FROM owners WHERE task_id=?',(binding['task_id'],)).fetchone()
            expires=min(self.store.clock()+timedelta(seconds=ttl_seconds),_expiry(reservation['expires_at']),_expiry(owner['expires_at']))
            expiry=expires.strftime('%Y-%m-%dT%H:%M:%SZ')
            self.store._future(expiry)
            request_id='approval-'+uuid.uuid4().hex
            db.execute('INSERT INTO exact_approvals(request_id,run_id,invocation_id,action,binding,expires_at) VALUES (?,?,?,?,?,?)',
                (request_id,run_id,action['invocation_id'],_json(action),_json(binding),expiry))
            return self._record(db.execute('SELECT * FROM exact_approvals WHERE request_id=?',(request_id,)).fetchone())

    def _check_status(self,row,*,require_allowed):
        if row['status']=='CONSUMED':raise AuthorityRefused('APPROVAL_CONSUMED')
        if row['status']=='EXPIRED' or _expiry(row['expires_at'])<=self.store.clock():raise AuthorityRefused('APPROVAL_EXPIRED')
        if row['status']=='DENIED':raise AuthorityRefused('APPROVAL_DENIED')
        if require_allowed and row['status']!='ALLOWED':raise AuthorityRefused('APPROVAL_PENDING')

    def _bound_request(self,db,request_id,run_id,holder,epoch,descriptor=None,profile_hash=None):
        _,task=self.store._run(db,run_id,holder,epoch)
        row=db.execute('SELECT * FROM exact_approvals WHERE request_id=? AND run_id=?',(request_id,run_id)).fetchone()
        if not row:raise AuthorityRefused('APPROVAL_UNKNOWN')
        bound=json.loads(row['binding'])
        current=dict(task_id=task['task_id'],workspace_id=task['workspace_id'],authority_revision=task['revision'],
                     engine_generation=task['generation'],holder=holder,owner_epoch=epoch)
        if any(bound[k]!=v for k,v in current.items()):raise AuthorityRefused('APPROVAL_BINDING_CHANGED')
        if descriptor is not None and bound['descriptor_identity']!=hashlib.sha256(_json(descriptor).encode()).hexdigest():
            raise AuthorityRefused('APPROVAL_DESCRIPTOR_CHANGED')
        if profile_hash is not None and bound['profile_hash']!=profile_hash:raise AuthorityRefused('APPROVAL_POLICY_CHANGED')
        return row

    def expire_due(self,run_id,holder,epoch):
        """Only Core's clock and persisted no-dispatch fact can release an expiry."""
        with self.store._tx() as db:
            self.store._run(db,run_id,holder,epoch)
            rows=db.execute("SELECT * FROM exact_approvals WHERE run_id=? AND status IN ('PENDING','ALLOWED')",(run_id,)).fetchall()
            for row in rows:
                if _expiry(row['expires_at'])>self.store.clock():continue
                action=json.loads(row['action'])
                reservation=self.store._bound_reservation(db,action['reservation_id'],run_id)
                if reservation['started'] or reservation['settlement']:continue
                result=dict(reservation_id=action['reservation_id'],actual={k:0 for k in json.loads(reservation['bounds'])},
                    outcome_certainty='known',released=True,overrun=False,reason='CORE_APPROVAL_EXPIRED_NO_DISPATCH')
                db.execute("UPDATE exact_approvals SET status='EXPIRED' WHERE request_id=?",(row['request_id'],))
                db.execute('UPDATE reservations SET settlement=? WHERE reservation_id=?',(_json(result),action['reservation_id']))
                db.execute('UPDATE effect_bindings SET settled=1 WHERE invocation_id=?',(action['invocation_id'],))

    def list_for(self,run_id,holder,epoch):
        self.expire_due(run_id,holder,epoch)
        with self.store._tx() as db:
            self.store._run(db,run_id,holder,epoch)
            records=[]
            for row in db.execute('SELECT * FROM exact_approvals WHERE run_id=? ORDER BY rowid',(run_id,)):
                record=self._record(row)
                if row['status']!='CONSUMED' and _expiry(row['expires_at'])<=self.store.clock():record['status']='EXPIRED'
                reservation=self.store._bound_reservation(db,record['reservation_id'],run_id)
                record['reservation_bounds']=json.loads(reservation['bounds'])
                record['reservation_expires_at']=reservation['expires_at']
                records.append(record)
            return records

    def decide(self,request_id,decision,run_id,holder,epoch,descriptor,profile_hash):
        if decision not in ('allow','deny'):raise AuthorityRefused('INVALID_APPROVAL_DECISION')
        self.expire_due(run_id,holder,epoch)
        with self.store._tx() as db:
            row=self._bound_request(db,request_id,run_id,holder,epoch,descriptor,profile_hash)
            if row['status']=='CONSUMED':raise AuthorityRefused('APPROVAL_CONSUMED')
            if row['status']=='EXPIRED' or _expiry(row['expires_at'])<=self.store.clock():raise AuthorityRefused('APPROVAL_EXPIRED')
            if row['decision'] is not None:
                if row['decision']!=decision:raise AuthorityRefused('APPROVAL_DECISION_CONFLICT')
                return self._record(row)
            status='ALLOWED' if decision=='allow' else 'DENIED'
            db.execute('UPDATE exact_approvals SET status=?,decision=?,decided_at=? WHERE request_id=?',
                (status,decision,self.store.clock().isoformat(),request_id))
            if decision=='deny':
                action=json.loads(row['action']);reservation=self.store._bound_reservation(db,action['reservation_id'],run_id)
                if reservation['started']:raise AuthorityRefused('DISPATCH_ALREADY_STARTED')
                result=dict(reservation_id=action['reservation_id'],actual={k:0 for k in json.loads(reservation['bounds'])},
                    outcome_certainty='known',released=True,overrun=False,reason='CORE_APPROVAL_DENIED_BEFORE_DISPATCH')
                db.execute('UPDATE reservations SET settlement=? WHERE reservation_id=?',(_json(result),action['reservation_id']))
                db.execute('UPDATE effect_bindings SET settled=1 WHERE invocation_id=?',(action['invocation_id'],))
            return self._record(db.execute('SELECT * FROM exact_approvals WHERE request_id=?',(request_id,)).fetchone())

    def consume(self,request_id,action,run_id,holder,epoch,descriptor,profile_hash,*,defer_start=False):
        validate_actual_args(action.get('actual_args'),action['args_digest'])
        self.expire_due(run_id,holder,epoch)
        with self.store._tx() as db:
            row=self._bound_request(db,request_id,run_id,holder,epoch,descriptor,profile_hash)
            self._check_status(row,require_allowed=True)
            if row['action']!=_json(action):raise AuthorityRefused('APPROVAL_BINDING_CHANGED')
            if not defer_start:self.store._start_effect_tx(db,action['invocation_id'],run_id,holder,epoch)
            db.execute("UPDATE exact_approvals SET status='CONSUMED',consumed_at=? WHERE request_id=?",
                       (self.store.clock().isoformat(),request_id))
            return self._record(db.execute('SELECT * FROM exact_approvals WHERE request_id=?',(request_id,)).fetchone())

    def consumed_for(self,run_id,data):
        """A dispatch-time grant remains a fact when later reporting its outcome."""
        with self.store._tx() as db:
            row=db.execute("SELECT * FROM exact_approvals WHERE run_id=? AND invocation_id=? AND status='CONSUMED'",
                           (run_id,data['invocation_id'])).fetchone()
            if not row:return False
            action=json.loads(row['action'])
            return action['action']==data['tool'] and all(action[k]==data[k] for k in ('args_digest','binding_digest','effect_class'))
