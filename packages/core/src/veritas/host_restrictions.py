"""Host-only immutable deny-only invocation restrictions."""
import hashlib,json
from .durable_authority import AuthorityRefused,_json

def ensure(db):
    db.execute('CREATE TABLE IF NOT EXISTS native_host_restrictions(invocation_id TEXT PRIMARY KEY,idempotency_key TEXT UNIQUE NOT NULL,run_id TEXT NOT NULL,payload TEXT NOT NULL,receipt TEXT NOT NULL)')

def prepare(store,run,holder,epoch,data,descriptor,admission):
    with store._tx() as db:
        _,task=store._run(db,run,holder,epoch)
        reservation=store._bound_reservation(db,data['reservation_id'],run)
        ensure(db)
        action={k:data[k] for k in ('reservation_id','invocation_id','action','actual_args','args_digest','binding_digest','effect_class')}
        content=dict(action=action,descriptor=descriptor,admission=admission,task_id=task['task_id'],run_id=run,holder=holder,owner_epoch=epoch,authority_revision=task['revision'],engine_generation=task['generation'])
        rows=db.execute('SELECT * FROM native_host_restrictions WHERE invocation_id=? OR idempotency_key=?',(data['invocation_id'],data['idempotency_key'])).fetchall()
        if rows:
            if len(rows)!=1 or rows[0]['run_id']!=run or rows[0]['payload']!=_json(content):raise AuthorityRefused('HOST_PREPARATION_CONFLICT')
            return json.loads(rows[0]['receipt'])
        if reservation['owner_epoch']!=epoch or reservation['started'] or reservation['settlement']:raise AuthorityRefused('HOST_PREPARATION_NOT_PENDING')
        receipt=dict(prepared_invocation_id='prepared-'+hashlib.sha256(_json(content).encode()).hexdigest(),run_id=run,invocation_id=data['invocation_id'],reservation_id=data['reservation_id'],require_exact_approval=True,args_digest=data['args_digest'],binding_digest=data['binding_digest'])
        db.execute('INSERT INTO native_host_restrictions VALUES(?,?,?,?,?)',(data['invocation_id'],data['idempotency_key'],run,_json(content),_json(receipt)))
        return receipt

def restrict(store,run,data,descriptor,admission):
    with store._tx() as db:
        ensure(db)
        row=db.execute('SELECT * FROM native_host_restrictions WHERE invocation_id=?',(data['invocation_id'],)).fetchone()
        if not row:return descriptor,admission
        content=json.loads(row['payload'])
        action={k:data[k] for k in ('reservation_id','invocation_id','action','actual_args','args_digest','binding_digest','effect_class')}
        if row['run_id']!=run or content['action']!=action or content['descriptor']!=descriptor or content['admission']!=admission:raise AuthorityRefused('HOST_PREPARATION_BINDING_CHANGED')
        return dict(descriptor,host_restriction=json.loads(row['receipt'])),dict(admission,requires_exact_approval=True)

def validate_binding(store,run,data):
    """Reject an altered prepared request before claim or no-dispatch release."""
    with store._tx() as db:
        ensure(db)
        row=db.execute('SELECT * FROM native_host_restrictions WHERE invocation_id=?',(data['invocation_id'],)).fetchone()
        if row is None:return
        action={k:data[k] for k in ('reservation_id','invocation_id','action','actual_args','args_digest','binding_digest','effect_class')}
        if row['run_id']!=run or json.loads(row['payload'])['action']!=action:raise AuthorityRefused('HOST_PREPARATION_BINDING_CHANGED')
        from .stale_preparations import guard
        guard(db,run,data['invocation_id'])
