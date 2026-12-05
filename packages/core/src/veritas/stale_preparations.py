"""Native-only terminal overlay; original approvals remain immutable facts."""
import json,hashlib
from .durable_authority import AuthorityRefused,_json

def ensure(db):
    db.execute('CREATE TABLE IF NOT EXISTS native_stale_preparations(invocation_id TEXT PRIMARY KEY,request_id TEXT UNIQUE NOT NULL,run_id TEXT NOT NULL,reservation_id TEXT NOT NULL,proof TEXT NOT NULL)')

def guard(db,run,invocation):
    ensure(db)
    row=db.execute('SELECT * FROM native_stale_preparations WHERE invocation_id=?',(invocation,)).fetchone()
    if row:
        if row['run_id']!=run:raise AuthorityRefused('HOST_PREPARATION_BINDING_CHANGED')
        raise AuthorityRefused('APPROVAL_STALE')

def overlay(store,run,records):
    with store._tx() as db:
        ensure(db)
        proofs={r['request_id']:json.loads(r['proof']) for r in db.execute('SELECT * FROM native_stale_preparations WHERE run_id=?',(run,))}
    return [dict(record,status='STALE',stale_release=proofs[record['request_id']]) if record['request_id'] in proofs else dict(record,stale_release=None) for record in records]

def release_if_changed(store,run,holder,epoch,data,descriptor,admission):
    """No caller state/amount: only original persisted no-dispatch bindings qualify."""
    with store._tx() as db:
        from .host_restrictions import ensure as restriction_tables
        restriction_tables(db);ensure(db);guard(db,run,data['invocation_id'])
        prepared=db.execute('SELECT * FROM native_host_restrictions WHERE invocation_id=? AND run_id=?',(data['invocation_id'],run)).fetchone()
        if prepared is None:return
        original=json.loads(prepared['payload']);action={k:data[k] for k in ('reservation_id','invocation_id','action','actual_args','args_digest','binding_digest','effect_class')}
        if original['action']!=action:raise AuthorityRefused('HOST_PREPARATION_BINDING_CHANGED')
        if original['descriptor']==descriptor and original['admission']==admission:return
        _,task=store._run(db,run,holder,epoch,settlement=True)
        current=dict(task_id=task['task_id'],run_id=run,holder=holder,owner_epoch=epoch,authority_revision=task['revision'],engine_generation=task['generation'])
        if any(original[k]!=v for k,v in current.items()):raise AuthorityRefused('STALE_NO_DISPATCH_PROOF_REQUIRED')
        approval=db.execute('SELECT * FROM exact_approvals WHERE invocation_id=? AND run_id=?',(data['invocation_id'],run)).fetchone()
        effect=db.execute('SELECT * FROM effect_bindings WHERE invocation_id=? AND run_id=?',(data['invocation_id'],run)).fetchone()
        reservation=store._bound_reservation(db,data['reservation_id'],run)
        if not approval or not effect or approval['status'] not in ('PENDING','ALLOWED') or approval['consumed_at'] is not None:raise AuthorityRefused('STALE_NO_DISPATCH_PROOF_REQUIRED')
        approved=json.loads(approval['action']);binding=json.loads(approval['binding'])
        if approved!=action or effect['reservation_id']!=data['reservation_id'] or json.loads(effect['content'])!={k:v for k,v in action.items() if k!='reservation_id'}:raise AuthorityRefused('STALE_NO_DISPATCH_PROOF_REQUIRED')
        expected=dict(task_id=task['task_id'],workspace_id=task['workspace_id'],authority_revision=task['revision'],engine_generation=task['generation'],holder=holder,owner_epoch=epoch)
        if any(binding[k]!=v for k,v in expected.items()):raise AuthorityRefused('STALE_NO_DISPATCH_PROOF_REQUIRED')
        receipt=json.loads(prepared['receipt']);snapshot=binding['descriptor_snapshot']
        if hashlib.sha256(_json(snapshot).encode()).hexdigest()!=binding['descriptor_identity'] or {k:v for k,v in snapshot.items() if k not in ('host_restriction','resource_admission')}!=original['descriptor']:raise AuthorityRefused('STALE_NO_DISPATCH_PROOF_REQUIRED')
        if snapshot.get('host_restriction')!=receipt or snapshot.get('resource_admission')!=dict(original['admission'],requires_exact_approval=True):raise AuthorityRefused('STALE_NO_DISPATCH_PROOF_REQUIRED')
        if reservation['owner_epoch']!=epoch or reservation['started'] or reservation['started_at'] is not None or reservation['settlement'] or effect['settled']:raise AuthorityRefused('STALE_NO_DISPATCH_PROOF_REQUIRED')
        from .completion_finality import ensure as completion_tables
        completion_tables(db)
        if db.execute('SELECT 1 FROM native_completion_finality WHERE invocation_id=?',(data['invocation_id'],)).fetchone():raise AuthorityRefused('STALE_NO_DISPATCH_PROOF_REQUIRED')
        if db.execute('SELECT 1 FROM native_generic_intents WHERE invocation_id=?',(data['invocation_id'],)).fetchone():raise AuthorityRefused('STALE_NO_DISPATCH_PROOF_REQUIRED')
        if db.execute('SELECT 1 FROM native_process_results WHERE invocation_id=?',(data['invocation_id'],)).fetchone():raise AuthorityRefused('STALE_NO_DISPATCH_PROOF_REQUIRED')
        if any(json.loads(row[0])['invocation_id']==data['invocation_id'] for row in db.execute('SELECT payload FROM native_checks WHERE run_id=?',(run,))):raise AuthorityRefused('STALE_NO_DISPATCH_PROOF_REQUIRED')
        actual={key:0 for key in json.loads(reservation['bounds'])}
        proof=dict(request_id=approval['request_id'],prepared_invocation_id=receipt['prepared_invocation_id'],run_id=run,invocation_id=data['invocation_id'],reservation_id=data['reservation_id'],args_digest=action['args_digest'],binding_digest=action['binding_digest'],descriptor_identity=binding['descriptor_identity'],state='STALE',reason='CORE_PREPARED_STALE_NO_DISPATCH',outcome_certainty='known',released=True,actual=actual,origin='CORE',**expected)
        db.execute('INSERT INTO native_stale_preparations VALUES(?,?,?,?,?)',(data['invocation_id'],approval['request_id'],run,data['reservation_id'],_json(proof)))
        settlement=dict(reservation_id=data['reservation_id'],actual=actual,outcome_certainty='known',released=True,overrun=False,reason=proof['reason'])
        db.execute('UPDATE reservations SET settlement=? WHERE reservation_id=?',(_json(settlement),data['reservation_id']))
        db.execute('UPDATE effect_bindings SET settled=1 WHERE invocation_id=? AND run_id=?',(data['invocation_id'],run))
    raise AuthorityRefused('APPROVAL_STALE')
