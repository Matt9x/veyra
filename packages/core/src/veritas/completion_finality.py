"""One durable completion fence shared by native fact ingress and usage."""
import json
import uuid
from .durable_authority import AuthorityRefused,_json


def ensure(db):
    db.execute('CREATE TABLE IF NOT EXISTS native_completion_finality(invocation_id TEXT PRIMARY KEY,run_id TEXT NOT NULL,reservation_id TEXT NOT NULL,state TEXT NOT NULL,fact TEXT NOT NULL)')
    db.execute('CREATE TABLE IF NOT EXISTS native_generic_completion(invocation_id TEXT PRIMARY KEY,run_id TEXT NOT NULL,payload TEXT NOT NULL,result TEXT NOT NULL)')
    db.execute('CREATE TABLE IF NOT EXISTS native_generic_intents(invocation_id TEXT PRIMARY KEY,run_id TEXT NOT NULL,payload TEXT NOT NULL,nonce TEXT NOT NULL,phase TEXT NOT NULL)')


def raw_fact(data):
    return {key:data[key] for key in ('stdout_artifact_id','stderr_artifact_id','exit_code','status','capture_complete')}


def _registered_raw_fact(db,run,invocation,reservation,fact):
    """Project aliases from Core registrations, never from Guest hash claims."""
    required=('stdout_artifact_id','stderr_artifact_id','exit_code','status','capture_complete')
    if not exists(db,'native_artifacts') or set(fact)!=set(required):
        raise AuthorityRefused('COMPLETION_FACT_CONFLICT')
    streams=[]
    for stream in ('stdout','stderr'):
        row=db.execute('SELECT * FROM native_artifacts WHERE id=? AND run_id=?',
                       (fact[stream+'_artifact_id'],run)).fetchone()
        if not row:raise AuthorityRefused('COMPLETION_FACT_CONFLICT')
        artifact=json.loads(row['payload']);binding=json.loads(row['binding'])
        if (artifact.get('source_kind'),artifact.get('producer_kind'),artifact.get('stream'),
            artifact.get('source_invocation_id'),artifact.get('reservation_id'))!=(
                'command','dispatcher_raw',stream,invocation,reservation):
            raise AuthorityRefused('COMPLETION_FACT_CONFLICT')
        if artifact.get('process_ref') is None or artifact.get('verification_source')!='HOST_ATTESTED':
            raise AuthorityRefused('COMPLETION_FACT_CONFLICT')
        if (binding.get('run_id')!=run
            or _json({key:artifact.get(key) for key in binding})!=_json(binding)):
            raise AuthorityRefused('COMPLETION_FACT_CONFLICT')
        if (artifact.get('execution_exit_code'),artifact.get('execution_status'))!=(fact['exit_code'],fact['status']):
            raise AuthorityRefused('COMPLETION_FACT_CONFLICT')
        keys=('source_kind','producer_kind','stream','source_invocation_id','reservation_id',
              'sha256','size_bytes','capture_complete','execution_exit_code','execution_status','process_ref')
        if any(key not in artifact for key in keys):raise AuthorityRefused('COMPLETION_FACT_CONFLICT')
        streams.append(dict(binding=binding,stream_fact={key:artifact[key] for key in keys}))
    if streams[0]['stream_fact']['process_ref']!=streams[1]['stream_fact']['process_ref']:
        raise AuthorityRefused('COMPLETION_FACT_CONFLICT')
    return dict(exit_code=fact['exit_code'],status=fact['status'],
                capture_complete=fact['capture_complete'],streams=streams)


def _same_fact(db,run,invocation,reservation,old,fact):
    if _json(old)==_json(fact):return True
    # Generic payloads and uncertain provenance never gain a hash-only alias.
    if 'generic_effect' in old or 'generic_effect' in fact:return False
    return _json(_registered_raw_fact(db,run,invocation,reservation,old))==_json(_registered_raw_fact(db,run,invocation,reservation,fact))


def record(db,run,invocation,reservation,state,fact):
    ensure(db)
    prior=db.execute('SELECT * FROM native_completion_finality WHERE invocation_id=?',(invocation,)).fetchone()
    if prior and ((prior['run_id'],prior['reservation_id'],prior['state'])!=(run,reservation,state)
                  or not _same_fact(db,run,invocation,reservation,json.loads(prior['fact']),fact)):
        raise AuthorityRefused('COMPLETION_FACT_CONFLICT')
    # Records predating the shared fence are evidence, never silently discarded.
    process=db.execute('SELECT result,payload FROM native_process_results WHERE invocation_id=? AND run_id=?',(invocation,run)).fetchone() if exists(db,'native_process_results') else None
    if process:
        old=json.loads(process['result']);payload=json.loads(process['payload'])
        if old['state']!=state or not _same_fact(db,run,invocation,reservation,raw_fact(payload),fact):raise AuthorityRefused('COMPLETION_FACT_CONFLICT')
    matching_check=False
    if exists(db,'native_checks'):
        for row in db.execute('SELECT payload FROM native_checks WHERE run_id=?',(run,)):
            old=json.loads(row['payload'])
            if old['invocation_id']!=invocation:continue
            matching_check=True
            effect=db.execute('SELECT settled FROM effect_bindings WHERE invocation_id=? AND run_id=?',(invocation,run)).fetchone()
            old_state='KNOWN' if effect and effect['settled'] and old['capture_complete'] else 'UNKNOWN'
            if old_state!=state or not _same_fact(db,run,invocation,reservation,raw_fact(old),fact):raise AuthorityRefused('COMPLETION_FACT_CONFLICT')
    if not prior and not process and not matching_check and 'generic_effect' not in fact:
        effect=db.execute('SELECT settled FROM effect_bindings WHERE invocation_id=? AND run_id=?',(invocation,run)).fetchone()
        if effect and effect['settled']:raise AuthorityRefused('COMPLETION_SOURCE_UNPROVEN')
    if not prior:db.execute('INSERT INTO native_completion_finality VALUES(?,?,?,?,?)',(invocation,run,reservation,state,_json(fact)))


def exists(db,name):
    return db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",(name,)).fetchone() is not None


def refuse_generic(db,run,invocation):
    ensure(db)
    if db.execute('SELECT 1 FROM native_completion_finality WHERE invocation_id=? AND run_id=?',(invocation,run)).fetchone():
        raise AuthorityRefused('NATIVE_COMPLETION_FINAL')
    if exists(db,'native_process_results') and db.execute('SELECT 1 FROM native_process_results WHERE invocation_id=? AND run_id=?',(invocation,run)).fetchone():
        raise AuthorityRefused('NATIVE_PROCESS_RESULT_FINAL')
    if exists(db,'native_checks') and any(json.loads(row[0])['invocation_id']==invocation for row in db.execute('SELECT payload FROM native_checks WHERE run_id=?',(run,))):
        raise AuthorityRefused('NATIVE_COMPLETION_FINAL')


def known_usage(db,run,reservation):
    ensure(db)
    unknown=db.execute("SELECT * FROM native_completion_finality WHERE run_id=? AND reservation_id=? AND state!='KNOWN'",(run,reservation)).fetchall()
    native=False
    if exists(db,'native_process_results'):
        for row in db.execute('SELECT result FROM native_process_results WHERE run_id=? AND reservation_id=?',(run,reservation)):
            native=True
            if json.loads(row[0])['state']!='KNOWN':raise AuthorityRefused('COMPLETION_UNKNOWN')
    if not unknown:return
    if exists(db,'native_checks'):
        native=native or any(json.loads(row[0])['reservation_id']==reservation
                            for row in db.execute('SELECT payload FROM native_checks WHERE run_id=?',(run,)))
    for row in unknown:
        fact=json.loads(row['fact'])
        receipt=db.execute('SELECT payload,result FROM native_generic_completion WHERE invocation_id=? AND run_id=?',
                           (row['invocation_id'],run)).fetchone()
        intent=db.execute('SELECT phase FROM native_generic_intents WHERE invocation_id=? AND run_id=?',
                          (row['invocation_id'],run)).fetchone()
        effect=db.execute('SELECT settled,reservation_id FROM effect_bindings WHERE invocation_id=? AND run_id=?',
                          (row['invocation_id'],run)).fetchone()
        if (native or row['state']!='UNKNOWN' or not receipt or not intent or intent['phase']!='DONE'
            or not effect or effect['settled'] or effect['reservation_id']!=reservation
            or fact!=dict(generic_effect=json.loads(receipt['payload']))
            or json.loads(receipt['result'])['outcome']!='OUTCOME_UNKNOWN'):
            raise AuthorityRefused('COMPLETION_UNKNOWN')
    raise AuthorityRefused('EFFECT_NOT_SETTLED')


def generic_prior(db,run,data):
    ensure(db)
    prior=db.execute('SELECT * FROM native_generic_completion WHERE invocation_id=?',(data['invocation_id'],)).fetchone()
    if prior:
        if prior['run_id']!=run or prior['payload']!=_json(data):raise AuthorityRefused('COMPLETION_FACT_CONFLICT')
        return json.loads(prior['result'])
    intent=db.execute('SELECT * FROM native_generic_intents WHERE invocation_id=?',(data['invocation_id'],)).fetchone()
    if intent:
        if intent['run_id']!=run or intent['payload']!=_json(data):raise AuthorityRefused('COMPLETION_FACT_CONFLICT')
        raise AuthorityRefused('GENERIC_COMPLETION_RECOVERY_REQUIRED','Pending cross-database completion is not replayed')
    refuse_generic(db,run,data['invocation_id'])


def generic_begin(db,run,data):
    prior=generic_prior(db,run,data)
    if prior is not None:return prior,None
    nonce=uuid.uuid4().hex
    effect=db.execute('SELECT reservation_id FROM effect_bindings WHERE invocation_id=? AND run_id=?',(data['invocation_id'],run)).fetchone()
    record(db,run,data['invocation_id'],effect['reservation_id'],'PENDING',dict(generic_effect=data))
    db.execute('INSERT INTO native_generic_intents VALUES(?,?,?,?,?)',(data['invocation_id'],run,_json(data),nonce,'PENDING'))
    return None,nonce


def generic_record(db,run,data,result,nonce):
    intent=db.execute('SELECT * FROM native_generic_intents WHERE invocation_id=?',(data['invocation_id'],)).fetchone()
    if not intent or (intent['run_id'],intent['payload'],intent['nonce'],intent['phase'])!=(run,_json(data),nonce,'PENDING'):raise AuthorityRefused('GENERIC_COMPLETION_INTENT_CONFLICT')
    effect=db.execute('SELECT * FROM effect_bindings WHERE invocation_id=? AND run_id=?',(data['invocation_id'],run)).fetchone()
    state='KNOWN' if result['settlement_state']=='SETTLED' and result['outcome'] in ('applied','not_applied') else 'UNKNOWN'
    changed=db.execute("UPDATE native_completion_finality SET state=? WHERE invocation_id=? AND run_id=? AND reservation_id=? AND state='PENDING' AND fact=?",(state,data['invocation_id'],run,effect['reservation_id'],_json(dict(generic_effect=data)))).rowcount
    if changed!=1:raise AuthorityRefused('GENERIC_COMPLETION_INTENT_CONFLICT')
    if state=='KNOWN':
        content=json.loads(effect['content'])
        if data.get('read_result') is not None:
            if 'read_result' in content and content['read_result']!=data['read_result']:raise AuthorityRefused('SETTLEMENT_CONFLICT')
            content['read_result']=data['read_result']
        db.execute('UPDATE effect_bindings SET settled=1,content=? WHERE invocation_id=? AND run_id=?',(_json(content),data['invocation_id'],run))
    db.execute('INSERT INTO native_generic_completion VALUES(?,?,?,?)',(data['invocation_id'],run,_json(data),_json(result)))
    db.execute("UPDATE native_generic_intents SET phase='DONE' WHERE invocation_id=? AND nonce=?",(data['invocation_id'],nonce))
