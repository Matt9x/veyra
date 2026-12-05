"""Core-owned job identities and host-attested lifecycle; never OS execution."""
from datetime import datetime
import json
import uuid

from .durable_authority import AuthorityRefused, _json
from .native_process import NativeProcessService
from .completion_finality import record


def phase_pair(acceptance, plan, fact, phase):
    if fact['phase'] != phase:raise AuthorityRefused('PHASE_ORDER')
    NativeProcessService._ref(plan,fact['process_ref'])
    pairs=[];bodies=[]
    for stream in ('stdout','stderr'):
        item,body=acceptance._read(fact[stream+'_artifact_id'],'command',stream)
        pairs.append(item);bodies.append(body)
    complete=all(p['capture_complete'] for p in pairs)
    if complete!=fact['capture_complete']:raise AuthorityRefused('PROCESS_CAPTURE_CONFLICT')
    if fact['status'] in ('SUCCEEDED','FAILED') and (type(fact['exit_code']) is not int or (fact['status']=='SUCCEEDED')!=(fact['exit_code']==0)):
        raise AuthorityRefused('PROCESS_STATUS_EXIT_CONFLICT')
    known=complete and fact['stop_reason']=='normal_exit' and fact['reclaimed'] and type(fact['exit_code']) is int and fact['status'] in ('SUCCEEDED','FAILED')
    return pairs,bodies,known


class NativeJobService:
    def __init__(self,store,acceptance,contract):
        self.store,self.acceptance,self.contract=store,acceptance,contract
        self.instance=uuid.uuid4().hex
        with store._tx() as db:
            db.execute('CREATE TABLE IF NOT EXISTS native_jobs(job_id TEXT PRIMARY KEY,run_id TEXT,invocation_id TEXT UNIQUE,reservation_id TEXT,payload TEXT,instance TEXT,state TEXT,observed INTEGER,result TEXT)')
            db.execute('CREATE TABLE IF NOT EXISTS native_job_receipts(run_id TEXT,idem TEXT,payload TEXT,result TEXT,PRIMARY KEY(run_id,idem))')
            db.execute('CREATE TABLE IF NOT EXISTS native_job_controls(invocation_id TEXT PRIMARY KEY,run_id TEXT,reservation_id TEXT,payload TEXT,result TEXT)')

    def _prior(self,db,run,data):
        row=db.execute('SELECT * FROM native_job_receipts WHERE run_id=? AND idem=?',(run,data['idempotency_key'])).fetchone()
        if row:
            if row['payload']!=_json(data):raise AuthorityRefused('JOB_RESULT_CONFLICT')
            return json.loads(row['result'])

    def _save(self,db,run,data,result):
        db.execute('INSERT INTO native_job_receipts VALUES(?,?,?,?)',(run,data['idempotency_key'],_json(data),_json(result)))
        return result

    def _job(self,db,run,data):
        row=db.execute('SELECT * FROM native_jobs WHERE job_id=?',(data['job_id'],)).fetchone()
        if not row:raise AuthorityRefused('JOB_UNKNOWN')
        if row['run_id']!=run:raise AuthorityRefused('JOB_TASK_MISMATCH')
        payload=json.loads(row['payload'])
        if data['attempt_id']!=payload['attempt_id']:raise AuthorityRefused('JOB_BINDING_MISMATCH')
        return row,payload

    def started(self,run,holder,epoch,data):
        if self.contract is None:raise AuthorityRefused('JOB_CONTRACT_REQUIRED')
        with self.store._tx() as db:
            _,task=self.store._run(db,run,holder,epoch)
            prior=self._prior(db,run,data)
            if prior:return prior
            row=db.execute('SELECT * FROM resource_intents WHERE invocation_id=? AND run_id=?',(data['invocation_id'],run)).fetchone()
            if not row:raise AuthorityRefused('JOB_INTENT_REQUIRED')
            intent=json.loads(row['payload']);action=intent['action']
            if (intent['task_id'],intent['authority_revision'],intent['engine_generation'],intent['holder'],intent['owner_epoch'])!=(task['task_id'],task['revision'],task['generation'],holder,epoch):raise AuthorityRefused('JOB_OWNER_BINDING_MISMATCH')
            if action['action']!='job_start' or action['effect_class']!='NON_IDEMPOTENT_COMMAND':raise AuthorityRefused('JOB_DESCRIPTOR_REQUIRED')
            for key in ('reservation_id','args_digest','binding_digest','actual_args'):
                if _json(action[key])!=_json(data[key]):raise AuthorityRefused('JOB_BINDING_MISMATCH')
            budget=self.store._bound_reservation(db,data['reservation_id'],run)
            if json.loads(budget['content'])['action_class']!='tool_call':raise AuthorityRefused('JOB_TOOL_RESERVATION_REQUIRED')
            effect=db.execute('SELECT * FROM effect_bindings WHERE invocation_id=?',(data['invocation_id'],)).fetchone()
            if not budget['started'] or budget['settlement'] or budget['owner_epoch']!=epoch or not effect or effect['settled']:raise AuthorityRefused('JOB_NOT_STARTED')
            NativeProcessService._ref(intent['admission']['process_plan'],data['process_ref'])
            if db.execute('SELECT 1 FROM native_jobs WHERE invocation_id=?',(data['invocation_id'],)).fetchone():raise AuthorityRefused('JOB_ALREADY_STARTED')
            if db.execute("SELECT COUNT(*) FROM native_jobs WHERE run_id=? AND state='RUNNING'",(run,)).fetchone()[0]>=self.contract['max_live_jobs']:raise AuthorityRefused('JOB_LIMIT')
            if db.execute('SELECT COUNT(*) FROM native_jobs WHERE run_id=?',(run,)).fetchone()[0]>=self.contract['max_total_jobs']:raise AuthorityRefused('JOB_LIMIT')
            job='job-'+uuid.uuid4().hex
            payload=dict(data,intent=intent,owner_epoch=epoch,engine_generation=task['generation'])
            db.execute('INSERT INTO native_jobs VALUES(?,?,?,?,?,?,?,?,?)',(job,run,data['invocation_id'],data['reservation_id'],_json(payload),self.instance,'RUNNING',0,None))
            result=dict(job_id=job,run_id=run,invocation_id=data['invocation_id'],reservation_id=data['reservation_id'],state='RUNNING',reservation_held=True,observed_output_bytes=0)
            return self._save(db,run,data,result)

    def alive(self,run,holder,epoch,data):
        with self.store._tx() as db:
            self.store._run(db,run,holder,epoch)
            prior=self._prior(db,run,data)
            if prior:return prior
            row,payload=self._job(db,run,data)
            if row['state']!='RUNNING' or row['instance']!=self.instance:raise AuthorityRefused('JOB_RESTART_UNKNOWN')
            if data['process_ref']!=payload['process_ref'] or payload['owner_epoch']!=epoch:raise AuthorityRefused('JOB_BINDING_MISMATCH')
            budget=self.store._bound_reservation(db,row['reservation_id'],run)
            elapsed=(self.store.clock()-datetime.fromisoformat(budget['started_at'])).total_seconds()
            if elapsed>self.contract['max_lifetime_s']:raise AuthorityRefused('JOB_LIFETIME_EXCEEDED')
            observed=data['observed_output_bytes']
            if observed<row['observed']:raise AuthorityRefused('JOB_OBSERVATION_REGRESSION')
            db.execute('UPDATE native_jobs SET observed=? WHERE job_id=?',(observed,row['job_id']))
            return self._save(db,run,data,dict(job_id=row['job_id'],run_id=run,invocation_id=row['invocation_id'],reservation_id=row['reservation_id'],state='RUNNING',reservation_held=True,observed_output_bytes=observed))

    def terminal(self,run,holder,epoch,data):
        with self.store._tx() as db:
            _,task=self.store._run(db,run,holder,epoch,settlement=True)
            prior=self._prior(db,run,data)
            if prior:return prior
            row,payload=self._job(db,run,data)
            intent=payload['intent']
            if (intent['task_id'],intent['authority_revision'],intent['engine_generation'],intent['holder'],intent['owner_epoch'])!=(task['task_id'],task['revision'],task['generation'],holder,epoch):raise AuthorityRefused('JOB_OWNER_BINDING_MISMATCH')
            current=db.execute('SELECT payload FROM resource_intents WHERE invocation_id=? AND run_id=?',(row['invocation_id'],run)).fetchone()
            if not current or json.loads(current[0])!=intent:raise AuthorityRefused('JOB_INTENT_BINDING_MISMATCH')
            fact=data['terminal']
            if fact['process_ref']!=payload['process_ref'] or epoch!=payload['owner_epoch']:raise AuthorityRefused('JOB_BINDING_MISMATCH')
            pairs,_,known=phase_pair(self.acceptance,payload['intent']['admission']['process_plan'],fact,'terminal')
            known=known and row['instance']==self.instance
            if row['result']:raise AuthorityRefused('JOB_TERMINAL_CONFLICT')
            budget=self.store._bound_reservation(db,row['reservation_id'],run)
            if budget['settlement']:raise AuthorityRefused('JOB_RESULT_AFTER_USAGE_SETTLEMENT')
            canonical=dict(job_id=row['job_id'],terminal=fact,artifacts=pairs)
            record(db,run,row['invocation_id'],row['reservation_id'],'KNOWN' if known else 'UNKNOWN',canonical)
            result=dict(result_id='job-result-'+uuid.uuid4().hex,run_id=run,invocation_id=row['invocation_id'],reservation_id=row['reservation_id'],state='KNOWN' if known else 'UNKNOWN',effect_closed=known,scope_state='UNPROVEN',verification_source='HOST_ATTESTED',output_bytes_floor=max(row['observed'],sum(p['size_bytes'] for p in pairs)))
            if known:db.execute('UPDATE effect_bindings SET settled=1 WHERE invocation_id=?',(row['invocation_id'],))
            db.execute('UPDATE native_jobs SET state=?,result=?,payload=? WHERE job_id=?',(result['state'],_json(result),_json(dict(payload,terminal=data['terminal'],raw_pair=pairs)),row['job_id']))
            return self._save(db,run,data,result)

    def control(self,run,action,args):
        if self.contract is None:raise AuthorityRefused('JOB_CONTRACT_REQUIRED')
        with self.store._tx() as db:
            if action=='job_list':
                if args:raise AuthorityRefused('JOB_CONTROL_ARGUMENTS')
            else:
                fields={'job_id'}|({'offset','max_bytes'} if action=='job_output' else set())
                if not set(args)<=fields or 'job_id' not in args:raise AuthorityRefused('JOB_CONTROL_ARGUMENTS')
                if type(args['job_id']) is not str:raise AuthorityRefused('JOB_OPAQUE_ID_REQUIRED')
                if action=='job_output' and (type(args.get('offset',0)) is not int or args.get('offset',0)<0 or type(args.get('max_bytes',1024)) is not int or not 0<args.get('max_bytes',1024)<=8192):raise AuthorityRefused('JOB_CONTROL_ARGUMENTS')
                row=db.execute('SELECT run_id FROM native_jobs WHERE job_id=?',(args['job_id'],)).fetchone()
                if not row or row['run_id']!=run:raise AuthorityRefused('JOB_TASK_MISMATCH')

    def control_result(self,run,holder,epoch,data):
        with self.store._tx() as db:
            _,task=self.store._run(db,run,holder,epoch,settlement=True)
            prior=self._prior(db,run,data)
            if prior:return prior
            job,original=self._job(db,run,data)
            if data['process_ref']!=original['process_ref']:raise AuthorityRefused('JOB_BINDING_MISMATCH')
            row=db.execute('SELECT payload FROM resource_intents WHERE invocation_id=? AND run_id=?',(data['invocation_id'],run)).fetchone()
            if not row:raise AuthorityRefused('JOB_CONTROL_INTENT_REQUIRED')
            intent=json.loads(row[0]);action=intent['action']
            if action['action']!='job_kill' or action['effect_class']!='NON_IDEMPOTENT_COMMAND' or action['actual_args']!={'job_id':job['job_id']}:raise AuthorityRefused('JOB_CONTROL_BINDING_MISMATCH')
            if (intent['task_id'],intent['authority_revision'],intent['engine_generation'],intent['holder'],intent['owner_epoch'])!=(task['task_id'],task['revision'],task['generation'],holder,epoch):raise AuthorityRefused('JOB_OWNER_BINDING_MISMATCH')
            for key in ('reservation_id','args_digest','binding_digest','actual_args'):
                if action[key]!=data[key]:raise AuthorityRefused('JOB_CONTROL_BINDING_MISMATCH')
            budget=self.store._bound_reservation(db,data['reservation_id'],run)
            effect=db.execute('SELECT * FROM effect_bindings WHERE invocation_id=? AND run_id=?',(data['invocation_id'],run)).fetchone()
            if not budget['started'] or budget['owner_epoch']!=epoch or budget['settlement'] or not effect or effect['settled'] or effect['reservation_id']!=data['reservation_id']:raise AuthorityRefused('JOB_CONTROL_NOT_STARTED')
            terminal=original.get('terminal')
            # This closes only the separately authorized control. The original
            # cancelled process remains UNKNOWN and keeps its start reservation.
            known=bool(job['state']=='UNKNOWN' and terminal and terminal['stop_reason']=='cancelled' and terminal['reclaimed'] and terminal['process_ref']==data['process_ref'] and original['owner_epoch']==epoch and job['instance']==self.instance)
            fact=dict(job_control=data,original_job=original,original_result=json.loads(job['result']) if job['result'] else None,intent=intent)
            record(db,run,data['invocation_id'],data['reservation_id'],'KNOWN' if known else 'UNKNOWN',fact)
            result=dict(result_id='job-control-'+uuid.uuid4().hex,run_id=run,invocation_id=data['invocation_id'],reservation_id=data['reservation_id'],state='KNOWN' if known else 'UNKNOWN',effect_closed=known,scope_state='UNPROVEN',verification_source='HOST_ATTESTED',output_bytes_floor=0)
            if known:db.execute('UPDATE effect_bindings SET settled=1 WHERE invocation_id=?',(data['invocation_id'],))
            db.execute('INSERT INTO native_job_controls VALUES(?,?,?,?,?)',(data['invocation_id'],run,data['reservation_id'],_json(fact),_json(result)))
            return self._save(db,run,data,result)

    def output_floor(self,run,reservation):
        with self.store._tx() as db:
            row=db.execute('SELECT result FROM native_jobs WHERE run_id=? AND reservation_id=?',(run,reservation)).fetchone()
            result=json.loads(row[0]) if row and row[0] else None
            return result['output_bytes_floor'] if result and result['state']=='KNOWN' else 0
