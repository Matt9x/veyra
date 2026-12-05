"""Named host-attested process facts; no goal/evidence or file-safety verdict."""
import json
import os
from pathlib import Path
import uuid

from .durable_authority import AuthorityRefused,_json


class NativeProcessService:
    def __init__(self,store,acceptance):
        self.store,self.acceptance=store,acceptance
        with store._tx() as db:
            db.execute('CREATE TABLE IF NOT EXISTS native_process_results(invocation_id TEXT PRIMARY KEY,run_id TEXT,reservation_id TEXT,payload TEXT,result TEXT)')

    def _intent(self,db,run,reservation,invocation):
        row=db.execute('SELECT * FROM resource_intents WHERE invocation_id=?',(invocation,)).fetchone()
        if not row or row['run_id']!=run or row['reservation_id']!=reservation:raise AuthorityRefused('PROCESS_INTENT_REQUIRED')
        intent=json.loads(row['payload']);action=intent['action']
        effect=db.execute('SELECT * FROM effect_bindings WHERE invocation_id=? AND run_id=?',(invocation,run)).fetchone()
        budget=self.store._bound_reservation(db,reservation,run)
        if not effect or effect['reservation_id']!=reservation or not budget['started'] or budget['owner_epoch']!=intent['owner_epoch']:raise AuthorityRefused('PROCESS_NOT_STARTED')
        if json.loads(budget['content'])['action_class']=='sdk_callback' or action['action'] in ('run_code','sdk.run_code') or action['action'].startswith('sdk.'):
            raise AuthorityRefused('SDK_PROCESS_COMPLETION_FORBIDDEN')
        plan=intent['admission']['process_plan']
        if plan is None or plan['kind'] not in ('owned_command','plugin_hook') or action['effect_class'] not in ('IDEMPOTENT_COMMAND','NON_IDEMPOTENT_COMMAND'):
            raise AuthorityRefused('OWNED_COMMAND_DESCRIPTOR_REQUIRED')
        if action['action']=='job_start':raise AuthorityRefused('JOB_LIFECYCLE_REQUIRED')
        return intent,budget

    @staticmethod
    def _ref(plan,ref):
        expected=plan['execution_argv'];actual=ref['execution_argv']
        if len(expected)!=len(actual) or expected[1:]!=actual[1:] or os.path.normcase(str(Path(expected[0]).resolve()))!=os.path.normcase(str(Path(actual[0]).resolve())):
            raise AuthorityRefused('PROCESS_EXECUTION_BINDING_MISMATCH')
        if os.path.normcase(str(Path(ref['execution_cwd']).resolve()))!=os.path.normcase(plan['execution_cwd']):raise AuthorityRefused('PROCESS_EXECUTION_BINDING_MISMATCH')
        if type(ref['owned_pid']) is not int or ref['owned_pid']<=0 or ref['ownership_mechanism'] not in ('windows_job','process_group'):raise AuthorityRefused('OWNED_PROCESS_REQUIRED')

    @staticmethod
    def _isolated_ref(admission,ref):
        """An isolated process is checked against the admitted plan, not the host plan.

        The interpreter is the dedicated copy and the cwd is the staging root; the host plan
        names neither. Ownership is still a Windows Job Object, which is what `ProcessRef`
        records, and the AppContainer is an additional property carried in the receipt.
        """
        expected=admission['execution_argv'];actual=ref['execution_argv']
        if len(expected)!=len(actual) or list(expected)!=list(actual):
            raise AuthorityRefused('ISOLATION_PROCESS_ARGV_MISMATCH')
        if os.path.normcase(str(Path(ref['execution_cwd']).resolve()))!=os.path.normcase(str(Path(admission['execution_cwd']).resolve())):
            raise AuthorityRefused('ISOLATION_PROCESS_CWD_MISMATCH')
        if type(ref['owned_pid']) is not int or ref['owned_pid']<=0 or ref['ownership_mechanism'] not in ('windows_job','process_group'):
            raise AuthorityRefused('OWNED_PROCESS_REQUIRED')

    def validate_registration(self,db,run,data):
        intent,_=self._intent(db,run,data['reservation_id'],data['source_invocation_id'])
        if data['process_ref'] is None:raise AuthorityRefused('PROCESS_REF_REQUIRED')
        isolated=intent['admission'].get('isolation_required',False)
        if isolated and not data.get('isolation_admission_id'):
            raise AuthorityRefused('ISOLATION_ADMISSION_REQUIRED')
        if data.get('isolation_admission_id') is not None:
            service=getattr(self.acceptance,'isolation_service',None)
            if service is None or not service.enabled:raise AuthorityRefused('ISOLATION_POLICY_NOT_CONFIGURED')
            admission=service.validate_source(db,run,data['isolation_admission_id'],
                                              data['source_invocation_id'],data['reservation_id'],
                                              allow_consumed=isolated)
            self._isolated_ref(admission,data['process_ref'])
            if isolated and data['process_ref']['ownership_mechanism']!='windows_job':
                raise AuthorityRefused('ISOLATION_WINDOWS_JOB_REQUIRED')
            return
        self._ref(intent['admission']['process_plan'],data['process_ref'])

    def submit(self,run,holder,epoch,data):
        with self.store._tx() as db:
            _,task=self.store._run(db,run,holder,epoch,settlement=True)
            intent,budget=self._intent(db,run,data['reservation_id'],data['invocation_id'])
            if (intent['task_id'],intent['authority_revision'],intent['engine_generation'],intent['holder'],intent['owner_epoch'])!=(task['task_id'],task['revision'],task['generation'],holder,epoch):raise AuthorityRefused('PROCESS_OWNER_BINDING_MISMATCH')
            for field in ('args_digest','binding_digest','actual_args'):
                if _json(data[field])!=_json(intent['action'][field]):raise AuthorityRefused('PROCESS_ACTION_BINDING_MISMATCH')
            isolated=intent['admission'].get('isolation_required',False)
            if isolated and not data.get('isolation_admission_id'):
                raise AuthorityRefused('ISOLATION_ADMISSION_REQUIRED')
            admission=None
            if data.get('isolation_admission_id') is not None:
                service=getattr(self.acceptance,'isolation_service',None)
                if service is None or not service.enabled:raise AuthorityRefused('ISOLATION_POLICY_NOT_CONFIGURED')
                admission=service.validate_source(db,run,data['isolation_admission_id'],
                                                  data['invocation_id'],data['reservation_id'],
                                                  allow_consumed=isolated)
                self._isolated_ref(admission,data['process_ref'])
            else:
                self._ref(intent['admission']['process_plan'],data['process_ref'])
            binding=dict(task_id=task['task_id'],run_id=run,workspace_id=task['workspace_id'],authority_revision=task['revision'],engine_generation=task['generation'],holder=holder,owner_epoch=epoch,authority_digest=self.acceptance._binding_digest(task))
            pair=[]
            for stream,key in (('stdout','stdout_artifact_id'),('stderr','stderr_artifact_id')):
                artifact,_=self.acceptance._artifact(db,run,data[key],binding,require_complete=False)
                if (artifact['source_kind'],artifact['stream'],artifact['source_invocation_id'],artifact['reservation_id'])!=('command',stream,data['invocation_id'],data['reservation_id']):raise AuthorityRefused('PROCESS_RAW_PAIR_MISMATCH')
                if artifact['process_ref']!=data['process_ref'] or (artifact['execution_exit_code'],artifact['execution_status'])!=(data['exit_code'],data['status']):raise AuthorityRefused('PROCESS_RAW_PAIR_MISMATCH')
                if isolated and artifact['isolation_admission_id']!=data['isolation_admission_id']:
                    raise AuthorityRefused('ISOLATION_ARTIFACT_MISMATCH')
                pair.append(artifact)
            complete=all(a['capture_complete'] for a in pair)
            if data['capture_complete']!=complete:raise AuthorityRefused('PROCESS_CAPTURE_CONFLICT')
            if data['status'] in ('SUCCEEDED','FAILED') and (type(data['exit_code']) is not int or (data['status']=='SUCCEEDED')!=(data['exit_code']==0)):raise AuthorityRefused('PROCESS_STATUS_EXIT_CONFLICT')
            known=complete and data['stop_reason']=='normal_exit' and data['reclaimed'] and type(data['exit_code']) is int and data['status'] in ('SUCCEEDED','FAILED')
            payload=dict(data,**binding,source_qualification=intent['source_qualification'],action=intent['action'],descriptor=intent['descriptor'],process_plan=intent['admission']['process_plan'],artifacts=pair)
            if isolated:
                receipt_digest,completed_at=service.completion_receipt(db,run,admission,data)
                payload['isolation_receipt_digest']=receipt_digest
            prior=db.execute('SELECT * FROM native_process_results WHERE invocation_id=?',(data['invocation_id'],)).fetchone()
            if prior:
                if prior['payload']!=_json(payload):raise AuthorityRefused('PROCESS_RESULT_CONFLICT')
                return json.loads(prior['result'])
            if budget['settlement']:raise AuthorityRefused('PROCESS_RESULT_AFTER_USAGE_SETTLEMENT')
            from .completion_finality import record,raw_fact
            record(db,run,data['invocation_id'],data['reservation_id'],'KNOWN' if known else 'UNKNOWN',raw_fact(data))
            result=dict(process_result_id='process-'+uuid.uuid4().hex,run_id=run,invocation_id=data['invocation_id'],reservation_id=data['reservation_id'],state='KNOWN' if known else 'UNKNOWN',scope_state='UNPROVEN',verification_source='HOST_ATTESTED',output_bytes=sum(a['size_bytes'] for a in pair),owner_epoch=epoch,engine_generation=task['generation'],effect_closed=known)
            if known:db.execute('UPDATE effect_bindings SET settled=1 WHERE invocation_id=? AND run_id=?',(data['invocation_id'],run))
            if isolated:
                db.execute('UPDATE native_autonomy_launches SET receipt_digest=?,completed_at=? WHERE admission_id=?',
                           (receipt_digest,completed_at,admission['admission_id']))
            db.execute('INSERT INTO native_process_results VALUES(?,?,?,?,?)',(data['invocation_id'],run,data['reservation_id'],_json(payload),_json(result)))
            return result

    def output_floor(self,run,reservation):
        with self.store._tx() as db:
            rows=db.execute('SELECT result FROM native_process_results WHERE run_id=? AND reservation_id=?',(run,reservation))
            return max((result['output_bytes'] for row in rows if (result:=json.loads(row[0]))['state']=='KNOWN' and result['effect_closed']),default=0)
