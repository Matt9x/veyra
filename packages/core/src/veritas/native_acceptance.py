"""Named native acceptance, host-attested facts, and durable exact review.

Reading bytes independently proves artifact integrity, not observation of its producer.
No guest API writes a verdict, and no historical record is silently upgraded.
"""
from datetime import timedelta
import hashlib
import json
import os
from pathlib import Path
import uuid

from .durable_authority import AuthorityRefused, _json, _expiry
from .contracts import Observation, ObservationStatus
from . import verifier
from .result_match_binding import resolve_bound_matcher


def digest(value):
    return hashlib.sha256(_json(value).encode()).hexdigest()


def strict_pairs(pairs):
    result={}
    for key,value in pairs:
        if key in result:raise ValueError('Duplicate metadata key')
        result[key]=value
    return result


class NativeAcceptanceService:
    def __init__(self, store, spec, artifact_root, ttl=300):
        self.store, self.spec, self.ttl = store, spec, ttl
        self.autonomy=None
        from .native_obligations import NativeObligations
        self.obligations=NativeObligations(self)
        self.root = Path(artifact_root) if artifact_root else None
        if self.root is not None:
            if not self.root.is_absolute() or not self.root.is_dir():
                raise AuthorityRefused('ARTIFACT_ROOT_REQUIRED')
            self._safe(self.root)
        with store._tx() as db:
            db.executescript('''
                CREATE TABLE IF NOT EXISTS native_artifacts(id TEXT PRIMARY KEY,run_id TEXT,payload TEXT,binding TEXT);
                CREATE TABLE IF NOT EXISTS native_reviews(id TEXT PRIMARY KEY,run_id TEXT,payload TEXT,binding TEXT,expires TEXT,decision TEXT);
                CREATE TABLE IF NOT EXISTS native_demands(id TEXT PRIMARY KEY,run_id TEXT,payload TEXT,binding TEXT,expires TEXT);
                CREATE TABLE IF NOT EXISTS native_checks(id TEXT PRIMARY KEY,run_id TEXT,demand_id TEXT UNIQUE,payload TEXT,binding TEXT);
                CREATE TABLE IF NOT EXISTS native_receipts(run_id TEXT,operation TEXT,idem TEXT,digest TEXT,result TEXT,PRIMARY KEY(run_id,operation,idem));
                CREATE TABLE IF NOT EXISTS native_verification_phases(run_id TEXT PRIMARY KEY,phase_id TEXT UNIQUE,cycle_key TEXT,payload TEXT,binding TEXT,expires_at TEXT);
                CREATE TABLE IF NOT EXISTS native_verification_members(member_id TEXT PRIMARY KEY,run_id TEXT,rank INTEGER,payload TEXT,reservation_id TEXT,fact TEXT);
            ''')

    @staticmethod
    def _safe(path):
        for ancestor in (path, *path.parents):
            if ancestor.is_symlink() or (hasattr(ancestor,'is_junction') and ancestor.is_junction()):
                raise AuthorityRefused('ARTIFACT_LINK_REFUSED')

    def _binding(self, db, run_id, holder, epoch):
        _, task = self.store._run(db, run_id, holder, epoch)
        authority=json.loads(task['authority'])
        if authority.get('schema_version') != 3 or 'admission_id' not in authority:
            raise AuthorityRefused('READMIT_REQUIRED')
        if authority.get('spec') != self.spec.model_dump(mode='json'):
            raise AuthorityRefused('AUTHORITY_SPEC_CHANGED')
        result=dict(task_id=task['task_id'],run_id=run_id,workspace_id=task['workspace_id'],
                    authority_revision=task['revision'],engine_generation=task['generation'],
                    holder=holder,owner_epoch=epoch,authority_digest=digest(authority))
        self._snapshot_binding=result
        return result

    @staticmethod
    def _binding_digest(task):return digest(json.loads(task['authority']))

    @staticmethod
    def validate_spec(spec):
        if any(c.evidence_method not in ('human_review','run_tests') for c in spec.success_conditions):
            raise AuthorityRefused('UNSUPPORTED_ACCEPTANCE_METHOD')
        if len({c.check_id for c in spec.verification_plan})!=len(spec.verification_plan):raise AuthorityRefused('DUPLICATE_CHECK_ID')
        for check in spec.verification_plan:
            cwd=Path(check.cwd)
            if cwd.is_absolute() or '..' in cwd.parts:raise AuthorityRefused('CHECK_CWD_REFUSED')
            resolve_bound_matcher(check.result_match)
        mechanical={c.criterion_id for c in spec.success_conditions if c.evidence_method=='run_tests'}
        if mechanical-{cid for check in spec.verification_plan for cid in check.criterion_ids}:
            raise AuthorityRefused('DECLARED_CHECK_REQUIRED')

    def _matrix(self):
        self.validate_spec(self.spec)

    def _idem(self,db,run,op,key,content,make):
        prior=self._idem_prior(db,run,op,key,content)
        if prior is not None:return prior
        result=make()
        db.execute('INSERT INTO native_receipts VALUES(?,?,?,?,?)',(run,op,key,digest(content),_json(result)))
        return result

    def _idem_prior(self,db,run,op,key,content):
        if not key or key.strip()!=key or len(key)>256:raise AuthorityRefused('INVALID_IDEMPOTENCY_KEY')
        prior=db.execute('SELECT * FROM native_receipts WHERE run_id=? AND operation=? AND idem=?',(run,op,key)).fetchone()
        if prior:
            if prior['digest']!=digest(content):raise AuthorityRefused('IDEMPOTENCY_CONFLICT')
            return json.loads(prior['result'])
        return None

    def _read(self,artifact_id,source_kind,stream):
        if self.root is None:raise AuthorityRefused('ARTIFACT_ROOT_REQUIRED')
        if not artifact_id or len(artifact_id)>512:raise AuthorityRefused('ARTIFACT_ID_INVALID')
        stem=hashlib.sha256(artifact_id.encode()).hexdigest()
        raw=source_kind=='command'
        storage=self.root/'raw' if raw else self.root
        body=storage/(stem+('.bin' if raw else '.txt'))
        meta=storage/(stem+('.raw.meta.json' if raw else '.meta.json'))
        self._safe(body);self._safe(meta)
        try:
            if meta.stat().st_size>16384 or body.stat().st_size>8*1024*1024:raise AuthorityRefused('ARTIFACT_SIZE_LIMIT')
            metadata=json.loads(meta.read_text(encoding='utf-8'),object_pairs_hook=strict_pairs);before=body.stat()
            content=body.read_bytes();after=body.stat()
        except (OSError,UnicodeError,ValueError) as exc:raise AuthorityRefused('ARTIFACT_UNREADABLE') from exc
        expected={'version','storage_kind','artifact_id','stream','size_bytes','sha256','capture_complete','readable'} if raw else {'version','artifact_id','stream','partial','total_bytes','readable','missing_reason','size_bytes','sha256','retention'}
        if set(metadata)!=expected or type(metadata['version']) is not int or metadata['version']!=1:
            raise AuthorityRefused('ARTIFACT_METADATA_INVALID')
        if (metadata['artifact_id']!=artifact_id or metadata['stream']!=stream or metadata['readable'] is not True
                or type(metadata['size_bytes']) is not int or metadata['size_bytes']!=len(content)
                or metadata['sha256']!=hashlib.sha256(content).hexdigest()
                or (before.st_size,before.st_mtime_ns)!=(after.st_size,after.st_mtime_ns)):
            raise AuthorityRefused('ARTIFACT_INTEGRITY_FAILED')
        if raw:
            if metadata['storage_kind']!='raw_bytes' or type(metadata['capture_complete']) is not bool:
                raise AuthorityRefused('RAW_ARTIFACT_REQUIRED')
            complete=metadata['capture_complete']
        else:
            if type(metadata['partial']) is not bool or type(metadata['total_bytes']) is not int or type(metadata['missing_reason']) is not str or metadata['retention']!='task_local':
                raise AuthorityRefused('ARTIFACT_METADATA_INVALID')
            complete=not metadata['partial'] and metadata['total_bytes']==len(content) and metadata['missing_reason']==''
            try:content.decode('utf-8')
            except UnicodeError as exc:raise AuthorityRefused('ARTIFACT_ENCODING_INVALID') from exc
        return dict(artifact_id=artifact_id,sha256=metadata['sha256'],size_bytes=len(content),capture_complete=complete,stream=stream),content

    def register(self,run,holder,epoch,data):
        with self.store._tx() as db:
            binding=self._binding(db,run,holder,epoch)
            if not data['source_invocation_id'] or data['source_invocation_id'].strip()!=data['source_invocation_id'] or len(data['source_invocation_id'])>512:raise AuthorityRefused('INVALID_SOURCE_INVOCATION')
            fact,body=self._read(data['artifact_id'],data['source_kind'],data['stream'])
            if fact['capture_complete']!=data['capture_complete']:raise AuthorityRefused('CAPTURE_FACT_CONFLICT')
            reservation=self.store._bound_reservation(db,data['reservation_id'],run)
            if reservation['owner_epoch']!=epoch or not reservation['started']:raise AuthorityRefused('ARTIFACT_SOURCE_NOT_STARTED')
            cls=json.loads(reservation['content'])['action_class']
            if data['source_kind']!='command' and (data['execution_exit_code'] is not None or data['execution_status'] is not None):raise AuthorityRefused('COMMAND_FACT_ONLY')
            if data['source_kind']=='model':
                if cls not in ('model_request','summary') or data['stream'] not in ('model_response','combined') or data['producer_kind']!='model_decoder':
                    raise AuthorityRefused('ARTIFACT_SOURCE_MISMATCH')
                if not reservation['settlement']:raise AuthorityRefused('MODEL_REQUEST_NOT_SETTLED')
            else:
                effect=db.execute('SELECT * FROM effect_bindings WHERE invocation_id=?',(data['source_invocation_id'],)).fetchone()
                if not effect or effect['run_id']!=run or effect['reservation_id']!=data['reservation_id']:
                    raise AuthorityRefused('ARTIFACT_SOURCE_MISMATCH')
                action=json.loads(effect['content'])
                if data['source_kind']=='command':
                    if data['stream'] not in ('stdout','stderr') or data['producer_kind']!='dispatcher_raw':
                        raise AuthorityRefused('RAW_COMMAND_SOURCE_REQUIRED')
                    service=getattr(self,'isolation_service',None)
                    isolated=self.autonomy is not None and service is not None and service.requires_named(
                        db,run,data['source_invocation_id'])
                    if isolated and not data.get('isolation_admission_id'):
                        raise AuthorityRefused('ISOLATION_ADMISSION_REQUIRED')
                    if data.get('isolation_admission_id') is not None:
                        if service is None or not service.enabled:
                            raise AuthorityRefused('ISOLATION_POLICY_NOT_CONFIGURED')
                        service.validate_source(db,run,data['isolation_admission_id'],
                                                data['source_invocation_id'],data['reservation_id'],allow_consumed=isolated)
                    if data['execution_status'] is None or (data['execution_status']!='OUTCOME_UNKNOWN' and type(data['execution_exit_code']) is not int):raise AuthorityRefused('COMMAND_EXECUTION_FACT_REQUIRED')
                    if data['execution_status'] in ('SUCCEEDED','FAILED') and (data['execution_status']=='SUCCEEDED')!=(data['execution_exit_code']==0):raise AuthorityRefused('COMMAND_STATUS_EXIT_CONFLICT')
                    actual=action.get('actual_args')
                    demands=db.execute('SELECT payload FROM native_demands WHERE run_id=?',(run,)).fetchall()
                    declared=action['action']=='run_tests' and any(_json(json.loads(r[0])['actual_args'])==_json(actual) for r in demands)
                    if self.phase_version==1 or not declared or isolated or data['process_ref'] is not None:
                        self.process_service.validate_registration(db,run,data)
                elif data['stream']!='readtext' or data['producer_kind']!='dispatcher_text' or action['effect_class']!='PURE_READ' or not effect['settled']:
                    raise AuthorityRefused('ARTIFACT_SOURCE_MISMATCH')
            payload=dict(data,**fact,verification_source='HOST_ATTESTED',**binding) 
            if data['source_kind']=='command':
                keys=('reservation_id','source_kind','producer_kind','stream','sha256','size_bytes','capture_complete','execution_exit_code','execution_status','process_ref')
                for row in db.execute('SELECT payload FROM native_artifacts WHERE run_id=?',(run,)):
                    prior=json.loads(row[0])
                    if prior['source_invocation_id']==data['source_invocation_id'] and prior['source_kind']=='command' and prior['stream']==data['stream']:
                        if any(prior[k]!=payload[k] for k in keys):raise AuthorityRefused('COMMAND_STREAM_FACT_CONFLICT')

            def make():
                prior=db.execute('SELECT * FROM native_artifacts WHERE id=?',(data['artifact_id'],)).fetchone()
                if prior:
                    if prior['payload']!=_json(payload) or prior['binding']!=_json(binding):raise AuthorityRefused('ARTIFACT_REPARENT_REFUSED')
                else:
                    if db.execute('SELECT count(*) FROM native_artifacts WHERE run_id=?',(run,)).fetchone()[0]>=2048:raise AuthorityRefused('ARTIFACT_RECORD_LIMIT')
                    db.execute('INSERT INTO native_artifacts VALUES(?,?,?,?)',(data['artifact_id'],run,_json(payload),_json(binding)))
                return payload
            return self._idem(db,run,'register',data['idempotency_key'],payload,make)

    def _artifact(self,db,run,artifact_id,binding,*,require_complete=True):
        row=db.execute('SELECT * FROM native_artifacts WHERE id=? AND run_id=?',(artifact_id,run)).fetchone()
        if not row or row['binding']!=_json(binding):raise AuthorityRefused('ARTIFACT_NOT_REGISTERED')
        payload=json.loads(row['payload']);fact,body=self._read(artifact_id,payload['source_kind'],payload['stream'])
        if any(payload[k]!=v for k,v in fact.items()):raise AuthorityRefused('ARTIFACT_CHANGED')
        if require_complete and not fact['capture_complete']:raise AuthorityRefused('CAPTURE_UNKNOWN')
        return payload,body

    @staticmethod
    def _readback_fragment(body, offset, limit):
        """Offsets and page hashes are original bytes; text never splits a character."""
        import base64
        try:
            body.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            fragment = body[offset:offset + limit]
            return fragment, dict(encoding="base64",
                content_base64=base64.b64encode(fragment).decode("ascii"))
        try:
            body[:offset].decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise AuthorityRefused("ARTIFACT_PAGE_UTF8_OFFSET") from exc
        end = min(offset + limit, len(body))
        while end > offset:
            try:
                fragment = body[offset:end]
                text = fragment.decode("utf-8", errors="strict")
                return fragment, dict(encoding="utf-8", content=text)
            except UnicodeDecodeError:
                end -= 1
        if offset < len(body):
            raise AuthorityRefused("ARTIFACT_PAGE_LIMIT_TOO_SMALL")
        return b"", dict(encoding="utf-8", content="")

    @staticmethod
    def _public_command_source(db, run, source):
        invocation = source["source_invocation_id"]
        effect = db.execute("SELECT content FROM effect_bindings WHERE invocation_id=? AND run_id=?",
                            (invocation, run)).fetchone()
        if effect is None or json.loads(effect[0]).get("action") not in ("run_command", "run_tests"):
            return False
        intent = db.execute("SELECT payload FROM resource_intents WHERE invocation_id=? AND run_id=?",
                            (invocation, run)).fetchone()
        if intent is None:
            return False
        admission = json.loads(intent[0])["admission"]
        if any(key in admission for key in ("verification_demand_id", "phase_member_id", "phase_order_digest")):
            return False
        # Demand/member records are Core-owned facts. Names or Runtime-provided
        # public flags cannot declassify internal checker/hook output.
        for row in db.execute("SELECT payload FROM native_demands WHERE run_id=?", (run,)):
            if json.loads(row[0]).get("invocation_id") == invocation:
                return False
        for row in db.execute("SELECT payload,reservation_id FROM native_verification_members WHERE run_id=?", (run,)):
            member = json.loads(row[0])
            if row["reservation_id"] == source["reservation_id"] or member.get("invocation_id") == invocation:
                return False
        return True

    def readback_admission(self, run, holder, epoch, args):
        """Core-owned public output read. This does not admit criterion evidence."""
        if getattr(self, "artifact_readback_enabled", False) is not True:
            raise AuthorityRefused("ARTIFACT_READBACK_DISABLED")
        if (type(args) is not dict or not {"artifact_id", "offset"} <= set(args)
                or set(args) - {"artifact_id", "offset", "limit"}):
            raise AuthorityRefused("ARTIFACT_PAGE_INVALID")
        identifier, offset, limit = args["artifact_id"], args["offset"], args.get("limit", 1024)
        if (type(identifier) is not str or not identifier or len(identifier) > 512
                or type(offset) is not int or offset < 0
                or type(limit) is not int or not 1 <= limit <= 1024):
            raise AuthorityRefused("ARTIFACT_PAGE_INVALID")
        if identifier.startswith(("mcp-raw:", "preview-file:", "review-file:")):
            raise AuthorityRefused("ARTIFACT_NOT_REGISTERED")
        with self.store._tx() as db:
            binding = self._binding(db, run, holder, epoch)
            source, body = self._artifact(db, run, identifier, binding, require_complete=False)
            # Only ordinary command output has a Core-known public tool-result
            # producer in this slice. Registered model/summary/readtext records
            # are not, by themselves, receipts that the bytes were public.
            if (source["source_kind"] != "command" or source["stream"] not in ("stdout", "stderr")
                    or not self._public_command_source(db, run, source)):
                raise AuthorityRefused("ARTIFACT_NOT_REGISTERED")
            if offset > len(body):
                raise AuthorityRefused("ARTIFACT_PAGE_RANGE")
            fragment, projection = self._readback_fragment(body, offset, limit)
            page = dict(status="OK", artifact_id=identifier, stream=source["stream"],
                offset=offset, next_offset=offset + len(fragment),
                more=offset + len(fragment) < len(body), captured_bytes=len(body),
                total_bytes=len(body) if source["capture_complete"] else None,
                capture_complete=source["capture_complete"],
                sha256=source["sha256"], page_sha256=hashlib.sha256(fragment).hexdigest(),
                **projection)
            wire = json.dumps(page, sort_keys=True, ensure_ascii=False).encode("utf-8")
            if len(wire.decode("utf-8")) > 2048:
                raise AuthorityRefused("ARTIFACT_PAGE_WIRE_LIMIT")
            fact = dict(source={key: source[key] for key in
                ("artifact_id", "source_invocation_id", "source_kind", "stream",
                 "sha256", "size_bytes", "capture_complete")},
                binding=binding, offset=offset, limit=limit,
                output_bytes=len(wire), output_digest=hashlib.sha256(wire).hexdigest())
            return dict(resources=[dict(kind="registered_public_output", artifact_id=identifier,
                        sha256=source["sha256"])], requires_exact_approval=False,
                        process_plan=None, artifact_read=fact)

    def validate_readback_report(self, run, holder, epoch, data, report):
        """Recheck owner/source/page and exact delivered bytes before read settlement."""
        if data["tool"] != "read_artifact":
            return
        with self.store._tx() as db:
            self._binding(db, run, holder, epoch)
            row = db.execute("SELECT payload FROM resource_intents WHERE invocation_id=? AND run_id=?",
                             (data["invocation_id"], run)).fetchone()
            if row is None:
                raise AuthorityRefused("ARTIFACT_READ_UNBOUND")
            recorded = json.loads(row[0])
            args = recorded["action"]["actual_args"]
            original = recorded["admission"].get("artifact_read")
        current = self.readback_admission(run, holder, epoch, args)["artifact_read"]
        if original != current:
            raise AuthorityRefused("ARTIFACT_READ_SOURCE_CHANGED")
        if (report is None or report["capture_complete"] is not True
                or data["outcome"] != "SUCCEEDED"
                or report["output_bytes"] != current["output_bytes"]
                or report["output_digest"] != current["output_digest"]):
            raise AuthorityRefused("ARTIFACT_READ_REPORT_MISMATCH")

    def review(self,run,holder,epoch,data):
        self._matrix()
        if not any(c.criterion_id==data['criterion_id'] and c.evidence_method=='human_review' for c in self.spec.success_conditions):
            raise AuthorityRefused('HUMAN_CRITERION_REQUIRED')
        with self.store._tx() as db:
            binding=self._binding(db,run,holder,epoch)
            ids=data['artifact_ids']
            if not ids or len(ids)>32 or len(set(ids))!=len(ids):raise AuthorityRefused('REVIEW_BUNDLE_INVALID')
            bundle=[self._artifact(db,run,i,binding)[0] for i in ids]
            if not any(a['source_kind']=='model' and a['stream'] in ('model_response','combined') for a in bundle):raise AuthorityRefused('MODEL_RESPONSE_REQUIRED')
            workspace_snapshot_digest=self.obligations.engine(db,run,binding).review_snapshot(data['criterion_id'])
            content=dict(data,artifacts=bundle,workspace_snapshot_digest=workspace_snapshot_digest)
            def make():
                prior=db.execute('SELECT * FROM native_reviews WHERE run_id=? ORDER BY rowid DESC',(run,)).fetchall()
                prior=next((r for r in prior if json.loads(r['payload'])['criterion_id']==data['criterion_id']),None)
                if prior:
                    if data['supersedes_review_id']!=prior['id']:raise AuthorityRefused('EXPLICIT_REVIEW_SUPERSEDES_REQUIRED')
                    if prior['decision']=='accept' and json.loads(prior['payload'])['artifacts']==bundle:raise AuthorityRefused('REVIEW_ALREADY_ACCEPTED')
                elif data['supersedes_review_id'] is not None:raise AuthorityRefused('REVIEW_SUPERSEDES_UNKNOWN')
                result=dict(review_id='review-'+uuid.uuid4().hex,**content,**binding,state='PENDING',
                            expires_at=(self.store.clock()+timedelta(seconds=self.ttl)).strftime('%Y-%m-%dT%H:%M:%SZ'))
                db.execute('INSERT INTO native_reviews VALUES(?,?,?,?,?,NULL)',(result['review_id'],run,_json(result),_json(binding),result['expires_at']))
                return result
            return self._idem(db,run,'review',data['idempotency_key'],content,make)

    def _review(self,db,run,id,binding):
        row=db.execute('SELECT * FROM native_reviews WHERE id=? AND run_id=?',(id,run)).fetchone()
        if not row or row['binding']!=_json(binding):raise AuthorityRefused('REVIEW_BINDING_STALE')
        if _expiry(row['expires'])<=self.store.clock():raise AuthorityRefused('REVIEW_EXPIRED')
        payload=json.loads(row['payload'])
        if payload.get('workspace_snapshot_digest')!=self.obligations.engine(db,run,binding).review_snapshot(payload['criterion_id']):raise AuthorityRefused('REVIEW_WORKSPACE_STALE')
        for a in payload['artifacts']:self._artifact(db,run,a['artifact_id'],binding)
        latest=db.execute('SELECT payload FROM native_reviews WHERE run_id=? ORDER BY rowid DESC',(run,)).fetchall()
        if next(json.loads(r[0])['review_id'] for r in latest if json.loads(r[0])['criterion_id']==payload['criterion_id'])!=id:
            raise AuthorityRefused('REVIEW_SUPERSEDED')
        return row,payload

    def decide(self,run,holder,epoch,data):
        with self.store._tx() as db:
            binding=self._binding(db,run,holder,epoch)
            row,payload=self._review(db,run,data['review_id'],binding)
            def make():
                if row['decision'] is not None:raise AuthorityRefused('REVIEW_DECISION_ALREADY_RECORDED')
                db.execute('UPDATE native_reviews SET decision=? WHERE id=?',(data['decision'],data['review_id']))
                return dict(payload,state='USER_CONFIRMED' if data['decision']=='accept' else 'REJECTED')
            return self._idem(db,run,'decision',data['idempotency_key'],data,make)

    def list_reviews(self,run,holder,epoch):
        with self.store._tx() as db:
            binding=self._binding(db,run,holder,epoch);records=[]
            for row in db.execute('SELECT * FROM native_reviews WHERE run_id=?',(run,)):
                payload=json.loads(row['payload']);payload['state']='USER_CONFIRMED' if row['decision']=='accept' else ('REJECTED' if row['decision']=='reject' else 'PENDING')
                try:self._review(db,run,row['id'],binding)
                except AuthorityRefused as exc:payload['state']=exc.code
                records.append(payload)
            return dict(reviews=records)

    def _snapshot(self,check):
        if self.autonomy is not None and check.check_id in self.autonomy['check_input_paths']:
            return self.isolation_service.check_snapshot(check)
        from .native_obligations import CoreFacts,SealedEvaluator,Refused
        # Scope is exclusively original admitted selectors; all bodies remain inert.
        binding=self._snapshot_binding
        engine=SealedEvaluator(self.spec,binding,CoreFacts(binding),private_roots=getattr(self,'private_roots',()))
        try:
            values,_=engine._capture_all()
            selected={p for c in self.spec.success_conditions if c.criterion_id in check.criterion_ids for p in c.evidence_paths}
            names={p for selector in selected for p in engine._last_selectors[selector]['members']}
            if not selected or not names:raise AuthorityRefused('EXPLICIT_CHECK_FILES_REQUIRED')
            result=[]
            for name in sorted(names):
                value=values[name]
                if not value['exists']:raise AuthorityRefused('CHECK_FILE_REQUIRED')
                result.append(dict(path=name,sha256=value['sha256'],size_bytes=value['size_bytes'],mtime_ns=value['mtime_ns']))
            return result
        except Refused as exc:raise AuthorityRefused(str(exc)) from exc

    @property
    def phase_version(self):
        return 1 if getattr(self,'verification_hooks',None) is not None else None

    def _phase_identity(self,tool,args,descriptor,check=None):
        admission=self.resource_admission.derive(tool,args,descriptor,verification_check=check)
        plan=admission['process_plan']
        if plan is None:raise AuthorityRefused('PHASE_CHECKER_UNBOUND')
        resources=admission['resources'];directories={}
        if not resources:raise AuthorityRefused('PHASE_CHECKER_UNBOUND')
        for fact in resources:
            if 'sha256' in fact:continue
            target=Path(fact['physical_path'])
            if fact['mode']!='read' or not target.is_dir():raise AuthorityRefused('PHASE_CHECKER_UNBOUND')
            entries=[];pending=[(target,0)];size=0
            while pending:
                directory,depth=pending.pop()
                if depth>16:raise AuthorityRefused('PHASE_INPUT_LIMIT')
                for child in directory.iterdir():
                    if len(entries)>=256:raise AuthorityRefused('PHASE_INPUT_LIMIT')
                    checked,name=self.resource_admission.path(str(child))
                    value=self.resource_admission._file_fact(checked,name,'read')
                    entries.append(value);size+=value.get('size_bytes',0)
                    if size>8*1024*1024:raise AuthorityRefused('PHASE_INPUT_LIMIT')
                    if checked.is_dir():pending.append((checked,depth+1))
                    elif 'sha256' not in value:raise AuthorityRefused('PHASE_CHECKER_UNBOUND')
            directories[fact['path']]=sorted(entries,key=lambda f:f['path'])
        executable=Path(plan['execution_argv'][0]);self._safe(executable)
        program=self.resource_admission._file_fact(executable,str(executable.resolve()),'execute')
        return dict(tool=tool,actual_args=args,descriptor=descriptor,admission=admission,program=program,directory_inputs=directories)

    def _phase_package(self,contract):
        reference=contract.get('verification_package')
        if type(reference) is not dict or set(reference)!={'manifest_path','version','approved_source_digest'}:raise AuthorityRefused('PHASE_POLICY_INVALID')
        raw_root=Path(contract['package_root']);self._safe(raw_root)
        root=raw_root.resolve();manifest=Path(reference['manifest_path'])
        if not manifest.is_absolute() or '..' in manifest.parts or not manifest.resolve().is_relative_to(root):raise AuthorityRefused('PHASE_POLICY_INVALID')
        self._safe(manifest)
        if manifest.stat().st_size>131072:raise AuthorityRefused('PHASE_INPUT_LIMIT')
        manifest_fact=self.resource_admission._file_fact(manifest,str(manifest),'read')
        raw=manifest.read_bytes()
        if hashlib.sha256(raw).hexdigest()!=manifest_fact['sha256']:raise AuthorityRefused('PHASE_IDENTITY_CHANGED')
        try:document=json.loads(raw.decode('utf-8'),object_pairs_hook=strict_pairs)
        except (ValueError,UnicodeError) as exc:raise AuthorityRefused('PHASE_POLICY_INVALID') from exc
        if (type(document) is not dict or document.get('schema_version')!=1 or document.get('extension_id')!=contract['extension_id']
                or document.get('version')!=reference['version'] or document.get('source_digest')!=reference['approved_source_digest']):raise AuthorityRefused('PHASE_IDENTITY_CHANGED')
        records=document.get('resources')
        if type(records) is not list or len(records)>128:raise AuthorityRefused('PHASE_POLICY_INVALID')
        canonical=[];facts=[];hook_resources={};seen=set();size=0
        for resource in records:
            if type(resource) is not dict or not {'resource_id','kind','path'}<=set(resource) or resource['resource_id'] in seen:raise AuthorityRefused('PHASE_POLICY_INVALID')
            seen.add(resource['resource_id']);relative=Path(resource['path'])
            if relative.is_absolute() or '..' in relative.parts or self.resource_admission._secret(str(relative)):raise AuthorityRefused('PHASE_POLICY_INVALID')
            target=root/relative;self._safe(target)
            if not target.is_file() or not target.resolve().is_relative_to(root):raise AuthorityRefused('PHASE_POLICY_INVALID')
            fact=self.resource_admission._file_fact(target,str(target.resolve()),'read');size+=fact['size_bytes']
            if size>8*1024*1024:raise AuthorityRefused('PHASE_INPUT_LIMIT')
            value={k:resource[k] for k in ('resource_id','kind','path')};value['sha256']=fact['sha256']
            if resource['kind']=='hook_script':
                points=resource.get('hook_points')
                if type(points) is not list or not points or len(set(points))!=len(points) or set(points)-{'session','pre_tool','post_tool','turn','stop'}:raise AuthorityRefused('PHASE_POLICY_INVALID')
                value['hook_points']=points;hook_resources[resource['resource_id']]=dict(path=resource['path'],points=points)
            canonical.append(value);facts.append(fact)
        material={k:v for k,v in document.items() if k!='source_digest'}
        if 'sha256:'+digest(dict(manifest=material,resources=sorted(canonical,key=lambda r:r['resource_id'])))!=reference['approved_source_digest']:raise AuthorityRefused('PHASE_IDENTITY_CHANGED')
        own=hook_resources.get(contract['resource_id'])
        if own is None or own['path']!=contract['script_path'] or set(own['points'])!=set(contract['points']):raise AuthorityRefused('PHASE_POLICY_INVALID')
        return dict(manifest=manifest_fact,version=document['version'],source_digest=reference['approved_source_digest'],resource_facts=sorted(facts,key=lambda f:f['path']),hook_resources=hook_resources)

    def _phase_policy(self):
        policy=getattr(self,'verification_hooks',None)
        if policy is None:raise AuthorityRefused('PHASE_VERSION_REQUIRED')
        if (set(policy)!={'version','enabled_generation','enabled_tool_ids','environment_profiles'}
                or type(policy['version']) is not int or policy['version']!=1
                or type(policy['enabled_generation']) is not int or policy['enabled_generation']<1
                or len(policy['enabled_tool_ids'])>128 or len(set(policy['enabled_tool_ids']))!=len(policy['enabled_tool_ids'])
                or set(policy['environment_profiles'])!=set(policy['enabled_tool_ids'])):raise AuthorityRefused('PHASE_POLICY_INVALID')
        hooks=[];packages={}
        for tool in policy['enabled_tool_ids']:
            descriptor=self.describe_action(tool,'NON_IDEMPOTENT_COMMAND')
            host=descriptor.get('host_descriptor') or {};contract=host.get('process_contract') or {}
            if host.get('tool_id')!=tool or host.get('configured') is not True or host.get('visibility')!='HIDDEN' or host.get('effect_class')!='NON_IDEMPOTENT_COMMAND' or contract.get('kind')!='plugin_hook':raise AuthorityRefused('PHASE_POLICY_INVALID')
            package=self._phase_package(contract)
            previous=packages.setdefault(contract['extension_id'],package)
            if previous!=package:raise AuthorityRefused('PHASE_POLICY_INVALID')
            points=contract.get('points')
            if (type(points) is not list or not points or len(set(points))!=len(points)
                    or set(points)-{'session','pre_tool','post_tool','turn','stop'}):raise AuthorityRefused('PHASE_POLICY_INVALID')
            profile=policy['environment_profiles'][tool]
            from .native_obligations import TrustedProfiles,Refused
            try:recipe=TrustedProfiles(self.check_profiles).resolve(profile)
            except Refused as exc:raise AuthorityRefused('PHASE_POLICY_INVALID') from exc
            if os.path.normcase(recipe['executables'].get('python',''))!=os.path.normcase(str(Path(contract.get('python_executable','')).resolve())):raise AuthorityRefused('PHASE_POLICY_INVALID')
            # Resolve every point now: the caller cannot claim a partial enabled set.
            identities={point:self._phase_identity(tool,dict(extension_id=contract['extension_id'],resource_id=contract['resource_id'],point=point),descriptor) for point in points}
            hooks.append(dict(tool_id=tool,extension_id=contract['extension_id'],resource_id=contract['resource_id'],points=points,identities=identities,environment_recipe=recipe))
        for extension,package in packages.items():
            enabled=[h['resource_id'] for h in hooks if h['extension_id']==extension]
            if len(set(enabled))!=len(enabled) or set(enabled)!=set(package['hook_resources']):raise AuthorityRefused('PHASE_POLICY_INVALID')
        return dict(policy=policy,hooks=hooks,packages=packages)

    def _phase(self,db,run,binding,*,allow_expired=False):
        if self.phase_version!=1:raise AuthorityRefused('PHASE_VERSION_REQUIRED')
        task=self.store._task(db,binding['task_id'])
        if task['halted']:raise AuthorityRefused('BUDGET_OVERRUN')
        if task['migration']!='NATIVE_ACCEPTING':raise AuthorityRefused('QUIESCING')
        row=db.execute('SELECT * FROM native_verification_phases WHERE run_id=?',(run,)).fetchone()
        if not row or row['binding']!=_json(binding):raise AuthorityRefused('PHASE_REFERENCE_MISMATCH')
        phase=json.loads(row['payload'])
        if phase['policy_digest']!=digest(self._phase_policy()):raise AuthorityRefused('PHASE_IDENTITY_CHANGED')
        if not allow_expired and _expiry(row['expires_at'])<=self.store.clock():raise AuthorityRefused('PHASE_EXPIRED')
        from .contracts import VerificationCheck
        for anchor in phase['demands']:
            check=VerificationCheck.model_validate(anchor['check'])
            original=next((c for c in self.spec.verification_plan if c.check_id==check.check_id),None)
            descriptor=self.describe_action('run_tests','NON_IDEMPOTENT_COMMAND')
            if original is None or original!=check or digest(self._phase_identity('run_tests',anchor['actual_args'],descriptor,check))!=phase['check_identities'][anchor['demand_id']]:raise AuthorityRefused('PHASE_EXECUTION_INPUT_CHANGED')
        return phase

    def _phase_members(self,db,run):
        return [dict(json.loads(row['payload']),reservation_id=row['reservation_id'],fact=json.loads(row['fact']) if row['fact'] else None)
                for row in db.execute('SELECT * FROM native_verification_members WHERE run_id=? ORDER BY rank,member_id',(run,))]

    def _phase_member(self,db,run,*,member_id=None,invocation=None):
        rows=self._phase_members(db,run)
        member=next((m for m in rows if m['member_id']==member_id),None) if member_id is not None else next((m for m in rows if m['invocation_id']==invocation),None)
        if member is None:raise AuthorityRefused('PHASE_REFERENCE_MISMATCH')
        return member

    @staticmethod
    def _phase_public_member(member):
        value={k:member[k] for k in ('member_id','rank','kind','point','tool_id','original_demand_id','demand_id','invocation_id','identity_digest','environment_recipe','occurrence','actual_args')}
        plan=member['identity']['admission']['process_plan']
        timeout=member['actual_args']['timeout_s'] if member['kind']=='CHECK' else min(10,int(member['identity']['descriptor']['host_descriptor']['timeout_s']))
        return dict(value,execution_argv=plan['execution_argv'],execution_cwd=plan['execution_cwd'],execution_timeout_s=timeout)

    def phase_demands(self,run,holder,epoch,data):
        self._matrix()
        with self.store._tx() as db:
            binding=self._binding(db,run,holder,epoch)
            task=self.store._task(db,binding['task_id'])
            if task['halted']:raise AuthorityRefused('BUDGET_OVERRUN')
            if task['migration']!='NATIVE_ACCEPTING':raise AuthorityRefused('QUIESCING')
            existing=db.execute('SELECT * FROM native_verification_phases WHERE run_id=?',(run,)).fetchone()
            if existing:
                if existing['cycle_key']!=data['idempotency_key']:raise AuthorityRefused('PHASE_CYCLE_CONFLICT')
                return dict(demands=self._phase(db,run,binding)['demands'])
            if db.execute('SELECT 1 FROM native_demands WHERE run_id=?',(run,)).fetchone():raise AuthorityRefused('PHASE_VERSION_REQUIRED')
            policy=self._phase_policy()
            self._snapshot_binding=binding
            self._validate_profiles(binding)
            # All pre-existing effects must already have immutable known closure.
            effects=[dict(r) for r in db.execute('SELECT * FROM effect_bindings WHERE run_id=? ORDER BY invocation_id',(run,))]
            reservations=[dict(r) for r in db.execute('SELECT * FROM reservations WHERE run_id=? ORDER BY reservation_id',(run,))]
            if any(not r['settled'] for r in effects) or any(not r['settlement'] or json.loads(r['settlement'])['outcome_certainty']!='known' for r in reservations):raise AuthorityRefused('PHASE_UNRELATED_EFFECT')
            expires=(self.store.clock()+timedelta(seconds=self.ttl)).strftime('%Y-%m-%dT%H:%M:%SZ')
            demands=[];identities={}
            for check in self.spec.verification_plan:
                if not check.applicable:continue
                args=dict(commands=[check.argv],cwd=check.cwd,timeout_s=check.timeout_s)
                identity=self._phase_identity('run_tests',args,self.describe_action('run_tests','NON_IDEMPOTENT_COMMAND'),check)
                d=dict(demand_id='demand-'+uuid.uuid4().hex,check=check.model_dump(mode='json'),environment_recipe=self._recipe(check),snapshot=self._snapshot(check),mutation_frontier=self._frontier(db,run),actual_args=args,**binding,expires_at=expires)
                d['invocation_id']='verification-'+hashlib.sha256((run+'\x00'+d['demand_id']).encode()).hexdigest()
                db.execute('INSERT INTO native_demands VALUES(?,?,?,?,?)',(d['demand_id'],run,_json(d),_json(binding),expires))
                demands.append(d);identities[d['demand_id']]=digest(identity)
            if not demands or len(demands)>64:raise AuthorityRefused('NO_DECLARED_VERIFICATION')
            phase_id='phase-'+uuid.uuid4().hex;members=[];rank=0
            def hooks(point,anchor,occurrence=0,check_id=''):
                nonlocal rank
                for hook in policy['hooks']:
                    if point not in hook['points']:continue
                    identity=hook['identities'][point]
                    invocation='hook:'+hashlib.sha256(json.dumps((run,data['idempotency_key'],check_id,point,hook['extension_id'],hook['resource_id'],occurrence),separators=(',',':')).encode()).hexdigest()
                    members.append(dict(member_id='member-'+digest([phase_id,rank,invocation])[:32],rank=rank,kind='HOOK',point=point,tool_id=hook['tool_id'],original_demand_id=anchor['demand_id'],demand_id=anchor['demand_id'],invocation_id=invocation,identity_digest=digest(identity),environment_recipe=hook['environment_recipe'],occurrence=occurrence,actual_args=identity['actual_args'],identity=identity))
                rank+=1
            hooks('session',demands[0])
            for anchor in demands:
                hooks('pre_tool',anchor,check_id=anchor['invocation_id'])
                identity=self._phase_identity('run_tests',anchor['actual_args'],self.describe_action('run_tests','NON_IDEMPOTENT_COMMAND'),next(c for c in self.spec.verification_plan if c.check_id==anchor['check']['check_id']))
                members.append(dict(member_id='member-'+digest([phase_id,rank,anchor['demand_id']])[:32],rank=rank,kind='CHECK',point=None,tool_id='run_tests',original_demand_id=anchor['demand_id'],demand_id=None,invocation_id=None,identity_digest=digest(identity),environment_recipe=anchor['environment_recipe'],occurrence=0,actual_args=anchor['actual_args'],identity=identity));rank+=1
                hooks('post_tool',anchor,check_id=anchor['invocation_id'])
            hooks('turn',demands[-1]);hooks('stop',demands[-1]);hooks('session',demands[-1],occurrence=1)
            if len(members)>512:raise AuthorityRefused('PHASE_MEMBER_LIMIT')
            phase=dict(phase_version=1,phase_id=phase_id,cycle_key=data['idempotency_key'],policy_digest=digest(policy),demands=demands,check_identities=identities,initial_effects=effects,initial_reservations=reservations,expires_at=expires)
            db.execute('INSERT INTO native_verification_phases VALUES(?,?,?,?,?,?)',(run,phase_id,data['idempotency_key'],_json(phase),_json(binding),expires))
            for member in members:db.execute('INSERT INTO native_verification_members VALUES(?,?,?,?,NULL,NULL)',(member['member_id'],run,member['rank'],_json(member)))
            return dict(demands=demands)

    def read_original_demand(self,run,holder,epoch,data):
        with self.store._tx() as db:
            binding=self._binding(db,run,holder,epoch);phase=self._phase(db,run,binding)
            if data['cycle_key']!=phase['cycle_key']:raise AuthorityRefused('PHASE_CYCLE_CONFLICT')
            return dict(phase_version=1,phase_id=phase['phase_id'],policy_digest=phase['policy_digest'],demands=phase['demands'],members=[self._phase_public_member(m) for m in self._phase_members(db,run)])

    def _phase_order(self,db,phase,member):
        prior=[m for m in self._phase_members(db,phase['demands'][0]['run_id']) if m['rank']<member['rank']]
        if any(m['fact'] is None for m in prior):raise AuthorityRefused('PHASE_STAGE_NOT_READY')
        return digest([{k:m[k] for k in ('member_id','fact')} for m in prior])

    def _phase_predecessors_current(self,db,phase,member,binding):
        for prior in self._phase_members(db,binding['run_id']):
            if prior['rank']>=member['rank']:continue
            if prior['fact'] is None or self._phase_completion(db,phase,prior,binding)!=prior['fact']:raise AuthorityRefused('PHASE_STAGE_NOT_READY')
            if prior['kind']=='CHECK':self._phase_execution(db,phase,prior,binding)

    def _phase_deadline(self,db,phase,member):
        deadline=_expiry(phase['expires_at'])
        for dependency in self._phase_members(db,phase['demands'][0]['run_id']):
            if dependency['kind']=='CHECK' and dependency['rank']<=member['rank'] and dependency['demand_id'] is not None:
                row=db.execute('SELECT expires FROM native_demands WHERE id=? AND run_id=?',(dependency['demand_id'],phase['demands'][0]['run_id'])).fetchone()
                if row is None:raise AuthorityRefused('PHASE_REFERENCE_MISMATCH')
                deadline=min(deadline,_expiry(row[0]))
        return deadline

    def activate_verification_phase(self,run,holder,epoch,data):
        from .contracts import VerificationCheck
        with self.store._tx() as db:
            binding=self._binding(db,run,holder,epoch);phase=self._phase(db,run,binding)
            self._phase_reconcile(db,phase,binding)
            member=next((m for m in self._phase_members(db,run) if m['kind']=='CHECK' and m['original_demand_id']==data['original_demand_id']),None)
            if member is None:raise AuthorityRefused('PHASE_REFERENCE_MISMATCH')
            if member['demand_id'] is None:
                self._phase_order(db,phase,member);self._phase_predecessors_current(db,phase,member,binding);self._phase_history(db,phase)
                original=next(d for d in phase['demands'] if d['demand_id']==data['original_demand_id'])
                check=VerificationCheck.model_validate(original['check'])
                expiry=min(self._phase_deadline(db,phase,member),self.store.clock()+timedelta(seconds=self.ttl)).strftime('%Y-%m-%dT%H:%M:%SZ')
                demand=dict(original,demand_id='demand-'+uuid.uuid4().hex,snapshot=self._snapshot(check),mutation_frontier=self._frontier(db,run),expires_at=expiry)
                demand['invocation_id']='verification-'+hashlib.sha256((run+'\x00'+demand['demand_id']).encode()).hexdigest()
                db.execute('INSERT INTO native_demands VALUES(?,?,?,?,?)',(demand['demand_id'],run,_json(demand),_json(binding),demand['expires_at']))
                member['demand_id']=demand['demand_id'];member['invocation_id']=demand['invocation_id']
                db.execute('UPDATE native_verification_members SET payload=? WHERE member_id=?',(_json({k:v for k,v in member.items() if k not in ('fact','reservation_id')}),member['member_id']))
            else:demand=json.loads(db.execute('SELECT payload FROM native_demands WHERE id=?',(member['demand_id'],)).fetchone()[0])
            return dict(phase_version=1,phase_id=phase['phase_id'],member_id=member['member_id'],original_demand_id=member['original_demand_id'],demand=demand)

    def _phase_execution(self,db,phase,member,binding):
        from .contracts import VerificationCheck
        row=db.execute('SELECT * FROM native_demands WHERE id=? AND run_id=?',(member['demand_id'],binding['run_id'])).fetchone()
        if row is None or row['binding']!=_json(binding):raise AuthorityRefused('PHASE_REFERENCE_MISMATCH')
        if _expiry(row['expires'])<=self.store.clock():raise AuthorityRefused('PHASE_EXPIRED')
        demand=json.loads(row['payload']);check=VerificationCheck.model_validate(demand['check'])
        if self._snapshot(check)!=demand['snapshot']:raise AuthorityRefused('CHECK_EVIDENCE_STALE')
        return demand,check

    def _phase_history(self,db,phase,own=None):
        run=phase['demands'][0]['run_id'];members=self._phase_members(db,run)
        old_effects={r['invocation_id']:r for r in phase['initial_effects']}
        old_reservations={r['reservation_id']:r for r in phase['initial_reservations']}
        expected={m['invocation_id']:m for m in members if m['invocation_id'] is not None}
        actual={r['invocation_id']:dict(r) for r in db.execute('SELECT * FROM effect_bindings WHERE run_id=?',(run,))}
        if any(actual.get(k)!=v for k,v in old_effects.items()):raise AuthorityRefused('PHASE_UNRELATED_EFFECT')
        permitted_res={own['reservation_id']} if own is not None else set()
        for invocation,row in actual.items():
            if invocation in old_effects:continue
            member=expected.get(invocation)
            if member is None or member['reservation_id']!=row['reservation_id']:raise AuthorityRefused('PHASE_UNRELATED_EFFECT')
            if own is None or member['member_id']!=own['member_id']:
                if member['fact'] is None:raise AuthorityRefused('PHASE_UNRELATED_EFFECT')
            permitted_res.add(row['reservation_id'])
        for row in db.execute('SELECT * FROM reservations WHERE run_id=?',(run,)):
            if row['reservation_id'] in old_reservations:
                if dict(row)!=old_reservations[row['reservation_id']]:raise AuthorityRefused('PHASE_UNRELATED_EFFECT')
            elif row['reservation_id'] not in permitted_res:raise AuthorityRefused('PHASE_UNRELATED_EFFECT')

    def _phase_completion(self,db,phase,member,binding):
        if member['reservation_id'] is None:return None
        invocation=member['invocation_id'];run=binding['run_id']
        effect=db.execute('SELECT * FROM effect_bindings WHERE invocation_id=? AND run_id=?',(invocation,run)).fetchone()
        budget=self.store._bound_reservation(db,member['reservation_id'],run)
        usage=json.loads(budget['settlement']) if budget['settlement'] else None
        if not effect or not effect['settled'] or not budget['started'] or not usage or usage['outcome_certainty']!='known' or usage['released'] or usage['overrun']:return None
        intent=db.execute('SELECT payload FROM resource_intents WHERE invocation_id=? AND run_id=?',(invocation,run)).fetchone()
        if intent is None:return None
        intent=json.loads(intent[0]);admission=intent['admission']
        if admission.get('phase_member_id')!=member['member_id'] or admission.get('phase_order_digest')!=self._phase_order(db,phase,member):raise AuthorityRefused('PHASE_STAGE_NOT_READY')
        if effect['reservation_id']!=member['reservation_id'] or budget['owner_epoch']!=binding['owner_epoch']:raise AuthorityRefused('PHASE_REFERENCE_MISMATCH')
        if any(intent[k]!=binding[k] for k in ('task_id','workspace_id','authority_revision','engine_generation','holder','owner_epoch')):raise AuthorityRefused('PHASE_REFERENCE_MISMATCH')
        base={k:v for k,v in admission.items() if k not in ('phase_member_id','phase_order_digest','verification_demand_id')}
        if base!=member['identity']['admission'] or intent['descriptor']!=member['identity']['descriptor']:raise AuthorityRefused('PHASE_IDENTITY_CHANGED')
        final=db.execute('SELECT * FROM native_completion_finality WHERE invocation_id=? AND run_id=?',(invocation,run)).fetchone()
        if not final or final['state']!='KNOWN' or final['reservation_id']!=member['reservation_id']:return None
        if member['kind']=='HOOK':
            row=db.execute('SELECT payload,result FROM native_process_results WHERE invocation_id=? AND run_id=?',(invocation,run)).fetchone()
            if not row:return None
            payload=json.loads(row['payload']);result=json.loads(row['result'])
            if (result['state']!='KNOWN' or not result['effect_closed'] or payload['status']!='SUCCEEDED' or payload['exit_code']!=0
                    or payload['stop_reason']!='normal_exit' or not payload['capture_complete'] or not payload['reclaimed']):return None
            out,body=self._artifact(db,run,payload['stdout_artifact_id'],binding);self._artifact(db,run,payload['stderr_artifact_id'],binding)
            try:decision=json.loads(body.decode('utf-8'),object_pairs_hook=strict_pairs)
            except (ValueError,UnicodeError):return None
            if type(decision) is not dict or set(decision)!={'outcome','reason'} or type(decision['outcome']) is not str or type(decision['reason']) is not str or decision['outcome'].upper() not in ('ALLOW','NO_OPINION'):return None
            fact=dict(process_result=result,raw=out,decision=decision,usage=usage)
        else:
            row=db.execute('SELECT payload FROM native_checks WHERE demand_id=? AND run_id=?',(member['demand_id'],run)).fetchone()
            if row is None:return None
            payload=json.loads(row[0])
            if payload['invocation_id']!=invocation or payload['reservation_id']!=member['reservation_id'] or not payload['capture_complete']:return None
            for artifact in payload['artifacts']:self._artifact(db,run,artifact['artifact_id'],binding)
            fact=dict(check=payload,usage=usage)
        return dict(member_id=member['member_id'],source_digest=digest(dict(intent=intent,final=dict(final),effect=dict(effect),fact=fact)))

    def _phase_reconcile(self,db,phase,binding):
        for member in self._phase_members(db,binding['run_id']):
            try:fact=self._phase_completion(db,phase,member,binding)
            except AuthorityRefused as exc:
                if exc.code=='PHASE_STAGE_NOT_READY':continue
                raise
            if member['fact'] is not None and member['fact']!=fact:raise AuthorityRefused('PHASE_FACT_CHANGED')
            if fact is not None and member['fact'] is None:db.execute('UPDATE native_verification_members SET fact=? WHERE member_id=?',(_json(fact),member['member_id']))

    def phase_prepare(self,run,holder,epoch,data,descriptor):
        if self.phase_version!=1:return {}
        host=descriptor.get('host_descriptor') or {}
        if data['action']!='run_tests' and (host.get('process_contract') or {}).get('kind')!='plugin_hook':return {}
        with self.store._tx() as db:
            binding=self._binding(db,run,holder,epoch);phase=self._phase(db,run,binding)
            self._phase_reconcile(db,phase,binding)
            member=self._phase_member(db,run,invocation=data['invocation_id'])
            if member['fact'] is not None:raise AuthorityRefused('PHASE_GRANT_NOT_IN_FLIGHT')
            if member['tool_id']!=data['action'] or _json(member['actual_args'])!=_json(data['actual_args']) or member['identity']['descriptor']!=descriptor:raise AuthorityRefused('PHASE_REFERENCE_MISMATCH')
            order=self._phase_order(db,phase,member)
            self._phase_predecessors_current(db,phase,member,binding)
            reservation=self.store._bound_reservation(db,data['reservation_id'],run)
            deadline=self._phase_deadline(db,phase,member)
            if _expiry(reservation['expires_at'])>deadline:raise AuthorityRefused('PHASE_EXPIRY_BOUND_REQUIRED')
            if member['reservation_id'] is not None and member['reservation_id']!=data['reservation_id']:raise AuthorityRefused('PHASE_REFERENCE_MISMATCH')
            member['reservation_id']=data['reservation_id']
            db.execute('UPDATE native_verification_members SET reservation_id=? WHERE member_id=?',(data['reservation_id'],member['member_id']))
            self._phase_history(db,phase,member)
            return dict(phase_member_id=member['member_id'],phase_order_digest=order)

    def phase_current_proof(self,db,run,demand_id,binding):
        phase=self._phase(db,run,binding);members=self._phase_members(db,run)
        member=next((m for m in members if m['kind']=='CHECK' and m['demand_id']==demand_id),None)
        if member is None:raise AuthorityRefused('PHASE_REFERENCE_MISMATCH')
        self._phase_execution(db,phase,member,binding)
        for item in members:
            if item['fact'] is None or self._phase_completion(db,phase,item,binding)!=item['fact']:raise AuthorityRefused('PHASE_STAGE_NOT_READY')
        self._phase_history(db,phase)

    def validate_verification_dispatch(self,run,holder,epoch,data):
        # Deliberately read-only, including failure. No expire_due/resource.record,
        # legacy attach, completion reconciliation, receipt insertion or renewal.
        with self.store._tx() as db:
            binding=self._binding(db,run,holder,epoch);phase=self._phase(db,run,binding)
            member=self._phase_member(db,run,member_id=data['member_id'])
            if (phase['phase_id']!=data['phase_id'] or any(member[k]!=data[k] for k in ('demand_id','invocation_id','reservation_id'))):raise AuthorityRefused('PHASE_REFERENCE_MISMATCH')
            self._phase_order(db,phase,member);self._phase_predecessors_current(db,phase,member,binding);self._phase_history(db,phase,member)
            if member['fact'] is not None:raise AuthorityRefused('PHASE_GRANT_NOT_IN_FLIGHT')
            if member['kind']=='CHECK':self._phase_execution(db,phase,member,binding)
            request=db.execute('SELECT * FROM exact_approvals WHERE request_id=? AND run_id=?',(data['approval_request_id'],run)).fetchone()
            effect=db.execute('SELECT * FROM effect_bindings WHERE invocation_id=? AND run_id=?',(data['invocation_id'],run)).fetchone()
            reservation=self.store._bound_reservation(db,data['reservation_id'],run)
            if (not request or request['status']!='CONSUMED' or not effect or effect['settled'] or not reservation['started']
                    or reservation['settlement'] is not None):raise AuthorityRefused('PHASE_GRANT_NOT_IN_FLIGHT')
            for table in ('native_completion_finality','native_process_results'):
                if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",(table,)).fetchone() and db.execute('SELECT 1 FROM '+table+' WHERE invocation_id=? AND run_id=?',(data['invocation_id'],run)).fetchone():raise AuthorityRefused('PHASE_GRANT_NOT_IN_FLIGHT')
            if member['kind']=='CHECK' and db.execute('SELECT 1 FROM native_checks WHERE demand_id=? AND run_id=?',(data['demand_id'],run)).fetchone():raise AuthorityRefused('PHASE_GRANT_NOT_IN_FLIGHT')
            action=json.loads(request['action']);bound=json.loads(request['binding'])
            if bound['profile_hash']!=self.approval_profile_hash():raise AuthorityRefused('PHASE_IDENTITY_CHANGED')
            if any(action[k]!=data[k] for k in ('invocation_id','reservation_id')) or effect['reservation_id']!=data['reservation_id'] or reservation['owner_epoch']!=epoch:raise AuthorityRefused('PHASE_REFERENCE_MISMATCH')
            if any(bound[k]!=binding[k] for k in ('task_id','workspace_id','authority_revision','engine_generation','holder','owner_epoch')):raise AuthorityRefused('PHASE_REFERENCE_MISMATCH')
            if any(action[k]!=member['identity'][k] for k in ('actual_args',)) or action['action']!=member['tool_id']:raise AuthorityRefused('PHASE_IDENTITY_CHANGED')
            if json.loads(effect['content'])!={k:v for k,v in action.items() if k!='reservation_id'}:raise AuthorityRefused('PHASE_REFERENCE_MISMATCH')
            intentrow=db.execute('SELECT payload FROM resource_intents WHERE invocation_id=? AND run_id=?',(data['invocation_id'],run)).fetchone()
            if intentrow is None:raise AuthorityRefused('PHASE_REFERENCE_MISMATCH')
            intent=json.loads(intentrow[0]);admission=intent['admission']
            if intent['action']!=action or any(intent[k]!=binding[k] for k in ('task_id','workspace_id','authority_revision','engine_generation','holder','owner_epoch')):raise AuthorityRefused('PHASE_REFERENCE_MISMATCH')
            if admission.get('phase_member_id')!=member['member_id'] or admission.get('phase_order_digest')!=self._phase_order(db,phase,member):raise AuthorityRefused('PHASE_STAGE_NOT_READY')
            if digest(dict(member['identity']))!=member['identity_digest']:raise AuthorityRefused('PHASE_IDENTITY_CHANGED')
            check=next((c for c in self.spec.verification_plan if c.check_id==next(a for a in phase['demands'] if a['demand_id']==member['original_demand_id'])['check']['check_id']),None) if member['kind']=='CHECK' else None
            current=self._phase_identity(member['tool_id'],member['actual_args'],self.describe_action(member['tool_id'],'NON_IDEMPOTENT_COMMAND'),check)
            if current!=member['identity'] or intent['descriptor']!=current['descriptor'] or {k:v for k,v in admission.items() if k not in ('phase_member_id','phase_order_digest','verification_demand_id')}!=current['admission']:raise AuthorityRefused('PHASE_IDENTITY_CHANGED')
            snapshot=bound['descriptor_snapshot']
            if snapshot.get('resource_admission')!=admission or {k:v for k,v in snapshot.items() if k not in ('resource_admission','host_restriction')}!=current['descriptor']:raise AuthorityRefused('PHASE_IDENTITY_CHANGED')
            if bound['descriptor_identity']!=digest(snapshot):raise AuthorityRefused('PHASE_IDENTITY_CHANGED')
            owner=db.execute('SELECT expires_at FROM owners WHERE task_id=?',(binding['task_id'],)).fetchone()
            expiry=min(self._phase_deadline(db,phase,member),_expiry(reservation['expires_at']),_expiry(request['expires_at']),_expiry(owner[0]))
            if member['kind']=='CHECK':expiry=min(expiry,_expiry(self._phase_execution(db,phase,member,binding)[0]['expires_at']))
            now=self.store.clock()
            if now>=expiry:raise AuthorityRefused('PHASE_EXPIRED')
            return dict(phase_version=1,state='CURRENT',**{k:data[k] for k in ('phase_id','member_id','demand_id','invocation_id','reservation_id','approval_request_id')},
                **{k:binding[k] for k in ('run_id','holder','owner_epoch','task_id','workspace_id','authority_revision','engine_generation')},binding_digest=action['binding_digest'],identity_digest=member['identity_digest'],checked_at=now.isoformat(),expires_at=expiry.strftime('%Y-%m-%dT%H:%M:%SZ'),origin=dict(source='CORE'))
    def _frontier(self,db,run):
        rows=[]
        for row in db.execute('SELECT invocation_id,content,settled FROM effect_bindings WHERE run_id=? ORDER BY invocation_id',(run,)):
            action=json.loads(row['content'])
            declared=action['action']=='run_tests' and any(_json(action.get('actual_args'))==_json(dict(commands=[c.argv],cwd=c.cwd,timeout_s=c.timeout_s)) for c in self.spec.verification_plan)
            if action['effect_class']!='PURE_READ' and not declared:
                rows.append(dict(invocation_id=row['invocation_id'],content=row['content'],settled=row['settled']))
        return digest(rows)

    def demands(self,run,holder,epoch,data):
        if self.phase_version == 1:return self.phase_demands(run,holder,epoch,data)
        self._matrix()
        with self.store._tx() as db:
            binding=self._binding(db,run,holder,epoch)
            self._snapshot_binding=binding
            content=dict(data,binding=binding)
            if self.autonomy is not None:
                prior=self._idem_prior(db,run,'demands',data['idempotency_key'],content)
                if prior is not None:return prior
            self._validate_profiles(binding)
            planned=[dict(check=check.model_dump(mode='json'),environment_recipe=self._recipe(check),snapshot=self._snapshot(check),mutation_frontier=self._frontier(db,run),actual_args=dict(commands=[check.argv],cwd=check.cwd,timeout_s=check.timeout_s)) for check in self.spec.verification_plan if check.applicable]
            if self.autonomy is None:content['planned']=planned
            def make():
                result=[]
                for plan in planned:
                    demand=dict(demand_id='demand-'+uuid.uuid4().hex,**plan,**binding,expires_at=(self.store.clock()+timedelta(seconds=self.ttl)).strftime('%Y-%m-%dT%H:%M:%SZ'))
                    demand['invocation_id']='verification-'+hashlib.sha256((run+'\x00'+demand['demand_id']).encode()).hexdigest()
                    db.execute('INSERT INTO native_demands VALUES(?,?,?,?,?)',(demand['demand_id'],run,_json(demand),_json(binding),demand['expires_at']))
                    result.append(demand)
                return dict(demands=result)
            return self._idem(db,run,'demands',data['idempotency_key'],content,make)

    def _fresh_demand(self,db,run,id,binding,*,require_live_ticket=True):
        from .contracts import VerificationCheck
        row=db.execute('SELECT * FROM native_demands WHERE id=? AND run_id=?',(id,run)).fetchone()
        if not row or row['binding']!=_json(binding):raise AuthorityRefused('DEMAND_BINDING_STALE')
        if require_live_ticket and _expiry(row['expires'])<=self.store.clock():raise AuthorityRefused('DEMAND_EXPIRED')
        self._snapshot_binding=binding
        demand=json.loads(row['payload']);check=VerificationCheck.model_validate(demand['check'])
        original=next((c for c in self.spec.verification_plan if c.check_id==check.check_id),None)
        if original is None or original.model_dump(mode='json')!=check.model_dump(mode='json'):raise AuthorityRefused('CHECK_DEMAND_SPEC_CHANGED')
        if self._recipe(check)!=demand.get('environment_recipe'):raise AuthorityRefused('CHECK_PROFILE_BINDING_CHANGED')
        if self._snapshot(check)!=demand['snapshot'] or self._frontier(db,run)!=demand['mutation_frontier']:raise AuthorityRefused('CHECK_EVIDENCE_STALE')
        return demand,check

    def bound_check(self,run,holder,epoch,invocation,args):
        if self.phase_version == 1:
            with self.store._tx() as db:
                binding=self._binding(db,run,holder,epoch)
                phase=self._phase(db,run,binding)
                member=self._phase_member(db,run,invocation=invocation)
                if member['kind']!='CHECK' or member['demand_id'] is None:raise AuthorityRefused('PHASE_REFERENCE_MISMATCH')
                demand,check=self._phase_execution(db,phase,member,binding)
                if _json(args)!=_json(demand['actual_args']):raise AuthorityRefused('DEMAND_ACTION_MISMATCH')
                if db.execute('SELECT 1 FROM native_checks WHERE demand_id=?',(demand['demand_id'],)).fetchone():raise AuthorityRefused('DEMAND_ALREADY_EXECUTED')
                return check,demand['demand_id']
        with self.store._tx() as db:
            binding=self._binding(db,run,holder,epoch)
            for row in db.execute('SELECT id,payload FROM native_demands WHERE run_id=?',(run,)):
                demand=json.loads(row['payload'])
                if demand.get('invocation_id')!=invocation:continue
                if db.execute('SELECT 1 FROM native_checks WHERE demand_id=?',(row['id'],)).fetchone():raise AuthorityRefused('DEMAND_ALREADY_EXECUTED')
                demand,check=self._fresh_demand(db,run,row['id'],binding)
                if _json(args)!=_json(demand['actual_args']):raise AuthorityRefused('DEMAND_ACTION_MISMATCH')
                return check,demand['demand_id']
            candidates=[c for c in self.spec.verification_plan if c.applicable and _json(args)==_json(dict(commands=[c.argv],cwd=c.cwd,timeout_s=c.timeout_s))]
            if any(c.environment_profile!='default' for c in candidates):raise AuthorityRefused('CHECK_DEMAND_BINDING_REQUIRED')
            return None,None

    def _checker_identity(self,check,execution_binding):
        # Requirement files are permitted to change. The checker program itself
        # is identified by Core-derived argv operands, never a Host changed list.
        plan=execution_binding['admission']['process_plan']
        resources=execution_binding['admission']['resources']
        first=next((r for r in resources if r['mode']=='read'),None)
        checker=None
        if first is not None:
            if 'sha256' in first:
                checker=dict(path=first['path'],sha256=first['sha256'])
            else:
                # A directory checker is admissible only through finite explicit
                # proof selectors; no implicit repository-wide oracle scan.
                engine=self.obligations._engine(self._snapshot_binding)
                values,_=engine._capture_all()
                selected={p:v['sha256'] for p,v in values.items() if engine._matches(p,first['path']) and v['exists']}
                checker=dict(path=first['path'],files=selected) if selected else None
        executable=Path(plan['execution_argv'][0]);self._safe(executable);info=executable.stat()
        program=dict(path=str(executable.resolve()),device=str(info.st_dev),file_id=str(info.st_ino),size_bytes=info.st_size,mtime_ns=info.st_mtime_ns)
        return digest(dict(check=check.model_dump(mode='json'),argv=plan['execution_argv'],cwd=plan['execution_cwd'],profile=plan.get('environment_recipe'),program=program,checker=checker))

    def evidence(self,run,holder,epoch,data):
        self._matrix()
        with self.store._tx() as db:
            binding=self._binding(db,run,holder,epoch)
            service=getattr(self,'isolation_service',None)
            isolated=self.autonomy is not None and service is not None and service.requires_named(
                db,run,data['invocation_id'])
            content=dict(data,binding=binding)
            if isolated:
                prior=self._idem_prior(db,run,'evidence',data['idempotency_key'],content)
                if prior is not None:return prior
            process=(db.execute('SELECT result,payload FROM native_process_results WHERE invocation_id=? AND run_id=?',(data['invocation_id'],run)).fetchone()
                     if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='native_process_results'").fetchone() else None)
            if process is not None and json.loads(process['result'])['state']!='KNOWN':
                raise AuthorityRefused('NATIVE_PROCESS_RESULT_UNKNOWN')
            if self.phase_version == 1:
                phase=self._phase(db,run,binding);member=self._phase_member(db,run,invocation=data['invocation_id'])
                if member['kind']!='CHECK' or member['demand_id']!=data['demand_id'] or member['reservation_id']!=data['reservation_id']:raise AuthorityRefused('PHASE_REFERENCE_MISMATCH')
                demand,check=self._phase_execution(db,phase,member,binding)
            else:demand,check=self._fresh_demand(db,run,data['demand_id'],binding,require_live_ticket=not isolated)
            if self.autonomy is not None:
                if not isolated or not process:raise AuthorityRefused('AUTONOMY_CHECK_COMPLETION_REQUIRED')
                process_fact=json.loads(process['payload'])
                if not process_fact.get('isolation_receipt_digest') or any(
                        data[field]!=process_fact.get(field) for field in (
                            'reservation_id','isolation_admission_id','stdout_artifact_id','stderr_artifact_id',
                            'exit_code','status','capture_complete')):
                    raise AuthorityRefused('AUTONOMY_CHECK_COMPLETION_REQUIRED')
            out,stdout=self._artifact(db,run,data['stdout_artifact_id'],binding,require_complete=False);err,stderr=self._artifact(db,run,data['stderr_artifact_id'],binding,require_complete=False)
            for artifact,stream in ((out,'stdout'),(err,'stderr')):
                if artifact['source_kind']!='command' or artifact['stream']!=stream or artifact['source_invocation_id']!=data['invocation_id'] or artifact['reservation_id']!=data['reservation_id']:
                    raise AuthorityRefused('CHECK_ARTIFACT_SOURCE_MISMATCH')
                if (artifact['execution_exit_code'],artifact['execution_status'])!=(data['exit_code'],data['status']):raise AuthorityRefused('CHECK_EXECUTION_FACT_CONFLICT')
                if data['capture_complete'] and not artifact['capture_complete']:raise AuthorityRefused('CAPTURE_FACT_CONFLICT')
            effect=db.execute('SELECT * FROM effect_bindings WHERE invocation_id=? AND run_id=?',(data['invocation_id'],run)).fetchone()
            if not effect or effect['reservation_id']!=data['reservation_id'] or _json(json.loads(effect['content']).get('actual_args'))!=_json(demand['actual_args']):
                raise AuthorityRefused('DEMAND_ACTION_MISMATCH')
            # S3-a: when the Host declared an isolation policy, this check's evidence must name
            # the admission Core issued for it, and the captured artifacts must belong to that
            # same admission. A missing or replayed one is refused, never reinterpreted.
            if service is not None and service.enabled:
                admission_id=data.get('isolation_admission_id')
                if not admission_id:raise AuthorityRefused('ISOLATION_ADMISSION_REQUIRED')
                admission=service.consume(db,run,admission_id,data['demand_id'],data['invocation_id'],data['reservation_id'])
                if admission['check_id']!=check.check_id:raise AuthorityRefused('ISOLATION_ADMISSION_MISMATCH')
                for artifact in (out,err):
                    if artifact.get('isolation_admission_id')!=admission_id:
                        raise AuthorityRefused('ISOLATION_ARTIFACT_MISMATCH')
            source=db.execute('SELECT payload FROM resource_intents WHERE invocation_id=? AND run_id=?',(data['invocation_id'],run)).fetchone()
            if not source:raise AuthorityRefused('CHECK_EXECUTION_SOURCE_REQUIRED')
            execution_binding=json.loads(source[0])
            bound_demand=execution_binding['admission'].get('verification_demand_id')
            if bound_demand is not None and bound_demand!=demand['demand_id']:raise AuthorityRefused('DEMAND_ACTION_MISMATCH')
            plan=execution_binding['admission']['process_plan']
            if plan is None or plan.get('environment_recipe')!=demand['environment_recipe']:raise AuthorityRefused('CHECK_PROFILE_BINDING_CHANGED')
            if any(execution_binding[k]!=binding[k] for k in ('task_id','workspace_id','authority_revision','engine_generation','holder','owner_epoch')):raise AuthorityRefused('CHECK_EXECUTION_BINDING_STALE')
            if isolated:
                self.isolation_service.validate_registered_executable(check)
                checker_identity=digest(dict(check=check.model_dump(mode='json'),
                    recipe=self.autonomy['check_input_paths'][check.check_id],
                    supply=self.autonomy['supply_manifest_digest']))
            else:checker_identity=self._checker_identity(check,execution_binding)
            reservation=self.store._bound_reservation(db,data['reservation_id'],run)
            if not reservation['started'] or reservation['owner_epoch']!=epoch:raise AuthorityRefused('CHECK_NOT_DISPATCHED')
            raw_complete=data['capture_complete'] and out['capture_complete'] and err['capture_complete']
            complete=raw_complete;encoding_unknown=False
            try:stdout=stdout.decode('utf-8');stderr=stderr.decode('utf-8')
            except UnicodeError:
                stdout=stderr=''
                complete=False;encoding_unknown=True
            observation=Observation(invocation_id=data['invocation_id'],tool='run_tests',status=ObservationStatus.OUTCOME_UNKNOWN if encoding_unknown else ObservationStatus(data['status']),exit_code=data['exit_code'],truncated=not raw_complete,data=dict(argv=check.argv,stdout=stdout,stderr=stderr))
            reason=verifier.evaluate_check(check,observation,True)
            if not isolated:content=dict(data,stdout=out,stderr=err,demand=demand)
            def make():
                if db.execute('SELECT 1 FROM native_checks WHERE demand_id=?',(data['demand_id'],)).fetchone():raise AuthorityRefused('CHECK_EVIDENCE_ALREADY_RECORDED')
                from .completion_finality import record,raw_fact
                record(db,run,data['invocation_id'],data['reservation_id'],'KNOWN' if complete and data['status'] in ('SUCCEEDED','FAILED') and type(data['exit_code']) is int else 'UNKNOWN',raw_fact(data))
                result=dict(evidence_id='checked-'+uuid.uuid4().hex,**data,**binding,satisfied=reason is None,reason=reason,verification_source='HOST_ATTESTED',snapshot=demand['snapshot'],artifacts=[out,err],execution_binding=execution_binding,checker_identity=checker_identity)
                db.execute('INSERT INTO native_checks VALUES(?,?,?,?,?)',(result['evidence_id'],run,data['demand_id'],_json(result),_json(binding)))
                self.obligations.record_check(db,run,result)
                if complete and data['status'] in ('SUCCEEDED','FAILED') and type(data['exit_code']) is int:
                    db.execute('UPDATE effect_bindings SET settled=1 WHERE invocation_id=?',(data['invocation_id'],))
                if self.phase_version == 1:self._phase_reconcile(db,phase,binding)
                return result
            return self._idem(db,run,'evidence',data['idempotency_key'],content,make)

    def output_floor(self,run,reservation_id):
        with self.store._tx() as db:
            rows=db.execute('SELECT payload FROM native_checks WHERE run_id=?',(run,)).fetchall()
            return max((sum(a['size_bytes'] for a in json.loads(r[0])['artifacts']) for r in rows
                        if json.loads(r[0])['reservation_id']==reservation_id),default=0)

    def status(self,run,holder,epoch):
        claims={c.criterion_id:[] for c in self.spec.success_conditions}
        with self.store._tx() as db:
            current_binding=self._binding(db,run,holder,epoch)
            if self.phase_version==1:self._phase_reconcile(db,self._phase(db,run,current_binding),current_binding)
            for row in db.execute('SELECT * FROM native_reviews WHERE run_id=? AND decision=?',(run,'accept')):
                payload=json.loads(row['payload']);claims[payload['criterion_id']].append(row['id'])
            for row in db.execute('SELECT * FROM native_checks WHERE run_id=?',(run,)):
                payload=json.loads(row['payload'])
                demand=db.execute('SELECT payload FROM native_demands WHERE id=?',(row['demand_id'],)).fetchone()
                for cid in json.loads(demand[0])['check']['criterion_ids']:claims[cid].append(payload['evidence_id'])
        # Budget/effect status is authoritative even when no finish is proposed.
        self.store.ready_to_finish(run,holder,epoch)
        return self.finish(run,holder,epoch,claims)

    def _validate_profiles(self,binding):
        from .native_obligations import TrustedProfiles,Refused
        recipes=dict(getattr(self,'check_profiles',{}))
        if any(c.applicable and c.environment_profile!='default' for c in self.spec.verification_plan):
            # Mixed default/named plans preserve the existing sanitized default;
            # named environments are never replaced by it.
            if any(c.applicable and c.environment_profile=='default' for c in self.spec.verification_plan) and 'default' not in recipes:
                recipes['default']=dict(version=1,environment_kind='native_sanitized_v1',executables=dict(getattr(self,'command_executables',{})),private_environment={})
            try:self.obligations._engine(binding).check_plans(TrustedProfiles(recipes))
            except Refused as exc:raise AuthorityRefused(str(exc)) from exc

    def _recipe(self,check):
        from .native_obligations import TrustedProfiles,Refused
        if check.environment_profile=='default' and self.phase_version!=1:return None
        try:return TrustedProfiles(getattr(self,'check_profiles',{})).resolve(check.environment_profile)
        except Refused as exc:raise AuthorityRefused(str(exc)) from exc

    def finish(self,run,holder,epoch,claims):
        self._matrix()
        with self.store._tx() as db:
            binding=self._binding(db,run,holder,epoch)
            if set(claims)-{c.criterion_id for c in self.spec.success_conditions}:raise AuthorityRefused('UNKNOWN_CRITERION')
            projection=self.obligations.evaluate(db,run,binding,claims)
            missing=list(projection['deficits'])
            for criterion in projection['criteria']:
                if criterion['state']=='MECHANICAL_CHECKED' and not set(criterion['core_refs'])<=set(claims.get(criterion['criterion_id'],())):
                    criterion['state']='PENDING';criterion['core_refs']=[];missing.append('criterion:'+criterion['criterion_id'])
            result=dict(verdict='MORE_EVIDENCE_REQUIRED' if missing else 'PASS',reason='Core native acceptance',
                decided_under_authority_epoch=binding['authority_revision'],evidence_snapshot_hash=digest(projection),
                residual_deficit=sorted(set(missing)),acceptance_kind=projection['acceptance_kind'],criteria=projection['criteria'],obligations=projection['obligations'])
            db.execute('INSERT OR REPLACE INTO native_receipts VALUES(?,?,?,?,?)',(run,'finish','current',digest(claims),_json(result)))
            return result
