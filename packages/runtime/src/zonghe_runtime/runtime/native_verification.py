"""Core demands -> ordinary Broker -> raw process facts -> Core evaluation.

This host path never calls a model and never decides a criterion. A checkpoint
whose dispatch outcome is ambiguous is retained; an explicit retry cannot replay it.
"""
import hashlib
import json
import os
from pathlib import Path
import time
import threading

from .action import ActionProposal
from .native_commands import NativeCommandAdapter,NativeCommandConfig,_command_environment
from contextlib import contextmanager,ExitStack
from .raw_artifacts import TypedRawArtifactStorage
from .real_core_client_v05 import ResourceBounds, NativeCheckedEvidence
from .tool_args import ToolCallArgs


class IsolationAdmissionRefused(RuntimeError):
    """The Core admission for an isolated check was not granted. Nothing has started."""


def _sha256_file(path):
    import hashlib
    with open(path, "rb") as stream:
        return hashlib.sha256(stream.read()).hexdigest()


class VerificationRefused(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__(code)


class NativeVerificationDispatcher:
    def __init__(self, session):
        self.session = session
        if getattr(session.core, "protocol", None) != "ZR-ABI/0.5" or session.native_command_config is None:
            raise VerificationRefused("NATIVE_VERIFICATION_UNAVAILABLE")
        if not isinstance((session.broker.adapters or {}).get("run_tests"), NativeCommandAdapter):
            raise VerificationRefused("NATIVE_VERIFICATION_UNAVAILABLE")
        self.root = Path(session.run_home) / "native-verifications"
        self.root.mkdir(parents=True, exist_ok=True)
        self.raw = TypedRawArtifactStorage(root=Path(session.run_home) / "artifacts" / "raw")
        if self.phase_version==1:self._phase_owner()

    @property
    def phase_version(self):
        return getattr(self.session.core,'verification_phase_version',None)

    @property
    def autonomous(self):
        return bool(getattr(self.session, "autonomy", None))

    def _phase_owner(self):
        self.session._require_owner_thread()
        if getattr(self.session,'_owner_thread_id',None)!=threading.get_ident():raise VerificationRefused('VERIFICATION_OWNER_THREAD_REQUIRED')

    def _apply_host_writeback_once(self, request_id, state, row, session):
        """R58d/R59: Core admits THIS writeback -> Host writes -> Core settles -> snapshot -> re-verify.

        The R58b version wrote BEFORE any Core admission of the write itself, which is an
        authority gap: Core had admitted the *check*, never the *merge-back*. The correct order
        (R23 B/D) is:

          1. Core explicitly admits the writeback as an exact action
             (`authorize_action` with effect class `RECONCILABLE_WRITE`, the existing Core
             authority for a hash-reconciled write -- no Core contract change is needed);
          2. only then the Host writes, honouring the Core-bound target, preimage, planned
             content digest and byte cap, and settles the journal durably;
          3. the Core effect and the reserved budget are settled from the journal fact
             (SUCCEEDED -> applied; a hash-reconciled write that reported FAILED and changed
             nothing -> not_applied; anything ambiguous -> OUTCOME_UNKNOWN -- never a guessed
             KNOWN Core does not agree to);
          4. Core then mints a NEW check snapshot over the written tree
             (`activate_verification_phase` happens after this returns);
          5. the formal re-verification runs against that snapshot.

        R59 approval gate (owner instruction after R58g): the R58g probe script checked
        `allow` before writing, but this formal entrypoint did not. Wired here:

          * `allow` AND binding consistent (Core echoes the invocation_id, the binding_digest
            and the authority epoch of the exact body it was asked about) -> one write;
          * `prompt` -> ZERO writes and the row waits (WAITING_FOR_APPROVAL). Re-entry --
            same request, in-process or after a restart -- resumes with the SAME invocation,
            the SAME registered actual_args and the SAME budget reservation (both Core
            registrations are idempotent by invocation), and Core's `resume_approval`
            consumes the ticket exactly once: a consumed/denied/expired ticket is refused
            by Core and recorded here, never replayed by the Host;
          * any refusal (capability, scope, binding) -> zero bytes, recorded, never retried.

        A refusal before any write is a no-start. An ambiguous outcome is UNKNOWN and is
        never retried blindly.
        """
        plan=getattr(session,'_g03_writeback_plan',None)
        if not plan:
            return None
        if self._gate_path(request_id).is_file():
            # R60: the pre-phase gate owns this plan; every item was admitted, written and
            # settled BEFORE the phase existed. The row-level path must never re-run it
            # (a re-admission would hit the consumed ticket and falsely refuse the row).
            return None
        applied=state.setdefault('host_writeback',{})
        record=applied.get(request_id)
        if record is None:
            record={'settlement':'NOT_STARTED','results':[],'refusals':[],'admission':[],'pending':[]}
            applied[request_id]=record
        record.setdefault('pending',[])
        if self._controlled():
            record['settlement']='USER_CONTROL_STOP'
            self.persist(request_id,state)
            return record
        ws=Path(self.session.workspace)
        import base64 as _b64
        import hashlib as _h
        from .process_isolation import ControlledWriteback,WritebackRefused,_file_sha256

        # ---- 1. Core admission of the WRITEBACK itself (per target, exact) --------------
        try:
            policy=self.session._current_native_path_policy()
        except Exception:
            record['settlement']='SCOPE_UNAVAILABLE'
            self.persist(request_id,state)
            return record
        core=self.session.core
        done={r['rel'] for r in record['results']}
        refused_rels={r['rel'] for r in record['refusals']}
        journal=Path(self.root)/('writeback-'+str(request_id)[:40].replace(':','_'))
        journal.mkdir(parents=True,exist_ok=True)
        protected={r for r in getattr(policy,'must_not_modify',()) if r}
        for item in plan:
            rel=str(item.get('rel',''))
            if rel in done or rel in refused_rels:
                continue
            try:
                content=_b64.b64decode(str(item.get('content_b64','')),validate=True)
            except Exception:
                record['refusals'].append({'rel':rel,'code':'WRITEBACK_PLAN_CONTENT'})
                refused_rels.add(rel)
                continue
            if len(content)>1024*1024:
                record['refusals'].append({'rel':rel,'code':'WRITEBACK_BYTE_CAP_REFUSED'})
                refused_rels.add(rel)
                continue
            planned=_h.sha256(content).hexdigest()
            prior=next((p for p in record['pending'] if p['rel']==rel),None)
            fact=self._journal_fact(journal,rel,planned)
            if fact is not None and fact.get('state')=='SETTLED_KNOWN':
                # Restart recovery: an earlier attempt of THIS request already wrote these
                # exact bytes and the journal settled durably, but the checkpoint persist
                # did not survive. R60 (owner instruction + cold-review minor): reconcile
                # the DISK digest against the planned digest BEFORE trusting the journal;
                # a mismatch is an honest refusal, never a claimed recovery.
                target=ws/rel
                on_disk=_file_sha256(target) if target.is_file() else None
                if on_disk!=planned:
                    record['refusals'].append({'rel':rel,'code':'WRITEBACK_RECOVERY_DISK_MISMATCH'})
                    refused_rels.add(rel)
                    self._settle_writeback(core,{'invocation_id':self._writeback_invocation(str(row.get('invocation_id','')),rel,self._writeback_args_digest(rel,content)),
                        'tool':'apply_patch','args_digest':self._writeback_args_digest(rel,content),
                        'binding_digest':self._writeback_binding(rel,content)},status='OUTCOME_UNKNOWN',
                        rel=rel,wall_seconds=0.0,errors=record)
                    continue
                record['results'].append({'rel':rel,'state':'SETTLED_KNOWN',
                    'on_disk_digest_matches':True,'invocation':str(fact.get('invocation','')),
                    'recovered_from_journal':'DISK_RECONCILED'})
                done.add(rel)
                self._settle_writeback(core,{'invocation_id':self._writeback_invocation(str(row.get('invocation_id','')),rel,self._writeback_args_digest(rel,content)),
                    'tool':'apply_patch','args_digest':self._writeback_args_digest(rel,content),
                    'binding_digest':self._writeback_binding(rel,content)},status='SUCCEEDED',
                    rel=rel,wall_seconds=0.0,errors=record)
                continue
            if fact is not None and fact.get('state') in ('PENDING','UNKNOWN'):
                # Crash between the target write and the journal settlement (PENDING), or a
                # settlement that saw the disk disagree (UNKNOWN). The disk digest decides:
                # the planned bytes verifiably on disk are a settled fact; anything else is
                # an ambiguous outcome that is never rewritten here.
                target=ws/rel
                on_disk=_file_sha256(target) if target.is_file() else None
                recovered=dict(invocation_id=self._writeback_invocation(str(row.get('invocation_id','')),rel,self._writeback_args_digest(rel,content)),
                    tool='apply_patch',args_digest=self._writeback_args_digest(rel,content),
                    binding_digest=self._writeback_binding(rel,content))
                if fact.get('state')=='PENDING' and on_disk==planned:
                    record['results'].append({'rel':rel,'state':'SETTLED_KNOWN',
                        'on_disk_digest_matches':True,'invocation':str(fact.get('invocation','')),
                        'recovered_from_journal':'PENDING_VERIFIED_ON_DISK'})
                    done.add(rel)
                    self._settle_writeback(core,recovered,status='SUCCEEDED',rel=rel,
                        wall_seconds=0.0,errors=record)
                else:
                    record['refusals'].append({'rel':rel,
                        'code':'WRITEBACK_RECOVERY_UNVERIFIED' if fact.get('state')=='PENDING' else 'WRITEBACK_RECOVERY_UNKNOWN'})
                    refused_rels.add(rel)
                    self._settle_writeback(core,recovered,status='OUTCOME_UNKNOWN',rel=rel,
                        wall_seconds=0.0,errors=record)
                continue
            target=ws/rel
            preimage=target.read_bytes() if target.is_file() else b''
            if prior is not None:
                # Resume of an earlier `prompt`: the preimage the ticket was minted against
                # must still be on disk and the plan must be unchanged, otherwise this
                # re-entry must not consume the authorization at all. The ticket itself is
                # left to Core's own expiry -- no fake release is manufactured here.
                if item.get('content_b64')!=prior['content_b64'] or _h.sha256(preimage).hexdigest()!=prior['preimage_sha256']:
                    record['refusals'].append({'rel':rel,'code':'WRITEBACK_RESUME_PREIMAGE_OR_PLAN_CHANGED'})
                    record['pending'].remove(prior)
                    refused_rels.add(rel)
                    continue
            try:
                admission=self._admit_writeback(core,str(row.get('invocation_id','')),rel=rel,content=content,preimage=preimage)
            except Exception as exc:
                code=str(getattr(exc,'code',None) or type(exc).__name__)
                if not code.startswith('WRITEBACK_NOT_ADMITTED'):
                    code='WRITEBACK_NOT_ADMITTED:'+code
                record['refusals'].append({'rel':rel,'code':code})
                if prior is not None:record['pending'].remove(prior)
                refused_rels.add(rel)
                continue
            record['admission'].append(admission)
            if admission.get('outcome')!='allow':
                # `prompt` is NOT a write permit: keep waiting with zero writes. The Core
                # ticket (same deterministic invocation) is consumed on a later re-entry
                # after the exact approval is granted through the formal channel.
                if prior is None:
                    record['pending'].append({'rel':rel,'invocation_id':admission.get('invocation_id'),
                        'approval_request_id':admission.get('approval_request_id'),
                        'reservation_id':admission.get('reservation_id'),
                        'preimage_sha256':_h.sha256(preimage).hexdigest(),
                        'planned_sha256':planned,'content_b64':str(item.get('content_b64',''))})
                else:
                    prior.update(approval_request_id=admission.get('approval_request_id'))
                continue
            # ---- binding consistency: write only what Core answered about ---------------
            expected_binding=self._writeback_binding(rel,content)
            if (admission.get('binding_digest')!=expected_binding
                    or admission.get('echoed_invocation_id')!=admission.get('invocation_id')
                    or admission.get('decided_under_authority_epoch')!=core.authority_revision):
                record['refusals'].append({'rel':rel,'code':'WRITEBACK_BINDING_MISMATCH'})
                if prior is not None:record['pending'].remove(prior)
                refused_rels.add(rel)
                self._settle_writeback(core,admission,status='OUTCOME_UNKNOWN',rel=rel,
                    wall_seconds=0.0,errors=record)
                continue
            if prior is not None:
                record['pending'].remove(prior)  # consumed by this allow
            # ---- 2. Host write, bound to the Core-admitted identity --------------------
            wb=ControlledWriteback(ws,{rel},protected,journal)
            started=time.monotonic()
            try:
                outcome=wb.write(rel,content,preimage=preimage)
            except WritebackRefused as refused:
                record['refusals'].append({'rel':rel,'code':refused.code})
                refused_rels.add(rel)
                # The ticket (if consumed by the allow above) started a Core effect that
                # changed nothing: settle the fact, never leave it dangling.
                self._settle_writeback(core,admission,status='FAILED',rel=rel,
                    wall_seconds=time.monotonic()-started,errors=record)
            except Exception:
                record['refusals'].append({'rel':rel,'code':'WRITEBACK_UNEXPECTED_FAILURE'})
                refused_rels.add(rel)
                self._settle_writeback(core,admission,status='OUTCOME_UNKNOWN',rel=rel,
                    wall_seconds=time.monotonic()-started,errors=record)
            else:
                record['results'].append({'rel':rel,'state':outcome['state'],
                    'on_disk_digest_matches':outcome['on_disk_digest_matches'],
                    'invocation':outcome['invocation'],
                    'admission_id':admission.get('admission_id'),
                    'invocation_id':admission.get('invocation_id')})
                done.add(rel)
                self._settle_writeback(core,admission,
                    status='SUCCEEDED' if outcome['state']=='SETTLED_KNOWN' else 'OUTCOME_UNKNOWN',
                    rel=rel,wall_seconds=time.monotonic()-started,errors=record)
        states=[r['state'] for r in record['results']]
        if record['pending']:
            record['settlement']='WAITING_FOR_APPROVAL'
        elif not record['results']:
            record['settlement']='REFUSED_BEFORE_ANY_WRITE'
        elif any(s!='SETTLED_KNOWN' for s in states):
            record['settlement']='UNKNOWN'
        else:
            record['settlement']='SETTLED_KNOWN'
        self.persist(request_id,state)
        return record

    @staticmethod
    def _writeback_args_digest(rel, content):
        import base64 as _b64
        args=ToolCallArgs(args=dict(changes=[dict(op='update',path=rel,
            content=_b64.b64encode(content).decode('ascii'))]))
        return args.digest

    def _writeback_binding(self, rel, content):
        import hashlib as _h
        return _h.sha256(f"apply_patch|{self._writeback_args_digest(rel,content)}".encode("utf-8")).hexdigest()[:32]

    def _writeback_invocation(self, row, rel, args_digest):
        import hashlib as _h
        return 'writeback-'+_h.sha256((str(row.get('invocation_id',''))+'\x00'+rel+'\x00'+args_digest).encode()).hexdigest()[:32]

    @staticmethod
    def _journal_fact(journal_dir, rel, planned_sha256):
        """The durable journal is the write fact, not the checkpoint row.

        Returns the latest journal record for this exact target+planned digest, so a crash
        between the target write and the checkpoint persist is recovered from disk instead
        of being rewritten (a rewrite would double-apply or fake-settle)."""
        facts=[]
        try:
            entries=sorted(Path(journal_dir).glob('*.json'))
        except OSError:
            return None
        for entry in entries:
            try:
                rec=json.loads(entry.read_text(encoding="utf-8"))
            except Exception:
                continue
            if (isinstance(rec,dict) and rec.get('target')==rel
                    and rec.get('planned_sha256')==planned_sha256
                    and rec.get('state') in ('PENDING','SETTLED_KNOWN','UNKNOWN')):
                facts.append(rec)
        return facts[-1] if facts else None

    def _settle_writeback(self, core, admission, *, status, rel, wall_seconds, errors):
        """Settle the Core effect and the reserved budget from the journal fact.

        `status` is Core's own settlement status vocabulary (SUCCEEDED / FAILED /
        OUTCOME_UNKNOWN); Core maps a hash-reconciled write that reported FAILED and
        changed nothing to not_applied. A settlement refusal is recorded, never swallowed:
        the budget then settles `unknown`, so no KNOWN usage is claimed without Core
        agreement, and no reservation is left dangling after a consumed approval.
        """
        from ..abi.hypercalls import SettleEffectRequest
        outcome_certainty='known'
        try:
            core.settle_effect(SettleEffectRequest(
                invocation_id=admission['invocation_id'],tool=admission.get('tool','apply_patch'),
                effect_class='RECONCILABLE_WRITE',args_digest=admission.get('args_digest',''),
                binding_digest=admission.get('binding_digest',''),outcome=status,
                affected_paths=(rel,) if status=='SUCCEEDED' else ()),
                authority_epoch=core.authority_revision)
        except Exception as exc:
            errors.setdefault('settlement_errors',[]).append(
                {'rel':rel,'stage':'effect','code':getattr(exc,'code',None) or type(exc).__name__})
            outcome_certainty='unknown'
        reservation=core._tool_budgets.get(admission['invocation_id'])
        if reservation is None:
            # Restart recovery: the client-side cache is gone, but the reservation itself
            # lives in Core. The registration is idempotent by invocation, so re-deriving
            # it here binds the settle to the ORIGINAL reservation, never a second one.
            try:
                reservation=core.prepare_tool_budget(admission['invocation_id'],
                    bounds=ResourceBounds(requests=0,tool_calls=1,tokens=0,output_bytes=0,wall_seconds=300),
                    action_class='tool_call')
            except Exception as exc:
                errors.setdefault('settlement_errors',[]).append(
                    {'rel':rel,'stage':'usage','code':'WRITEBACK_RESERVATION_UNAVAILABLE:'+(getattr(exc,'code',None) or type(exc).__name__)})
                return
        try:
            usage=core.settle_usage(reservation.reservation_id,actual=ResourceBounds(
                requests=0,tool_calls=1,tokens=0,output_bytes=0,
                wall_seconds=max(1,int(wall_seconds))),outcome_certainty=outcome_certainty)
            if usage is not None and usage.overrun:
                errors.setdefault('settlement_errors',[]).append(
                    {'rel':rel,'stage':'usage','code':'WRITEBACK_USAGE_OVERRUN'})
        except Exception as exc:
            errors.setdefault('settlement_errors',[]).append(
                {'rel':rel,'stage':'usage','code':getattr(exc,'code',None) or type(exc).__name__})

    def _admit_writeback(self, core, seed, *, rel, content, preimage):
        """Ask Core to admit ONE writeback as an exact, scope-checked action.

        Reuses the existing Core authority (`authorize_action` + `RECONCILABLE_WRITE`): Core
        re-derives allowed/protected scope from its own workspace, binds the args digest, and
        may answer `prompt` (Exact approval) -- all unchanged Core semantics. A `prompt` is
        NOT a write permit: the caller must keep waiting and use the one-shot approval resume.
        The invocation is deterministic (seed + target + planned digest), so a re-entry
        after an approval or a restart hits the SAME Core registration: `reserve_budget` is
        idempotent by idempotency key and `authorize_action` routes an ALLOWED ticket through
        `resume_approval`, consuming it exactly once. `seed` is the row's invocation id for
        the legacy row-level path, `gate:<request_id>` for the R60 pre-phase gate.
        """
        import base64 as _b64
        import hashlib as _h
        from .tool_args import ToolCallArgs
        args=ToolCallArgs(args=dict(changes=[dict(op='update',path=rel,
            content=_b64.b64encode(content).decode('ascii'))]))
        invocation_id='writeback-'+_h.sha256((str(seed)+'\x00'+rel+'\x00'+args.digest).encode()).hexdigest()[:32]
        result=core.admit_writeback_action(
            invocation_id=invocation_id, action='apply_patch', args_digest=args.digest,
            actual_args=args.args, preimage_sha256=_h.sha256(preimage).hexdigest(),
            planned_sha256=_h.sha256(content).hexdigest(), target=rel)
        return dict(admission_id=result.get('invocation_id') or invocation_id,
                    invocation_id=invocation_id,
                    echoed_invocation_id=result.get('invocation_id'),
                    outcome=result.get('outcome'),
                    binding_digest=result.get('binding_digest'),
                    args_digest=args.digest,
                    tool='apply_patch',
                    approval_request_id=result.get('approval_request_id'),
                    reservation_id=result.get('reservation_id'),
                    decided_under_authority_epoch=result.get('decided_under_authority_epoch'),
                    preimage_sha256=_h.sha256(preimage).hexdigest(),
                    planned_sha256=_h.sha256(content).hexdigest())

    def _path(self, request_id):
        if type(request_id) is not str or not 1 <= len(request_id) <= 128 or not request_id.strip():
            raise VerificationRefused("VERIFICATION_REQUEST_INVALID")
        return self.root / (hashlib.sha256(request_id.encode()).hexdigest() + ".json")

    def _binding(self):
        core = self.session.core
        return dict(run_id=self.session.run_id, authority_revision=core.authority_revision,
            holder=core.holder, owner_epoch=core.owner_epoch, engine_generation=core.engine_generation)

    def persist(self, request_id, state):
        self.session._require_owner_thread()
        path = self._path(request_id)
        temporary = path.with_suffix(".tmp")
        data = json.dumps(state, ensure_ascii=False, allow_nan=False).encode("utf-8")
        if len(data) > 1 << 20:
            raise VerificationRefused("VERIFICATION_CHECKPOINT_LIMIT")
        with temporary.open("wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        temporary.replace(path)
        if os.name != "nt":
            descriptor = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)

    def prepare(self, request_id, *, completed_only=False):
        self.session._require_owner_thread()
        path = self._path(request_id)
        if completed_only and not path.is_file():
            raise VerificationRefused("VERIFICATION_CHECKPOINT_REQUIRED")
        if path.exists():
            if path.stat().st_size > 1 << 20:
                raise VerificationRefused("VERIFICATION_CHECKPOINT_LIMIT")
            state = json.loads(path.read_text(encoding="utf-8"))
            if state["binding"] != self._binding() or state["request_id"] != request_id:
                raise VerificationRefused("VERIFICATION_BINDING_STALE")
            if completed_only:
                rows = state.get("checks")
                if state.get("state") != "EVIDENCE_RECORDED" or type(rows) is not list or not 1 <= len(rows) <= 64:
                    raise VerificationRefused("VERIFICATION_NOT_COMPLETED")
                for row in rows:
                    if type(row) is not dict or row.get("state") != "EVIDENCE_RECORDED":
                        raise VerificationRefused("VERIFICATION_NOT_COMPLETED")
                    try:
                        checked = NativeCheckedEvidence.model_validate({key: row[key] for key in NativeCheckedEvidence.model_fields if key in row})
                    except ValueError:
                        raise VerificationRefused("VERIFICATION_NOT_COMPLETED") from None
                    demand = row.get("demand")
                    if (not checked.evidence_id or not checked.invocation_id or not checked.capture_complete
                            or checked.status == "OUTCOME_UNKNOWN" or checked.exit_code is None
                            or any(row.get(key) != value for key, value in self._binding().items())
                            or type(demand) is not dict or demand.get("invocation_id") != checked.invocation_id
                            or demand.get("demand_id") != checked.demand_id
                            or any(demand.get(key) != value for key, value in self._binding().items())):
                        raise VerificationRefused("VERIFICATION_NOT_COMPLETED")
            if state['state'] not in {'EVIDENCE_RECORDED','OUTCOME_UNKNOWN','REFUSED'}:
                if self.phase_version==1:
                    phase=self.session.core.read_original_demand(cycle_key='verification:'+request_id)
                    if (state.get('phase_version'),state.get('phase_id'),state.get('policy_digest'))!=(1,phase.phase_id,phase.policy_digest):raise VerificationRefused('VERIFICATION_CHECKPOINT_CHANGED')
                    original=phase.demands
                    records={d.demand_id:d.model_dump(mode='json') for d in original}
                    for row in state['checks']:
                        if records.get(row['original_demand']['demand_id'])!=row['original_demand']:raise VerificationRefused('VERIFICATION_CHECKPOINT_CHANGED')
                        if row.get('activated') and row['state'] in {'PREPARED','WAITING_FOR_APPROVAL','EVIDENCE_RECORDED'}:
                            activation=self.session.core.activate_verification_phase(original_demand_id=row['original_demand']['demand_id'])
                            if activation.demand.model_dump(mode='json')!=row['demand']:raise VerificationRefused('VERIFICATION_CHECKPOINT_CHANGED')
                    return state
                original=self.session.core.request_verification(idempotency_key='verification:'+request_id)
                records={d.invocation_id:d.model_dump(mode='json') for d in original}
                if any(records.get(row['invocation_id'])!=row['demand'] for row in state['checks']):raise VerificationRefused('VERIFICATION_CHECKPOINT_CHANGED')
            return state
        demands = self.session.core.request_verification(idempotency_key="verification:" + request_id)
        if not demands or len(demands) > 64:
            raise VerificationRefused("NO_DECLARED_VERIFICATION")
        state = dict(request_id=request_id, binding=self._binding(), state="PREPARED", checks=[])
        if self.phase_version==1:
            self._phase_owner()
            phase=self.session.core.read_original_demand(cycle_key='verification:'+request_id)
            state.update(phase_version=1,phase_id=phase.phase_id,policy_digest=phase.policy_digest,cycle_key='verification:'+request_id)
        for demand in demands:
            identifier = demand.invocation_id
            state["checks"].append(dict(demand=demand.model_dump(mode="json"), invocation_id=identifier,
                attempt_id=identifier, state="PREPARED"))
            if self.phase_version==1:state['checks'][-1].update(original_demand=demand.model_dump(mode='json'),original_invocation_id=identifier,activated=False)
        self.persist(request_id, state)
        return state

    def _unknown(self, request_id, state, row, code):
        row.update(state="OUTCOME_UNKNOWN", reason=code)
        state["state"] = "OUTCOME_UNKNOWN"
        state.pop('acceptance',None)
        reservation = self.session.core._tool_budgets.get(row["invocation_id"])
        reservation_id = (reservation.reservation_id if reservation is not None
                          else row.get("reservation_id") if self.autonomous else None)
        if reservation_id is not None:
            try:
                self.session.core.settle_usage(reservation_id, actual=None, outcome_certainty="unknown")
            except Exception:
                pass  # Retain the stronger Core fact; no speculative refund.
        self.persist(request_id, state)
        return state

    def _release_isolated_before_claim(self, request_id, state, row, reason):
        """Only Core can prove the launch claim never happened."""
        reservation_id = row.get("reservation_id")
        if reservation_id:
            zero = ResourceBounds(requests=0, tool_calls=0, tokens=0, output_bytes=0, wall_seconds=0)
            try:
                receipt = self.session.core.settle_usage(
                    reservation_id, actual=None, outcome_certainty="known", release=True)
                if (receipt.reservation_id != reservation_id or not receipt.released
                        or receipt.outcome_certainty != "known" or receipt.actual not in (None, zero)):
                    raise VerificationRefused("AUTONOMY_NO_DISPATCH_UNPROVEN")
            except Exception:
                return self._unknown(request_id, state, row, "AUTONOMY_ISOLATION_LAUNCH_UNKNOWN")
        else:
            return self._unknown(request_id, state, row, "AUTONOMY_RESERVATION_UNKNOWN")
        row.update(state="REFUSED", reason=reason)
        state.update(state="REFUSED", reason=reason)
        self.persist(request_id, state)
        return state

    def _complete_isolated_check(self, request_id, state, row):
        from .native_process import submit_isolated_check_process

        core = self.session.core
        capture = row["capture"]
        identity = dict(invocation_id=row["invocation_id"], reservation_id=row["reservation_id"])
        try:
            if row["state"] == "CAPTURE_SEALED":
                process = submit_isolated_check_process(
                    core, **identity, actual_args=row["demand"]["actual_args"], capture=capture)
                if process.state != "KNOWN" or not process.effect_closed or not capture["capture_complete"]:
                    return self._unknown(request_id, state, row, "AUTONOMY_ISOLATION_PROCESS_UNKNOWN")
                row["state"] = "PROCESS_COMMITTED"
                self.persist(request_id, state)
            if row["state"] == "PROCESS_COMMITTED":
                evidence = core.submit_checked_evidence(
                    idempotency_key="checked:" + row["invocation_id"],
                    demand_id=row["demand"]["demand_id"], **identity,
                    **{key: capture[key] for key in ("stdout_artifact_id", "stderr_artifact_id",
                        "exit_code", "status", "capture_complete", "isolation_admission_id")})
                row.update(evidence.model_dump(mode="json"), state="CHECK_COMMITTED")
                self.persist(request_id, state)
            actual = ResourceBounds(requests=0, tool_calls=1, tokens=0, output_bytes=capture["output_bytes"],
                                    wall_seconds=capture["wall_seconds"])
            usage = core.settle_usage(row["reservation_id"], actual=actual, outcome_certainty="known")
            if usage.overrun or usage.outcome_certainty != "known" or usage.released:
                return self._unknown(request_id, state, row, "MEASURED_BUDGET_OVERRUN")
        except Exception as exc:
            # Keep the exact completion request for owner recovery. There is no process replay.
            return dict(state, state="OUTCOME_UNKNOWN",
                        reason=getattr(exc, "code", "AUTONOMY_CHECK_RECEIPT_UNAVAILABLE"))
        row.update(state="EVIDENCE_RECORDED", diagnostics=capture["diagnostics"])
        self.persist(request_id, state)
        return None

    @contextmanager
    def _check_adapter(self,demand):
        adapter=self.session.broker.adapters['run_tests']
        if self.session.core.verification_demand(invocation_id=demand['invocation_id'])!=demand:raise VerificationRefused('VERIFICATION_CHECKPOINT_CHANGED')
        summary=demand['environment_recipe']
        if summary is None:
            if demand['check']['environment_profile']!='default':raise VerificationRefused('CHECK_PROFILE_REQUIRED')
            previous_factory=adapter._trusted_environment_for
            def environment(config):
                if self._controlled():raise VerificationRefused('USER_CONTROL_STOP')
                return previous_factory(config) if previous_factory is not None else _command_environment(config.executables)
            adapter._trusted_environment_for=environment
            try:yield adapter
            finally:adapter._trusted_environment_for=previous_factory
            return
        if summary['name']!=demand['check']['environment_profile']:raise VerificationRefused('CHECK_PROFILE_BINDING_CHANGED')
        recipe=self.session.core.host_check_recipe(profile_name=summary['name'],profile_digest=summary['digest'])
        env=recipe['private_environment']
        env_digest=hashlib.sha256(json.dumps(env,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()).hexdigest()
        if summary['environment_digest']!=env_digest or summary['executables']!=recipe['executables']:raise VerificationRefused('CHECK_PROFILE_BINDING_CHANGED')
        previous_config=adapter.config;previous_factory=adapter._trusted_environment_for
        config=NativeCommandConfig(executables=tuple(sorted(recipe['executables'].items())),max_output_bytes=previous_config.max_output_bytes,max_timeout_s=previous_config.max_timeout_s,max_argument_bytes=previous_config.max_argument_bytes)
        def environment(config):
            if self._controlled():raise VerificationRefused('USER_CONTROL_STOP')
            value=_command_environment(config.executables)
            value.update(env)
            return value
        adapter.config=config;adapter._trusted_environment_for=environment
        try:yield adapter
        finally:adapter.config=previous_config;adapter._trusted_environment_for=previous_factory

    @contextmanager
    def _phase_adapter(self,request_id,state,member,adapter,entry):
        self._phase_owner()
        recipe=self.session.core.host_check_recipe(profile_name=member.environment_recipe.name,profile_digest=member.environment_recipe.digest)
        env=recipe['private_environment']
        if hashlib.sha256(json.dumps(env,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()).hexdigest()!=member.environment_recipe.environment_digest or recipe['executables']!=member.environment_recipe.executables:raise VerificationRefused('PHASE_IDENTITY_CHANGED')
        previous_config=adapter.config;previous_factory=adapter._trusted_environment_for;previous_invoke=adapter.invoke
        lock=threading.Lock();claimed=dict(invoke=False,factory=False)
        config=NativeCommandConfig(executables=tuple(sorted(recipe['executables'].items())),max_output_bytes=previous_config.max_output_bytes,max_timeout_s=previous_config.max_timeout_s,max_argument_bytes=previous_config.max_argument_bytes)
        def invoke(invocation):
            self._phase_owner()
            if self._controlled():raise VerificationRefused('USER_CONTROL_STOP')
            with lock:
                if claimed['invoke']:raise VerificationRefused('VERIFICATION_DISPATCH_ALREADY_ENTERED')
                if invocation.attempt_id!=member.invocation_id or invocation.tool_id!=('run_tests' if member.kind=='CHECK' else 'run_command'):raise VerificationRefused('PHASE_REFERENCE_MISMATCH')
                if member.kind=='CHECK' and dict(invocation.args)!=member.actual_args:raise VerificationRefused('PHASE_IDENTITY_CHANGED')
                argv,cwd,timeout=adapter._arguments(invocation)
                if argv!=member.execution_argv or os.path.normcase(cwd)!=os.path.normcase(member.execution_cwd) or timeout!=member.execution_timeout_s:raise VerificationRefused('PHASE_IDENTITY_CHANGED')
                claimed['invoke']=True
            return previous_invoke(invocation)
        def environment(config):
            self._phase_owner()
            if self._controlled():raise VerificationRefused('USER_CONTROL_STOP')
            with lock:
                target=entry()
                if not claimed['invoke'] or claimed['factory'] or target is None or target.get('dispatch_fence_entered') or target.get('state')!='DISPATCHING':raise VerificationRefused('VERIFICATION_DISPATCH_ALREADY_ENTERED')
                claimed['factory']=True
                target['dispatch_fence_entered']=True
                self.persist(request_id,state)
            self.session.core.claim_verification_dispatch(member)
            if self._controlled() or adapter._cancel.is_set():raise VerificationRefused('USER_CONTROL_STOP')
            return dict(env)  # Complete sealed replacement; never ambient overlay.
        adapter.config=config;adapter.invoke=invoke;adapter._trusted_environment_for=environment
        try:yield adapter
        finally:adapter.config=previous_config;adapter.invoke=previous_invoke;adapter._trusted_environment_for=previous_factory

    def _hook(self, point, request_id, state, row=None, *, occurrence=0):
        from .session import RuntimeSession
        from .extensions import HookOutcome
        hooks=state.setdefault('hooks',dict(entries={},stop_vetoes_used=0))
        def persist(event,**data):
            self.persist(request_id,state)
        method=getattr(self.session,'dispatch_lifecycle_hooks',None)
        kwargs=dict(checkpoint=hooks,persist_event=persist,cycle_id=state.get('cycle_key',request_id),
            check_invocation_id=row.get('original_invocation_id',row['invocation_id']) if row else '',occurrence=occurrence)
        if self.phase_version==1:
            self._phase_owner()
            phase=self.session.core._verification_phase
            anchor=row['original_demand']['demand_id'] if row else phase.demands[0 if point=='session' and occurrence==0 else -1].demand_id
            members=[m for m in phase.members if m.kind=='HOOK' and m.point==point and m.original_demand_id==anchor and m.occurrence==occurrence]
            with ExitStack() as contexts:
                family=self.session.extension_tools
                for member in members:
                    adapter=getattr(family,'internal_hook_adapters',{}).get(member.tool_id)
                    if adapter is None:raise VerificationRefused('PHASE_REQUIRED_HOOK_UNAVAILABLE')
                    contexts.enter_context(self._phase_adapter(request_id,state,member,adapter.command,lambda m=member:hooks['entries'].get(m.invocation_id)))
                if callable(method):return method(point,**kwargs)
                raise VerificationRefused('VERIFICATION_OWNER_THREAD_REQUIRED')
        if callable(method):return method(point,**kwargs)
        # Component callers must still use the same implementation, never a
        # separate permission/Hook algorithm.
        return RuntimeSession._dispatch_lifecycle_hooks(self.session,point,settle_capture=lambda *_:(False,()),**kwargs)

    def _controlled(self):
        service=getattr(self.session,'inbox_service',None)
        if service is not None:
            self.session._require_owner_thread()
            service.drain_all()
        event=getattr(self.session,'_stop_requested',None)
        return bool(event and event.is_set()) or getattr(self.session,'execution_control','running') in ('pause','cancel')

    def _gate_path(self, request_id):
        if type(request_id) is not str or not request_id.strip():
            raise VerificationRefused("VERIFICATION_REQUEST_INVALID")
        return self.root / ('writeback-gate-' + hashlib.sha256(request_id.encode()).hexdigest()[:32] + '.json')

    def _persist_gate(self, request_id, gate):
        self.session._require_owner_thread()
        path = self._gate_path(request_id)
        temporary = path.with_suffix(".tmp")
        data = json.dumps(gate, ensure_ascii=False, allow_nan=False, sort_keys=True).encode("utf-8")
        with temporary.open("wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        temporary.replace(path)

    def _load_gate(self, request_id):
        path = self._gate_path(request_id)
        if not path.is_file():
            return None
        try:
            gate = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            raise VerificationRefused("G03_WRITEBACK_GATE_CORRUPT") from None
        if (type(gate) is not dict or gate.get("request_id") != request_id
                or gate.get("binding") != self._binding()):
            raise VerificationRefused("G03_WRITEBACK_GATE_STALE")
        return gate

    def _hook_governs_writeback(self):
        """R61: a session/pre_tool lifecycle hook cannot be consulted before this gate.

        D7(b) runs the whole Host merge-back before the verification phase exists.
        `session`/`pre_tool` hooks are Core members of that phase, so in this
        pre-phase window they cannot be dispatched. Writing first and asking the
        hook afterwards would make a DENY/ASK retroactively ineffective for a
        workspace that already changed. Where such a hook is enabled, the Host
        refuses to write here (zero admission, zero bytes, zero journal); the
        ordinary verification phase still runs and the hook decision remains
        authoritative for every action it governs. Unreadable policy fails closed.
        """
        family = getattr(self.session, "extension_tools", None)
        bindings = getattr(family, "internal_hook_bindings", None) if family is not None else None
        if not bindings:
            return False
        try:
            registry = family.registry
        except Exception:
            return True
        for binding in bindings.values():
            points = set(getattr(binding, "hook_points", ()) or ())
            if not points & {"session", "pre_tool"}:
                continue
            extension = registry.get(getattr(binding, "extension_id", "")) if registry is not None else None
            if extension is None or getattr(extension, "enabled", False):
                return True
        return False

    def _apply_host_writeback_gate(self, request_id):
        """R60 / D7(b): run the WHOLE writeback plan BEFORE the verification phase exists.

        Same authority chain as the row-level path (Core admits each item -> Host writes
        once under target+preimage+digest+cap -> journal settles durably -> Core effect and
        usage settle from the journal fact), with two differences:
          * the invocation seed is `gate:<request_id>` (its own deterministic namespace);
          * the durable gate state lives in its own file, because the verification
            checkpoint (and the phase) do not exist until this gate completes. Creating
            the phase only after the gate means phase creation's own guard sees every
            pre-existing effect settled+known, and activation skips them as
            initial_effects -- no Core change, no new permissions, and the request id is
            never changed (PHASE_CYCLE_CONFLICT stays a live constraint).
        A `prompt` parks the gate in WAITING with zero writes; the formal approval
        re-enters `run()`, which resumes the SAME invocation and consumes the ticket
        exactly once. A SETTLED_KNOWN journal fact is trusted only after the on-disk
        digest reconciles with the planned digest (owner R60 instruction).
        """
        plan=getattr(self.session,'_g03_writeback_plan',None)
        if not plan:
            return None
        gate=self._load_gate(request_id)
        if gate is not None and gate.get('state')=='COMPLETED':
            return gate
        if gate is None and self._hook_governs_writeback():
            # R61 fail-closed boundary: a session/pre_tool hook is a phase member and
            # cannot govern a write performed before the phase exists. Do not write.
            gate=dict(request_id=request_id,binding=self._binding(),state='COMPLETED',
                results=[],refusals=[{'rel':'*','code':'G03_WRITEBACK_HOOK_GOVERNED'}],
                admission=[],pending=[],settlement='HOOK_GOVERNED_NO_WRITE')
            self._persist_gate(request_id,gate)
            return gate
        if gate is None:
            gate=dict(request_id=request_id,binding=self._binding(),state='RUNNING',
                results=[],refusals=[],admission=[],pending=[],settlement='NOT_STARTED')
        if self._controlled():
            gate['settlement']='USER_CONTROL_STOP'
            self._persist_gate(request_id,gate)
            return gate
        import base64 as _b64
        import hashlib as _h
        from .process_isolation import ControlledWriteback,WritebackRefused,_file_sha256
        try:
            policy=self.session._current_native_path_policy()
        except Exception:
            gate['settlement']='SCOPE_UNAVAILABLE'
            self._persist_gate(request_id,gate)
            return gate
        core=self.session.core
        seed='gate:'+request_id
        ws=Path(self.session.workspace)
        done={r['rel'] for r in gate['results']}
        refused_rels={r['rel'] for r in gate['refusals']}
        journal=self.root/('writeback-gate-'+hashlib.sha256(request_id.encode()).hexdigest()[:32])
        journal.mkdir(parents=True,exist_ok=True)
        protected={r for r in getattr(policy,'must_not_modify',()) if r}
        for item in plan:
            rel=str(item.get('rel',''))
            if rel in done or rel in refused_rels:
                continue
            try:
                content=_b64.b64decode(str(item.get('content_b64','')),validate=True)
            except Exception:
                gate['refusals'].append({'rel':rel,'code':'WRITEBACK_PLAN_CONTENT'})
                refused_rels.add(rel)
                continue
            if len(content)>1024*1024:
                gate['refusals'].append({'rel':rel,'code':'WRITEBACK_BYTE_CAP_REFUSED'})
                refused_rels.add(rel)
                continue
            planned=_h.sha256(content).hexdigest()
            prior=next((q for q in gate['pending'] if q['rel']==rel),None)
            fact=self._journal_fact(journal,rel,planned)
            if fact is not None:
                target=ws/rel
                on_disk=_file_sha256(target) if target.is_file() else None
                recovered=dict(invocation_id=self._writeback_invocation(seed,rel,self._writeback_args_digest(rel,content)),
                    tool='apply_patch',args_digest=self._writeback_args_digest(rel,content),
                    binding_digest=self._writeback_binding(rel,content))
                if fact.get('state')=='SETTLED_KNOWN' and on_disk==planned:
                    gate['results'].append({'rel':rel,'state':'SETTLED_KNOWN',
                        'on_disk_digest_matches':True,'invocation':str(fact.get('invocation','')),
                        'recovered_from_journal':'DISK_RECONCILED'})
                    done.add(rel)
                    self._settle_writeback(core,recovered,status='SUCCEEDED',rel=rel,
                        wall_seconds=0.0,errors=gate)
                    continue
                if fact.get('state')=='PENDING' and on_disk==planned:
                    gate['results'].append({'rel':rel,'state':'SETTLED_KNOWN',
                        'on_disk_digest_matches':True,'invocation':str(fact.get('invocation','')),
                        'recovered_from_journal':'PENDING_VERIFIED_ON_DISK'})
                    done.add(rel)
                    self._settle_writeback(core,recovered,status='SUCCEEDED',rel=rel,
                        wall_seconds=0.0,errors=gate)
                    continue
                gate['refusals'].append({'rel':rel,'code':
                    'WRITEBACK_RECOVERY_DISK_MISMATCH' if fact.get('state')=='SETTLED_KNOWN' else
                    'WRITEBACK_RECOVERY_UNVERIFIED' if fact.get('state')=='PENDING' else 'WRITEBACK_RECOVERY_UNKNOWN'})
                refused_rels.add(rel)
                self._settle_writeback(core,recovered,status='OUTCOME_UNKNOWN',rel=rel,
                    wall_seconds=0.0,errors=gate)
                continue
            target=ws/rel
            preimage=target.read_bytes() if target.is_file() else b''
            if prior is not None:
                if item.get('content_b64')!=prior['content_b64'] or _h.sha256(preimage).hexdigest()!=prior['preimage_sha256']:
                    gate['refusals'].append({'rel':rel,'code':'WRITEBACK_RESUME_PREIMAGE_OR_PLAN_CHANGED'})
                    gate['pending'].remove(prior)
                    refused_rels.add(rel)
                    continue
            try:
                admission=self._admit_writeback(core,seed,rel=rel,content=content,preimage=preimage)
            except Exception as exc:
                code=str(getattr(exc,'code',None) or type(exc).__name__)
                if not code.startswith('WRITEBACK_NOT_ADMITTED'):
                    code='WRITEBACK_NOT_ADMITTED:'+code
                gate['refusals'].append({'rel':rel,'code':code})
                if prior is not None:gate['pending'].remove(prior)
                refused_rels.add(rel)
                continue
            gate['admission'].append(admission)
            if admission.get('outcome')!='allow':
                if prior is None:
                    gate['pending'].append({'rel':rel,'invocation_id':admission.get('invocation_id'),
                        'approval_request_id':admission.get('approval_request_id'),
                        'reservation_id':admission.get('reservation_id'),
                        'preimage_sha256':_h.sha256(preimage).hexdigest(),
                        'planned_sha256':planned,'content_b64':str(item.get('content_b64',''))})
                else:
                    prior.update(approval_request_id=admission.get('approval_request_id'))
                continue
            expected_binding=self._writeback_binding(rel,content)
            if (admission.get('binding_digest')!=expected_binding
                    or admission.get('echoed_invocation_id')!=admission.get('invocation_id')
                    or admission.get('decided_under_authority_epoch')!=core.authority_revision):
                gate['refusals'].append({'rel':rel,'code':'WRITEBACK_BINDING_MISMATCH'})
                if prior is not None:gate['pending'].remove(prior)
                refused_rels.add(rel)
                self._settle_writeback(core,admission,status='OUTCOME_UNKNOWN',rel=rel,
                    wall_seconds=0.0,errors=gate)
                continue
            if prior is not None:
                gate['pending'].remove(prior)
            wb=ControlledWriteback(ws,{rel},protected,journal)
            started=time.monotonic()
            try:
                outcome=wb.write(rel,content,preimage=preimage)
            except WritebackRefused as refused:
                gate['refusals'].append({'rel':rel,'code':refused.code})
                refused_rels.add(rel)
                self._settle_writeback(core,admission,status='FAILED',rel=rel,
                    wall_seconds=time.monotonic()-started,errors=gate)
            except Exception:
                gate['refusals'].append({'rel':rel,'code':'WRITEBACK_UNEXPECTED_FAILURE'})
                refused_rels.add(rel)
                self._settle_writeback(core,admission,status='OUTCOME_UNKNOWN',rel=rel,
                    wall_seconds=time.monotonic()-started,errors=gate)
            else:
                gate['results'].append({'rel':rel,'state':outcome['state'],
                    'on_disk_digest_matches':outcome['on_disk_digest_matches'],
                    'invocation':outcome['invocation'],
                    'admission_id':admission.get('admission_id'),
                    'invocation_id':admission.get('invocation_id')})
                done.add(rel)
                self._settle_writeback(core,admission,
                    status='SUCCEEDED' if outcome['state']=='SETTLED_KNOWN' else 'OUTCOME_UNKNOWN',
                    rel=rel,wall_seconds=time.monotonic()-started,errors=gate)
        states=[r['state'] for r in gate['results']]
        if gate['pending']:
            gate['settlement']='WAITING_FOR_APPROVAL'
            gate['state']='WAITING'
        elif not gate['results']:
            gate['settlement']='REFUSED_BEFORE_ANY_WRITE'
            gate['state']='COMPLETED'
        elif any(s!='SETTLED_KNOWN' for s in states):
            gate['settlement']='UNKNOWN'
            gate['state']='COMPLETED'
        else:
            gate['settlement']='SETTLED_KNOWN'
            gate['state']='COMPLETED'
        self._persist_gate(request_id,gate)
        return gate

    def run(self, request_id, *, completed_only=False, expected_repair_check=None, frozen_user_check=None):
        # R60 / D7(b) -- zero-Core-change candidate: the WHOLE writeback plan runs BEFORE
        # the verification phase exists. Order: Core admits each named write -> the Host
        # writes -> Core effect+usage settle from the journal fact -> only then does
        # `request_verification` mint the phase over the WRITTEN tree (phase creation's own
        # guard requires every pre-existing effect settled known -- the settled writeback
        # satisfies it -- and activation skips effects already in initial_effects), and the
        # formal re-verify runs against that post-write snapshot. The request id NEVER
        # changes (an existing phase plus a new id is PHASE_CYCLE_CONFLICT by design).
        #
        # R61 entry boundary: `completed_only=True` is the formal recovery/re-display of an
        # ALREADY-completed verification. It must not enter the writeback gate at all: the
        # gate can mint a new Core admission/reservation and a journal (and could write
        # bytes) for a request whose verification is closed. `prepare(completed_only=True)`
        # validates the completed checkpoint first and is the only correct path here.
        if expected_repair_check is not None and frozen_user_check is not None:
            return dict(request_id=request_id, binding=self._binding(), state="REFUSED",
                        reason="VERIFICATION_BINDING_CONFLICT")
        if expected_repair_check is not None and (
                not expected_repair_check or getattr(self.session, "_g03_writeback_plan", None) is not None):
            return dict(request_id=request_id, binding=self._binding(), state="REFUSED",
                        reason="REPAIR_RECHECK_CONFIG_REFUSED")
        if frozen_user_check is not None:
            if self.phase_version is not None:
                return dict(request_id=request_id, binding=self._binding(), state="REFUSED",
                            reason="PROPOSAL_CHECK_PHASE_UNSUPPORTED")
            if getattr(self.session, "_g03_writeback_plan", None) is not None:
                return dict(request_id=request_id, binding=self._binding(), state="REFUSED",
                            reason="PROPOSAL_CHECK_WRITEBACK_CONFLICT")
        if self.autonomous and (self.phase_version is not None or not self.session.process_isolation
                                or self.session.autonomy["mode"] == "plan"):
            return dict(request_id=request_id, binding=self._binding(), state="REFUSED",
                        reason="AUTONOMY_ISOLATION_UNAVAILABLE")
        guarded = self.autonomous or expected_repair_check is not None or frozen_user_check is not None
        gate = None if completed_only or guarded else self._apply_host_writeback_gate(request_id)
        if gate is not None and gate.get('state')=='WAITING':
            return dict(request_id=request_id,binding=self._binding(),state='WAITING_FOR_APPROVAL',
                reason='G03_WRITEBACK_APPROVAL_REQUIRED',writeback_gate=gate)
        if gate is not None and gate.get('settlement')=='USER_CONTROL_STOP':
            return dict(request_id=request_id,binding=self._binding(),state='OUTCOME_UNKNOWN',
                reason='USER_CONTROL_STOP',writeback_gate=gate)
        if gate is not None and gate.get('settlement')=='REFUSED_BEFORE_ANY_WRITE':
            return dict(request_id=request_id,binding=self._binding(),state='REFUSED',
                reason='G03_WRITEBACK_REFUSED_BEFORE_CHECK',writeback_gate=gate)
        state = self.prepare(request_id, completed_only=True) if completed_only else self.prepare(request_id)
        if frozen_user_check is not None:
            rows = state.get("checks", ())
            demand = (rows[0].get("demand") or {}) if len(rows) == 1 else {}
            snapshot = demand.get("snapshot", ())
            names = [item["path"] for item in snapshot]
            digests = {item["path"]: item["sha256"] for item in snapshot}
            if (demand.get("check") != frozen_user_check["check"]
                    or any(demand.get(key) != value for key, value in self._binding().items())
                    or sorted(names) != sorted(frozen_user_check["selectors"])
                    or digests.get(frozen_user_check["path"]) != frozen_user_check["sha256"]):
                state.update(state="REFUSED", reason="PROPOSAL_CHECK_SNAPSHOT_MISMATCH")
                self.persist(request_id, state)
                return state
        if expected_repair_check is not None:
            rows = state.get("checks", ())
            demand = (rows[0].get("demand") or {}) if len(rows) == 1 else {}
            if (demand.get("check") != expected_repair_check
                    or any(demand.get(key) != value for key, value in self._binding().items())):
                state.update(state="REFUSED", reason="REPAIR_RECHECK_CONTRACT_CHANGED")
                self.persist(request_id, state)
                return state
        # G01 feedback consumer: the completed fact this run holds. It is an
        # in-memory carry of the durable checkpoint's own rows (never a second
        # truth); the consumer reads it, Core still decides every verdict. A
        # session that never qualified never reads it.
        if state.get('state') == 'EVIDENCE_RECORDED':
            self.session._last_verification_state = dict(state)
        if state['state']=='EVIDENCE_RECORDED':
            try:
                state['acceptance']=self.session.core.acceptance_status().model_dump(mode='json')
                state.pop('current_acceptance_error',None)
            except Exception as exc:
                state.pop('acceptance',None)
                state['current_acceptance_error']=getattr(exc,'code','CORE_ACCEPTANCE_UNAVAILABLE')
            self.persist(request_id,state)
            return state
        if state["state"] in {"OUTCOME_UNKNOWN", "REFUSED"}:
            if 'acceptance' in state:
                state.pop('acceptance',None)
                self.persist(request_id,state)
            return state
        session, core = self.session, self.session.core
        state.setdefault('hooks',dict(entries={},stop_vetoes_used=0))
        from .extensions import HookOutcome
        def boundary(point,row=None):
            if self._controlled():
                state['reason']='USER_CONTROL_STOP';self.persist(request_id,state);return False
            decision=self._hook(point,request_id,state,row)
            if self._controlled():
                state['reason']='USER_CONTROL_STOP';self.persist(request_id,state);return False
            if decision in (HookOutcome.ASK,HookOutcome.DENY):
                state['reason']='EXTENSION_HOOK_'+decision.value+':'+point
                self.persist(request_id,state);return False
            return True
        if not boundary('session'):return state
        for row in state["checks"]:
            if self.autonomous and row["state"] in {"CAPTURE_SEALED", "PROCESS_COMMITTED", "CHECK_COMMITTED"}:
                if (unsettled := self._complete_isolated_check(request_id, state, row)) is not None:
                    return unsettled
            if self.autonomous and row["state"] == "DISPATCHING":
                return self._release_isolated_before_claim(
                    request_id, state, row, "AUTONOMY_ISOLATION_REFUSED_BEFORE_START")
            if row["state"] == "EVIDENCE_RECORDED":
                if not row.get('post_hook_complete'):
                    if not boundary('post_tool',row):return state
                    row['post_hook_complete']=True;self.persist(request_id,state)
                continue
            if row["state"] not in {"PREPARED", "WAITING_FOR_APPROVAL"}:
                return self._unknown(request_id, state, row, "AMBIGUOUS_DISPATCH_CHECKPOINT")
            if not boundary('pre_tool',row):return state
            # R58b: a Host merge-back must land BEFORE Core mints this phase's check snapshot,
            # otherwise the check's own evidence can never match the admitted snapshot
            # (CHECK_EVIDENCE_STALE) and "fix -> verify" is impossible in one run. Core's
            # activate_verification_phase only snapshots while the member is unactivated, so
            # this is the one Runtime-side point where ordering can be corrected without any
            # Core semantic change. Applied once per request; refusals are recorded and the
            # plan is never replayed.
            applied=None if self.autonomous else self._apply_host_writeback_once(request_id,state,row,session)
            if applied is not None:
                settlement=applied.get('settlement')
                if settlement=='REFUSED_BEFORE_ANY_WRITE':
                    row['state']=state['state']='REFUSED'
                    row['reason']='G03_WRITEBACK_REFUSED_BEFORE_CHECK'
                    self.persist(request_id,state)
                    return state
                if settlement=='WAITING_FOR_APPROVAL':
                    # The merge-back is `prompt`-gated: the Exact ticket is pending in Core.
                    # Zero bytes were written. The formal approval decision re-enters this
                    # entrypoint, which resumes the SAME invocation and consumes the ticket
                    # exactly once before the check snapshot is minted.
                    row['state']=state['state']='WAITING_FOR_APPROVAL'
                    row['reason']='G03_WRITEBACK_APPROVAL_REQUIRED'
                    row['writeback_pending']=[p['rel'] for p in applied.get('pending',())]
                    self.persist(request_id,state)
                    return state
                if settlement=='USER_CONTROL_STOP':
                    state['reason']='USER_CONTROL_STOP'
                    self.persist(request_id,state)
                    return state
            if self.phase_version==1 and not row.get('activated'):
                activation=core.activate_verification_phase(original_demand_id=row['original_demand']['demand_id'])
                row.update(demand=activation.demand.model_dump(mode='json'),invocation_id=activation.demand.invocation_id,attempt_id=activation.demand.invocation_id,member_id=activation.member_id,activated=True)
                self.persist(request_id,state)
            demand = row["demand"]
            call = ToolCallArgs(args=demand["actual_args"])
            row["state"] = "DISPATCHING"
            self.persist(request_id, state)  # Before authorization and process start.
            adapter_context=self._phase_adapter(request_id,state,core._verification_members[row['invocation_id']],session.broker.adapters['run_tests'],lambda:row) if self.phase_version==1 else self._check_adapter(demand)
            with adapter_context:
                adapter=session.broker.adapters["run_tests"]
                # A control message is consumed at the next boundary, but an isolated check runs
                # for seconds between boundaries. This watcher delivers `cancel` to the adapter
                # while the child is alive, so the Job is terminated instead of the operator's
                # cancellation being noticed only after the check finishes.
                watcher_stop=threading.Event()
                def _watch_cancel(_session=session,_adapter=adapter,_stop=watcher_stop):
                    while not _stop.wait(0.05):
                        if getattr(_session,"execution_control","running")=="cancel":
                            cancel=getattr(_adapter,"cancel",None)
                            if callable(cancel):
                                try: cancel()
                                except Exception: pass
                            return
                watcher=threading.Thread(target=_watch_cancel,daemon=True);watcher.start()
                if getattr(session,"_isolation_policy",None) is not None and getattr(adapter,"isolation",None) is not None:
                    # The Core-visible policy permits this check to be admitted isolated. This
                    # closure is the ONLY place an admission is requested, and ProcessIsolation
                    # calls it before any process exists.
                    def _admit(*,interpreter_path,execution_argv,execution_cwd,
                               _demand=demand,_row=row,_session=session,_core=core):
                        budget=_core._tool_budgets.get(_row["invocation_id"])
                        if budget is None:raise IsolationAdmissionRefused("ISOLATION_RESERVATION_REQUIRED")
                        return _core.admit_isolated_check(
                            demand_id=_demand["demand_id"],invocation_id=_row["invocation_id"],
                            reservation_id=budget.reservation_id,check_id=_demand["check"]["check_id"],
                            interpreter_path=interpreter_path,interpreter_sha256=_sha256_file(interpreter_path),
                            execution_argv=execution_argv,execution_cwd=execution_cwd,
                            policy_digest=_session._isolation_policy_digest).model_dump()
                    # R58: ONE Core admission binds interpreter supply (C), launch identity (A)
                    # and the allowed writeback range (B). All three are derived from the SAME
                    # Core-issued admission receipt — the Host invents no id and no digest.
                    # Default OFF: with no policy/sidecar this whole block is unreachable.
                    _plan = dict(demand_id=demand["demand_id"],
                        check_id=demand["check"]["check_id"],invocation_id=row["invocation_id"],
                        admit=_admit)
                    if self.autonomous:
                        def _prepare(reservation_id, _row=row):
                            _row["reservation_id"] = reservation_id
                            self.persist(request_id, state)

                        _plan.update(prepare=_prepare, policy_digest=session._isolation_policy_digest,
                                     admitted_inputs={item["path"]: item["sha256"] for item in demand["snapshot"]})
                    def _bind_factory(_receipt,_session=session,_adapter=adapter,_plan=_plan):
                        from .process_isolation import (IsolationBinding, SupplyManifest,
                            ControlledWriteback, _file_sha256)
                        _dir=(Path(session.autonomy_artifact_root) / "isolation-private" if self.autonomous
                              else Path(os.environ.get("TEMP",".")) / "r57-g03-identities")
                        _dir.mkdir(exist_ok=True)
                        supply=None
                        writeback=None
                        runtime_root=getattr(getattr(_adapter,"isolation",None),"runtime_root",None)
                        if runtime_root is not None:
                            root=Path(runtime_root)
                            # Slice C: python.exe digest is taken FROM the Core admission receipt,
                            # so a mutated interpreter cannot be swapped in after admission.
                            entries={}
                            for name in ("python3.dll","python314.dll","vcruntime140.dll",
                                         "vcruntime140_1.dll"):
                                f=root/name
                                if not self.autonomous and f.is_file():entries[name]=_file_sha256(f)
                            if self.autonomous:
                                entries.update(_session.autonomy_supply_manifest)
                                entries.pop("python.exe", None)
                            supply=SupplyManifest(
                                python_exe_sha256=_receipt.get("interpreter_sha256") or
                                                  _file_sha256(root/"python.exe"),
                                entries=entries,root=str(root),closed=self.autonomous)
                            supply.verify("after_build")  # verification point 1
                        # Slice B: allowed/protected come from the CORE-ADMITTED task scope,
                        # never from the Host's own guess. No scope => NO writeback channel.
                        try:
                            policy=_session._current_native_path_policy()
                        except Exception:
                            policy=None
                        if policy is not None and not self.autonomous:
                            ws=Path(_session.workspace)
                            allowed=set()
                            for scope in policy.write_scopes:
                                candidate=ws/scope
                                if scope in (".",""):continue  # '.' is never implicit whole-tree write
                                if candidate.is_file() and not candidate.is_symlink():
                                    allowed.add(candidate.relative_to(ws).as_posix())
                                elif candidate.is_dir():
                                    for f in candidate.rglob("*"):
                                        if f.is_file() and not f.is_symlink():
                                            allowed.add(f.relative_to(ws).as_posix())
                            protected=set()
                            for scope in policy.must_not_modify:
                                candidate=ws/scope
                                if candidate.is_file():
                                    protected.add(candidate.relative_to(ws).as_posix())
                                elif candidate.is_dir():
                                    for f in candidate.rglob("*"):
                                        if f.is_file():protected.add(f.relative_to(ws).as_posix())
                            # The journal is scoped to THIS Core admission, so two runs
                            # never share a settlement directory.
                            journal=_dir/("writeback-"+str(_receipt.get("admission_id") or "unbound"))
                            journal.mkdir(exist_ok=True)
                            writeback=ControlledWriteback(ws,allowed,protected,journal)
                        _binding = IsolationBinding.from_core_admission(
                            _receipt,_dir,supply=supply,writeback=writeback)
                        # Expose the SAME bound object the formal entry produced, so a cold
                        # review can exercise its supply/writeback without rebuilding a
                        # module-direct stand-in (R58 fixes R57's W2 module-direct gap).
                        _adapter.last_isolation_binding = _binding
                        return _binding
                    _plan["binding_factory"]=_bind_factory
                    # The Host-declared writeback plan (the model's proposed fix) is opt-in;
                    # absent plan => no merge-back, preserving R57's positive-control semantics.
                    _plan["writeback_plan"]=getattr(session,"_g03_writeback_plan",None)
                    # The merge-back already ran in _apply_host_writeback_once BEFORE this
                    # demand's snapshot was minted, so the isolated child must not write again.
                    _plan["apply_writeback"]=False
                    adapter.isolation_plan=_plan
                try:
                    dispatch = session.broker.dispatch(proposal=ActionProposal(tool_id="run_tests", args_digest=call.digest, call=call),
                    attempt_id=row["attempt_id"], invocation_id=row["invocation_id"], authority_epoch=session.authority_epoch,
                    log=session.log, wall_time=time.monotonic())
                finally:
                    watcher_stop.set()
                    # A16 candidate (R118 pre-work): this plan binds ONE demand execution. The
                    # dispatch consumed it; a stale plan left on the shared adapter would route
                    # a LATER model-path run_tests into the container with a dead admit closure
                    # (Core would refuse the admission: the demand's invocation_id no longer
                    # matches), so the shared adapter returns to the plan-less state the model
                    # path expects. Settlement facts (`last_isolation_admission_id`,
                    # `last_isolation_binding`) are separate attributes and stay.
                    adapter.isolation_plan=None
            if dispatch.refused_before_start:
                # A Runtime process-scope veto is not an approval request. Keep its own typed
                # reason and leave any historical Exact ticket untouched: a refusal must not
                # look like "waiting", and it must not consume or fake-release a real approval.
                if dispatch.refusal_reason.startswith("RUNTIME_PROCESS_SCOPE_"):
                    row["state"] = state["state"] = "REFUSED"
                    row["reason"] = dispatch.refusal_reason
                    self.persist(request_id, state)
                    return state
                pending = core.pending_approval_for(row["invocation_id"])
                waiting = pending is not None and pending.status in {"PENDING", "ALLOWED"}
                row["state"] = state["state"] = "WAITING_FOR_APPROVAL" if waiting else "REFUSED"
                row["reason"] = "APPROVAL_REQUIRED" if waiting else "CORE_DISPATCH_REFUSED"
                if waiting:
                    # R120: the parked row must name the Exact ticket it waits on. The R118
                    # window parked a demand whose approval ticket had no identity anywhere in
                    # the Host state -- no later read-back could even ask which grant to
                    # decide. This is Core's own record, read; the decision stays elsewhere.
                    row["approval_request_id"] = pending.request_id
                    row["approval_expires_at"] = pending.expires_at
                self.persist(request_id, state)
                return state
            capture = session.broker.adapters["run_tests"].last_capture
            if self.autonomous:
                if capture is None:
                    return self._release_isolated_before_claim(
                        request_id, state, row, "AUTONOMY_ISOLATION_REFUSED_BEFORE_START")
                try:
                    from .native_process import seal_isolated_check_capture

                    row["capture"] = seal_isolated_check_capture(
                        adapter=adapter, dispatch=dispatch, invocation_id=row["invocation_id"],
                        raw=self.raw, artifact_root=session.autonomy_artifact_root)
                except Exception as exc:
                    return self._unknown(request_id, state, row, getattr(exc, "code", "AUTONOMY_ISOLATION_CAPTURE_UNKNOWN"))
                row["state"] = "CAPTURE_SEALED"
                self.persist(request_id, state)
                if (unsettled := self._complete_isolated_check(request_id, state, row)) is not None:
                    return unsettled
                if not boundary("post_tool", row):
                    return state
                row["post_hook_complete"] = True
                self.persist(request_id, state)
                continue
            if capture is None:
                return self._unknown(request_id, state, row, "COMMAND_CAPTURE_UNAVAILABLE")
            reservation = core._tool_budgets[row["invocation_id"]]
            row["process"] = dict(pid=capture.process_id, receipt=capture.process_receipt, exit_code=capture.exit_code,
                status=capture.status, observed_bytes=capture.observed_bytes, wall_seconds=capture.wall_seconds,
                capture_complete=capture.capture_complete, reason=capture.reason)
            self.persist(request_id, state)
            try:
                pointers = []
                if self.phase_version==1:
                    from .native_process import settle_native_process
                    closure=settle_native_process(core=core,adapter=session.broker.adapters['run_tests'],dispatch=dispatch,invocation_id=row['invocation_id'],artifact_root=self.raw.root.parent if hasattr(self.raw,'root') else Path(session.run_home)/'artifacts')
                    if closure is None or not closure.known or closure.reason:return self._unknown(request_id,state,row,getattr(closure,'reason','PROCESS_OR_BUDGET_UNKNOWN'))
                    pointers=list(closure.artifact_ids)
                for stream, raw, complete in (() if self.phase_version==1 else (("stdout", capture.stdout, capture.stdout_complete), ("stderr", capture.stderr, capture.stderr_complete))):
                    identifier = row["invocation_id"] + ":" + stream
                    pointer = self.raw.save(artifact_id=identifier, stream=stream, data=raw, capture_complete=complete)
                    if pointer is None:
                        return self._unknown(request_id, state, row, "RAW_ARTIFACT_SAVE_FAILED")
                    source = core.host_register_artifact(idempotency_key="source:" + identifier,
                        artifact_id=identifier, reservation_id=reservation.reservation_id,
                        source_invocation_id=row["invocation_id"], source_kind="command", producer_kind="dispatcher_raw",
                        stream=stream, capture_complete=complete, execution_exit_code=capture.exit_code, execution_status=capture.status,
                        isolation_admission_id=getattr(session.broker.adapters["run_tests"],"last_isolation_admission_id",None))
                    pointers.append(source.artifact_id)
                evidence = core.submit_checked_evidence(idempotency_key="checked:" + row["invocation_id"],
                    demand_id=demand["demand_id"], invocation_id=row["invocation_id"], reservation_id=reservation.reservation_id,
                    stdout_artifact_id=pointers[0], stderr_artifact_id=pointers[1], exit_code=capture.exit_code,
                    status=capture.status, capture_complete=capture.capture_complete,
                    isolation_admission_id=getattr(session.broker.adapters["run_tests"],"last_isolation_admission_id",None))
                # Core refuses known settlement unless its complete checked fact closed the effect.
                actual = ResourceBounds(requests=0, tool_calls=1, tokens=0, output_bytes=capture.observed_bytes,
                    wall_seconds=capture.wall_seconds)
                usage = None if self.phase_version==1 else core.settle_usage(reservation.reservation_id, actual=actual, outcome_certainty="known")
                if usage is not None and usage.overrun:
                    return self._unknown(request_id, state, row, "MEASURED_BUDGET_OVERRUN")
                row.update(evidence.model_dump(mode="json"), state="EVIDENCE_RECORDED")
                self.persist(request_id, state)
                if not boundary('post_tool',row):return state
                row['post_hook_complete']=True;self.persist(request_id,state)
            except Exception as exc:
                return self._unknown(request_id, state, row, getattr(exc, "code", "CORE_CHECK_FACT_UNAVAILABLE"))
        if not boundary('turn'):return state
        if self._controlled():return state
        stop=self._hook('stop',request_id,state)
        if stop is HookOutcome.DENY:
            hooks=state['hooks'];family=session.extension_tools
            family.registry._stop_vetoes=max(family.registry.stop_vetoes_used,hooks['stop_vetoes_used'])
            allowed,_=family.registry.note_stop_veto();hooks['stop_vetoes_used']=family.registry.stop_vetoes_used
            if allowed:
                state['reason']='EXTENSION_STOP_VETO';self.persist(request_id,state);return state
            if self.phase_version==1:
                state.update(state='REFUSED',reason='EXTENSION_STOP_VETO_EXHAUSTED');self.persist(request_id,state);return state
        elif stop is HookOutcome.ASK:
            state['reason']='EXTENSION_HOOK_ASK:stop';self.persist(request_id,state);return state
        if self._controlled():return state
        ending=self._hook('session',request_id,state,occurrence=1)
        if ending in (HookOutcome.ASK,HookOutcome.DENY):
            state['reason']='EXTENSION_HOOK_'+ending.value+':session_end';self.persist(request_id,state);return state
        # Core derives current refs/freshness. The Runtime does not manufacture PASS.
        try:
            state["acceptance"] = core.acceptance_status().model_dump(mode="json")
            state["state"] = "EVIDENCE_RECORDED"
            self.persist(request_id, state)
            self.session._last_verification_state = dict(state)
            return state
        except Exception as exc:
            return self._unknown(request_id, state, state["checks"][-1], getattr(exc, "code", "CORE_ACCEPTANCE_UNAVAILABLE"))

