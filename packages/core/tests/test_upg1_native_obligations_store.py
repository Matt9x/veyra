"""Actual SQLite and inert files: no Peer, process or provider."""
from pathlib import Path
from datetime import datetime,timezone
import tempfile
import unittest
import json
from veritas.authority import TaskAuthority
from veritas.contracts import TaskSpec
from veritas.durable_authority import DurableAuthorityStore,AuthorityRefused
from veritas.native_acceptance import NativeAcceptanceService

class NativeObligationStoreTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name);self.artifacts=self.root/'artifacts';self.artifacts.mkdir()
        (self.root/'logic.py').write_text('class Worker: pass\n',encoding='utf-8')
        self.spec=TaskSpec(task_id='task',repo_root=str(self.root),request='Worker must remain a class',allowed_paths=['logic.py'],success_conditions=[dict(criterion_id='H',description='human reviews',evidence_method='human_review')],intent_assertions=[dict(assertion_id='symbol',criterion_ids=['H'],kind='required_symbol',params=dict(path='logic.py',symbol='Worker',symbol_kind='class'))])
        self.store=DurableAuthorityStore(self.root/'state.sqlite3')
        authority=TaskAuthority(task_id='task',authority_revision=1,spec=self.spec,admission_id='admitted',intent_digest='original')
        self.store.register_task(task_id='task',workspace_id='workspace',authority_revision=1,engine_generation=1,budget=dict(requests=10,tool_calls=10,tokens=1000,output_bytes=10000,wall_seconds=1000),capabilities=['read','write'],authority=authority.model_dump(mode='json'))
        self.store.acquire_owner('task','owner',expires_at='2999-01-01T00:00:00Z');self.store.bind_run('task','run','owner',1)
        self.service=NativeAcceptanceService(self.store,self.spec,self.artifacts)

    def test_restart_restores_first_bytes_never_recaptures_changed_world(self):
        self.service.obligations.initialize('run','owner',1)
        with self.store._tx() as db:original=db.execute('SELECT payload FROM native_obligation_baselines').fetchone()[0]
        (self.root/'logic.py').write_text('class Other: pass\n',encoding='utf-8')
        service=NativeAcceptanceService(DurableAuthorityStore(self.root/'state.sqlite3'),self.spec,self.artifacts)
        service.obligations.initialize('run','owner',1)
        with self.store._tx() as db:self.assertEqual(db.execute('SELECT payload FROM native_obligation_baselines').fetchone()[0],original)
        result=service.finish('run','owner',1,{'H':[]})
        self.assertEqual(result['obligations'][0]['state'],'FAIL');self.assertEqual(result['verdict'],'MORE_EVIDENCE_REQUIRED')

    def test_failed_protected_baseline_is_durable_and_never_ready(self):
        import os
        (self.root/'logic.py').unlink();os.link(self.root/'state.sqlite3',self.root/'logic.py')
        with self.assertRaises(AuthorityRefused):self.service.obligations.initialize('run','owner',1)
        (self.root/'logic.py').unlink();(self.root/'logic.py').write_text('class Worker: pass\n')
        with self.assertRaises(AuthorityRefused):self.service.obligations.initialize('run','owner',1)
        with self.store._tx() as db:self.assertEqual(db.execute('SELECT state FROM native_obligation_baselines').fetchone()[0],'FAILED')

    def test_crash_during_first_capture_retains_intent_and_restart_never_rebases(self):
        from unittest.mock import patch
        from veritas.native_obligations import SealedEvaluator
        with patch.object(SealedEvaluator,'capture_baseline',side_effect=SystemExit('disposable crash injection')):
            with self.assertRaises(SystemExit):self.service.obligations.initialize('run','owner',1)
        with self.store._tx() as db:self.assertEqual(db.execute('SELECT state FROM native_obligation_baselines').fetchone()[0],'CAPTURING')
        (self.root/'logic.py').write_bytes(b'class NewWorld: pass\n')
        restarted=NativeAcceptanceService(DurableAuthorityStore(self.root/'state.sqlite3'),self.spec,self.artifacts)
        with self.assertRaisesRegex(AuthorityRefused,'BASELINE_INITIALIZATION_FAILED'):restarted.obligations.initialize('run','owner',1)
        with self.assertRaises(AuthorityRefused):restarted.finish('run','owner',1,{'H':[]})

    def test_existing_unbaselined_run_requires_explicit_readmission(self):
        with self.assertRaisesRegex(AuthorityRefused,'BASELINE_REQUIRED_READMIT'):self.service.obligations.initialize('run','owner',1,fresh_run=False)
        with self.store._tx() as db:self.assertIsNone(db.execute('SELECT state FROM native_obligation_baselines').fetchone())

    def test_external_change_is_not_core_patch_or_noop_proof(self):
        self.service.obligations.initialize('run','owner',1)
        (self.root/'logic.py').write_text('class Worker: pass\n# external\n',encoding='utf-8')
        with self.store._tx() as db:
            binding=self.service._binding(db,'run','owner',1)
            engine=self.service.obligations.engine(db,'run',binding)
            current,_=engine._capture_all();known,_=engine._known_changes(current)
            self.assertEqual(known,set())

    def test_unknown_reservation_cannot_be_erased_by_human_layer(self):
        self.service.obligations.initialize('run','owner',1)
        self.store.reserve(run_id='run',holder='owner',epoch=1,idempotency_key='pending',action_class='model_request',bounds=dict(requests=1,tool_calls=0,tokens=10,output_bytes=10,wall_seconds=10),expires_at='2999-01-01T00:00:00Z')
        result=self.service.finish('run','owner',1,{'H':[]})
        self.assertIn('UNKNOWN_CORE_FACTS',result['residual_deficit']);self.assertEqual(result['verdict'],'MORE_EVIDENCE_REQUIRED')

    def _fresh_spec(self,**changes):
        body=self.spec.model_dump(mode='json');body.update(changes);self.spec=TaskSpec.model_validate(body)
        self.store=DurableAuthorityStore(self.root/'fresh-state.sqlite3')
        authority=TaskAuthority(task_id='task',authority_revision=1,spec=self.spec,admission_id='fresh-admission',intent_digest='original')
        self.store.register_task(task_id='task',workspace_id='workspace',authority_revision=1,engine_generation=1,budget=dict(requests=10,tool_calls=10,tokens=1000,output_bytes=10000,wall_seconds=1000),capabilities=['read','write'],authority=authority.model_dump(mode='json'))
        self.store.acquire_owner('task','owner',expires_at='2999-01-01T00:00:00Z');self.store.bind_run('task','run','owner',1)
        self.service=NativeAcceptanceService(self.store,self.spec,self.artifacts)

    def test_finite_original_directory_glob_added_deleted_and_empty_membership(self):
        folder=self.root/'proof';folder.mkdir();(folder/'one.py').write_bytes(b'VALUE=1\n')
        (self.root/'empty').mkdir()
        self._fresh_spec(must_not_modify=['proof','proof/*.py','empty','proof/*.missing'])
        self.service.obligations.initialize('run','owner',1)
        with self.store._tx() as db:
            binding=self.service._binding(db,'run','owner',1);engine=self.service.obligations.engine(db,'run',binding)
            self.assertEqual(engine.baseline_selectors['empty']['members'],[]);self.assertEqual(engine.baseline_selectors['proof/*.missing']['members'],[])
        first=self.service.finish('run','owner',1,{'H':[]})
        self.assertTrue(all(o['state']=='PASS' for o in first['obligations']))
        (folder/'two.py').write_bytes(b'new')
        second=self.service.finish('run','owner',1,{'H':[]})
        self.assertIn('must_not_modify:proof',second['residual_deficit']);self.assertIn('must_not_modify:proof/*.py',second['residual_deficit'])
        (folder/'two.py').unlink();(folder/'one.py').unlink()
        third=self.service.finish('run','owner',1,{'H':[]});self.assertIn('must_not_modify:proof',third['residual_deficit'])

    def test_original_check_snapshot_uses_sealed_capture_and_explicit_read_scope(self):
        (self.root/'checks.py').write_bytes(b'print(1)\n')
        self._fresh_spec(intent_assertions=[],success_conditions=[dict(criterion_id='C',description='check',evidence_method='run_tests',evidence_paths=['logic.py','checks.py'])],verification_plan=[dict(check_id='verify',criterion_ids=['C'],argv=['python','checks.py'])])
        self.service.obligations.initialize('run','owner',1)
        demand=self.service.demands('run','owner',1,dict(idempotency_key='original'))['demands'][0]
        self.assertEqual({f['path'] for f in demand['snapshot']},{'logic.py','checks.py'})
        self.assertIsNone(demand['environment_recipe'])
        (self.root/'checks.py').write_bytes(b'print(2)\n')
        with self.store._tx() as db:
            binding=self.service._binding(db,'run','owner',1)
            with self.assertRaisesRegex(AuthorityRefused,'CHECK_EVIDENCE_STALE'):self.service._fresh_demand(db,'run',demand['demand_id'],binding)

    def test_named_profile_requires_core_invocation_even_without_ambiguity(self):
        import sys
        self._fresh_spec(intent_assertions=[],success_conditions=[dict(criterion_id='C',description='profile',evidence_method='run_tests',evidence_paths=['logic.py'])],verification_plan=[dict(check_id='only',criterion_ids=['C'],argv=['python','logic.py'],environment_profile='recipe')])
        self.service.check_profiles={'recipe':dict(version=1,environment_kind='native_sanitized_v1',executables={'python':sys.executable},private_environment={})}
        self.service.obligations.initialize('run','owner',1)
        with self.assertRaisesRegex(AuthorityRefused,'CHECK_DEMAND_BINDING_REQUIRED'):self.service.bound_check('run','owner',1,'guest-arbitrary',dict(commands=[['python','logic.py']],cwd='.',timeout_s=self.spec.verification_plan[0].timeout_s))

    def test_two_identical_commands_are_bound_to_core_demand_profile_not_order(self):
        import sys
        self._fresh_spec(intent_assertions=[],success_conditions=[dict(criterion_id='C',description='profiles',evidence_method='run_tests',evidence_paths=['logic.py'])],verification_plan=[dict(check_id='one',criterion_ids=['C'],argv=['python','logic.py'],environment_profile='one'),dict(check_id='two',criterion_ids=['C'],argv=['python','logic.py'],environment_profile='two')])
        recipes={name:dict(version=1,environment_kind='native_sanitized_v1',executables={'python':sys.executable},private_environment={'SYNTHETIC':name}) for name in ('one','two')}
        self.service.check_profiles=recipes
        self.service.obligations.initialize('run','owner',1)
        demands=self.service.demands('run','owner',1,dict(idempotency_key='profiles'))['demands']
        for demand in demands:
            with self.subTest(profile=demand['check']['environment_profile']):
                check,identifier=self.service.bound_check('run','owner',1,demand['invocation_id'],demand['actual_args'])
                self.assertEqual(identifier,demand['demand_id']);self.assertEqual(check.environment_profile,demand['check']['environment_profile'])
        with self.assertRaises(AuthorityRefused):self.service.bound_check('run','owner',1,'guest-picks-profile',demands[0]['actual_args'])
        with self.assertRaises(AuthorityRefused):self.service.bound_check('run','other-owner',1,demands[0]['invocation_id'],demands[0]['actual_args'])
        with self.assertRaises(AuthorityRefused):self.service.bound_check('run','owner',1,demands[0]['invocation_id'],dict(demands[0]['actual_args'],cwd='elsewhere'))
        self.service.check_profiles['one']=dict(recipes['one'],private_environment={'SYNTHETIC':'changed'})
        with self.assertRaisesRegex(AuthorityRefused,'CHECK_PROFILE_BINDING_CHANGED'):self.service.bound_check('run','owner',1,demands[0]['invocation_id'],demands[0]['actual_args'])

    def test_mixed_private_glob_fails_durable_initialization_without_partial_pass(self):
        folder=self.root/'proof';folder.mkdir();(folder/'good.py').write_bytes(b'public')
        hidden=folder/'secrets';hidden.mkdir();(hidden/'secret.py').write_bytes(b'synthetic-private')
        self._fresh_spec(must_not_modify=['proof/*.py'])
        with self.assertRaises(AuthorityRefused):self.service.obligations.initialize('run','owner',1)
        with self.store._tx() as db:
            row=db.execute('SELECT state,payload FROM native_obligation_baselines').fetchone();self.assertEqual((row['state'],row['payload']),('FAILED',None))
        with self.assertRaises(AuthorityRefused):self.service.finish('run','owner',1,{'H':[]})

    def test_fake_mutation_event_without_original_resource_intent_is_not_a_proof(self):
        from veritas.durable_authority import _json
        self.service.obligations.initialize('run','owner',1)
        with self.store._tx() as db:
            binding=self.service._binding(db,'run','owner',1)
            original={k:binding[k] for k in ('task_id','workspace_id','authority_revision','engine_generation','holder','owner_epoch')}
            db.execute('INSERT INTO native_obligation_events(run_id,kind,reference,payload) VALUES(?,?,?,?)',('run','mutation','invented',_json(dict(original=original,before={},after={},completion={}))))
        with self.assertRaisesRegex(AuthorityRefused,'CORE_MUTATION_SOURCE_CHANGED'):self.service.finish('run','owner',1,{'H':[]})

    def test_baseline_payload_hash_rewrite_and_cross_generation_are_refused(self):
        self.service.obligations.initialize('run','owner',1)
        with self.store._tx() as db:
            binding=self.service._binding(db,'run','owner',1)
            payload=json.loads(db.execute('SELECT payload FROM native_obligation_baselines').fetchone()[0])
            payload['bodies']['logic.py']=b'forged'.hex()
            db.execute('UPDATE native_obligation_baselines SET payload=?',(json.dumps(payload),))
            with self.assertRaises(AuthorityRefused):self.service.obligations.engine(db,'run',binding)



class ProductionSealedByteTests(unittest.TestCase):
    def test_all_nine_intents_parse_only_captured_inert_bytes(self):
        from unittest.mock import patch
        from veritas.native_obligations import intent_bytes
        from veritas.contracts import IntentAssertion
        from veritas import verifier
        source=b'from upstream import produce\nVALUE=2\ndef result(): return produce()+1\ndef constant(): return VALUE\nclass Worker: pass\n'
        cases=[('required_changed',dict(paths=['logic.py'])),('unchanged',dict(paths=['keep.txt'])),('required_import',dict(path='logic.py',module='upstream',name='produce')),('required_module_constant',dict(path='logic.py',name='VALUE',value=2)),('forbidden_module_constant',dict(path='logic.py',name='BAD',value=99)),('required_call_result',dict(path='logic.py',function='result',called_function='produce',delta=1,args=[])),('required_return_name',dict(path='logic.py',function='constant',name='VALUE')),('required_symbol',dict(path='logic.py',symbol='Worker',symbol_kind='class')),('forbidden_text',dict(path='logic.py',pattern='forbidden'))]
        with patch.object(verifier.RuleVerifier,'_evaluate_intent_assertion',side_effect=AssertionError('live reader forbidden')):
            for kind,params in cases:
                with self.subTest(kind=kind):self.assertTrue(intent_bytes(IntentAssertion(assertion_id='I',criterion_ids=['H'],kind=kind,params=params),{'logic.py':source},{'logic.py'}))
        self.assertFalse(intent_bytes(IntentAssertion(assertion_id='I',criterion_ids=['H'],kind='required_symbol',params=dict(path='logic.py',symbol='Worker')),{'logic.py':b'VALUE=1\n'},set()))

    def test_named_profile_digest_contains_no_private_value_and_unknown_refuses(self):
        import sys
        from veritas.native_obligations import TrustedProfiles,Refused
        value='synthetic-private-never-print'
        profiles=TrustedProfiles({'recipe':dict(version=1,environment_kind='native_sanitized_v1',executables={'python':sys.executable},private_environment={'SYNTHETIC_ONLY':value})})
        payload=json.dumps(profiles.resolve('recipe'))
        self.assertNotIn(value,payload);self.assertNotIn('SYNTHETIC_ONLY',payload)
        changed=TrustedProfiles({'recipe':dict(version=1,environment_kind='native_sanitized_v1',executables={'python':sys.executable},private_environment={'SYNTHETIC_ONLY':value+'-changed'})})
        self.assertNotEqual(profiles.resolve('recipe')['digest'],changed.resolve('recipe')['digest'])
        with self.assertRaises(Refused):profiles.resolve('unknown')


class NativeHumanMechanicalLayerTests(unittest.TestCase):
    def setup_evaluator(self):
        from veritas.native_obligations import SealedEvaluator,CoreFacts
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup);root=Path(temp.name);(root/'logic.py').write_bytes(b'VALUE=1\n')
        binding=dict(task_id='task',run_id='run',workspace_id='workspace',authority_revision=1,engine_generation=1,holder='owner',owner_epoch=1,authority_digest='original')
        spec=TaskSpec(task_id='task',repo_root=str(root),request='mechanical plus exact user review',allowed_paths=['logic.py'],expects_artifact_change=True,success_conditions=[dict(criterion_id='H',description='subjective answer',evidence_method='human_review'),dict(criterion_id='C',description='changed program result',evidence_method='run_tests',evidence_paths=['logic.py'])],verification_plan=[dict(check_id='check',criterion_ids=['C'],argv=['python','logic.py'],expected_exit=1)])
        facts=CoreFacts(binding);engine=SealedEvaluator(spec,binding,facts);engine.capture_baseline();return root,binding,spec,facts,engine
    def test_exact_human_has_no_undeclared_mechanical_anchor_after_real_evaluator_transition(self):
        from veritas.native_obligations import KnownMutation,CoreCheck,CoreReview
        from veritas.contracts import Observation,ObservationStatus
        from veritas.verifier import evaluate_check
        root,binding,spec,facts,engine=self.setup_evaluator()
        before=Observation(invocation_id='before',tool='run_tests',status=ObservationStatus.SUCCEEDED,exit_code=0,data=dict(argv=spec.verification_plan[0].argv,stdout='notready',stderr=''))
        after=Observation(invocation_id='after',tool='run_tests',status=ObservationStatus.FAILED,exit_code=1,data=dict(argv=spec.verification_plan[0].argv,stdout='matched',stderr=''))
        self.assertIsNotNone(evaluate_check(spec.verification_plan[0],before,True));self.assertIsNone(evaluate_check(spec.verification_plan[0],after,True))
        old=engine.baseline['logic.py']['sha256'];(root/'logic.py').write_bytes(b'VALUE=2\n')
        facts.effects=[KnownMutation('patch','logic.py',old,engine.snapshot('logic.py')['sha256'],2,binding)]
        facts.checks=[CoreCheck('check',1,False,'before',binding,False),CoreCheck('check',3,True,'after',binding,True)]
        facts.confirmed_reviews={'H':[CoreReview('H','review',engine.review_snapshot('H'),binding)]}
        result=engine.evaluate();self.assertTrue(result['satisfied']);self.assertEqual(result['acceptance_kind'],'MIXED')
        self.assertNotIn('semantic-proof:H',result['deficits'])
    def test_human_does_not_supply_a_missing_mechanical_anchor(self):
        from veritas.native_obligations import KnownMutation,CoreCheck,CoreReview
        root,binding,spec,facts,engine=self.setup_evaluator()
        old=engine.baseline['logic.py']['sha256'];(root/'logic.py').write_bytes(b'VALUE=2\n')
        facts.effects=[KnownMutation('patch','logic.py',old,engine.snapshot('logic.py')['sha256'],2,binding)]
        facts.checks=[CoreCheck('check',3,True,'after',binding,True)]
        facts.confirmed_reviews={'H':[CoreReview('H','review',engine.review_snapshot('H'),binding)]}
        result=engine.evaluate();self.assertFalse(result['satisfied']);self.assertIn('semantic-proof:C',result['deficits']);self.assertEqual(result['criteria'][0]['state'],'USER_CONFIRMED')

    def test_human_explicitly_linked_intent_failure_still_blocks_mixed_finish(self):
        from veritas.native_obligations import SealedEvaluator,KnownMutation,CoreCheck,CoreReview
        from veritas.contracts import IntentAssertion
        root,binding,spec,facts,original=self.setup_evaluator()
        spec=spec.model_copy(update={'intent_assertions':[IntentAssertion(assertion_id='H-intent',criterion_ids=['H'],kind='required_symbol',params=dict(path='logic.py',symbol='Worker'))]})
        engine=SealedEvaluator(spec,binding,facts);engine.capture_baseline()
        old=engine.baseline['logic.py']['sha256'];(root/'logic.py').write_bytes(b'VALUE=2\n')
        facts.effects=[KnownMutation('patch','logic.py',old,engine.snapshot('logic.py')['sha256'],2,binding)]
        facts.checks=[CoreCheck('check',1,False,'before',binding,False),CoreCheck('check',3,True,'after',binding,True)]
        facts.confirmed_reviews={'H':[CoreReview('H','review',engine.review_snapshot('H'),binding)]}
        result=engine.evaluate();self.assertFalse(result['satisfied']);self.assertIn('intent:H-intent',result['deficits']);self.assertEqual(result['criteria'][0]['state'],'USER_CONFIRMED')

    def test_later_failed_current_check_supersedes_old_pass_without_erasing_history(self):
        from veritas.native_obligations import KnownMutation,CoreCheck,CoreReview
        root,binding,spec,facts,engine=self.setup_evaluator()
        old=engine.baseline['logic.py']['sha256'];(root/'logic.py').write_bytes(b'VALUE=2\n')
        facts.effects=[KnownMutation('patch','logic.py',old,engine.snapshot('logic.py')['sha256'],2,binding)]
        facts.checks=[CoreCheck('check',1,False,'before',binding,False),CoreCheck('check',3,True,'old-pass',binding,True),CoreCheck('check',4,False,'latest-failure',binding,True)]
        facts.confirmed_reviews={'H':[CoreReview('H','review',engine.review_snapshot('H'),binding)]}
        result=engine.evaluate();self.assertFalse(result['satisfied']);self.assertIn('check:check',result['deficits'])
        self.assertEqual(len(facts.checks),3)
