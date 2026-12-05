"""Production gates require explicit V1 admission; legacy nonempty is never guessed."""
import importlib.util
import unittest
from veritas.contracts import VerificationCheck,Observation,ObservationStatus,TaskSpec,Criterion
from veritas.state import RunState
from veritas.verifier import evaluate_check,RuleVerifier


class BoundMatcherTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(importlib.util.find_spec('veritas.result_match_binding'),'Matcher policy needs an explicit host admission')
        from veritas.result_match_binding import admit_fresh_matcher,readmit_legacy_matcher,HostMatcherAdmission,MATCHER_POLICY
        self.fresh,self.readmit,self.Host,self.policy=admit_fresh_matcher,readmit_legacy_matcher,HostMatcherAdmission,MATCHER_POLICY

    def check(self,match):
        return VerificationCheck(check_id='c',criterion_ids=['C'],argv=['python','check.py'],expected_exit=1,result_match=match)

    def observed(self,exit_code=1,text='rejected'):
        return Observation(invocation_id='i',tool='run_tests',status=ObservationStatus.FAILED if exit_code else ObservationStatus.SUCCEEDED,
            exit_code=exit_code,data=dict(argv=['python','check.py'],stdout=text,stderr=''))

    def test_legacy_nonempty_requires_explicit_mapping_and_host_readmission(self):
        check=self.check(dict(stdout_contains=['rejected']))
        self.assertEqual(evaluate_check(check,self.observed()),'result-match-READMIT_REQUIRED')
        host=self.Host(actor_id='user',origin='user',decision_id='human-reconfirm')
        admitted=self.readmit(check.result_match,mapped_matcher=dict(stdout_contains=['rejected']),host=host,
                             expected_legacy_digest=host.digest(check.result_match))
        self.assertIsNone(evaluate_check(self.check(admitted),self.observed()))
        with self.assertRaises(ValueError):self.readmit(check.result_match,mapped_matcher={},host=host,expected_legacy_digest='stale')

    def test_model_and_stale_schema_cannot_admit_or_pass_actual_gates(self):
        with self.assertRaises(ValueError):self.Host(actor_id='model',origin='model',decision_id='fake')
        bound=self.fresh(dict(stdout_contains=['rejected']),host=self.Host(actor_id='user',origin='trusted_template',decision_id='template'))
        bound['schema_hash']='0'*64
        self.assertIn('SCHEMA_MISMATCH',evaluate_check(self.check(bound),self.observed()))

    def test_bound_policy_reaches_report_and_nonzero_proof_reaches_evidence_gate(self):
        bound=self.fresh(dict(stdout_contains=['rejected']),host=self.Host(actor_id='user',origin='user',decision_id='d'))
        spec=TaskSpec(task_id='t',repo_root='.',request='reject bad input',allowed_paths=['.'],
            success_conditions=[Criterion(criterion_id='C',description='reject bad input',evidence_method='run_tests')],verification_plan=[self.check(bound)])
        report=RuleVerifier().verify(spec,RunState(run_id='r',task_id='t'),[self.observed()],{},artifact_ref='a')
        self.assertEqual(report.policy_version,self.policy)
        for gate in ('Tests Gate','Evidence Gate','Final Goal Gate'):
            self.assertEqual(next(g.status for g in report.gates if g.gate==gate),'PASS')

    def test_feedback_uses_same_negative_exit_and_matcher_evaluation(self):
        from veritas.verification_debt import VerificationDebt
        bound=self.fresh(dict(stdout_contains=['rejected']),host=self.Host(actor_id='user',origin='user',decision_id='d'))
        declared=self.check(bound)
        spec=TaskSpec(task_id='t',repo_root='.',request='reject',allowed_paths=['.'],
            success_conditions=[Criterion(criterion_id='C',description='reject',evidence_method='run_tests')],verification_plan=[declared])
        debt=VerificationDebt(spec)
        debt.record(tool='run_tests',status='FAILED',tool_index=1,data=dict(results=[dict(argv=declared.argv,status='FAILED',exit_code=1,data=dict(stdout='rejected',stderr=''))]))
        self.assertEqual(debt.check_status['c'],'fresh_pass')
        debt.record(tool='run_tests',status='FAILED',tool_index=2,data=dict(results=[dict(argv=declared.argv,status='FAILED',exit_code=1,data=dict(stdout='wrong',stderr=''))]))
        self.assertEqual(debt.check_status['c'],'failed')

    def test_each_completion_gate_and_feedback_rejects_bad_facts_and_mutation_detects_defect(self):
        from unittest.mock import patch
        from veritas.verification_debt import VerificationDebt
        bound=self.fresh(dict(stdout_contains=['rejected']),host=self.Host(actor_id='user',origin='user',decision_id='d'))
        spec=TaskSpec(task_id='t',repo_root='.',request='reject',allowed_paths=['.'],success_conditions=[Criterion(criterion_id='C',description='reject',evidence_method='run_tests')],verification_plan=[self.check(bound)])
        for observation in (self.observed(exit_code=0),self.observed(text='wrong')):
            def report():return RuleVerifier().verify(spec,RunState(run_id='r',task_id='t'),[observation],{},artifact_ref='a')
            for gate in ('Tests Gate','Evidence Gate','Final Goal Gate'):
                self.assertNotEqual(next(g.status for g in report().gates if g.gate==gate),'PASS')
                with patch('veritas.verifier.evaluate_check',return_value=None):
                    self.assertEqual(next(g.status for g in report().gates if g.gate==gate),'PASS',gate+' did not exercise shared evaluator')
            def feedback():
                debt=VerificationDebt(spec)
                debt.record(tool='run_tests',status=observation.status.value,tool_index=1,data=dict(results=[dict(argv=spec.verification_plan[0].argv,status=observation.status.value,exit_code=observation.exit_code,data=observation.data)]))
                return debt.check_status['c']
            self.assertNotEqual(feedback(),'fresh_pass')
            with patch('veritas.verifier.evaluate_check',return_value=None):self.assertEqual(feedback(),'fresh_pass')

    def test_actual_spec_digest_binds_matcher_policy_and_empty_legacy_stays_empty(self):
        from veritas.runner import _spec_digest
        from copy import deepcopy
        bound=self.fresh(dict(stdout_contains=['rejected']),host=self.Host(actor_id='user',origin='user',decision_id='d'))
        spec=TaskSpec(task_id='t',repo_root='.',request='reject',allowed_paths=['.'],success_conditions=[Criterion(criterion_id='C',description='reject',evidence_method='run_tests')],verification_plan=[self.check(bound)])
        original=_spec_digest(spec)
        changed=deepcopy(spec);changed.verification_plan[0].result_match['policy_version']='stale'
        self.assertNotEqual(original,_spec_digest(changed))
        self.assertIn('POLICY_MISMATCH',evaluate_check(changed.verification_plan[0],self.observed()))
        empty=self.check({})
        self.assertEqual(empty.model_dump()['result_match'],{})
        self.assertIsNone(evaluate_check(empty,self.observed()))
