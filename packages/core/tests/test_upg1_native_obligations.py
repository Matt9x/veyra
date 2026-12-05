"""Preparation RED: native admission surface and frozen obligation semantics.

No Core peer, process, provider, profile file or existing test fixture is used.
"""
from pathlib import Path
import tempfile
import unittest

from veritas.contracts import TaskSpec, IntentAssertion
from veritas.native_acceptance import NativeAcceptanceService
from veritas.verifier import RuleVerifier, SEMANTIC_ANCHOR_ASSERTION_KINDS


ASSERTIONS = (
    ('required_changed', {'paths': ['logic.py']}),
    ('unchanged', {'paths': ['keep.txt']}),
    ('required_import', {'path': 'logic.py', 'module': 'upstream', 'name': 'produce'}),
    ('required_module_constant', {'path': 'logic.py', 'name': 'VALUE', 'value': 2}),
    ('forbidden_module_constant', {'path': 'logic.py', 'name': 'BAD', 'value': 99}),
    ('required_call_result', {'path': 'logic.py', 'function': 'result', 'called_function': 'produce', 'delta': 1, 'args': []}),
    ('required_return_name', {'path': 'logic.py', 'function': 'constant', 'name': 'VALUE'}),
    ('required_symbol', {'path': 'logic.py', 'symbol': 'Worker', 'symbol_kind': 'class'}),
    ('forbidden_text', {'path': 'logic.py', 'pattern': 'DO NOT INLINE'}),
)


class NativeObligationAdmissionTests(unittest.TestCase):
    def spec(self, **overrides):
        body=dict(task_id='obligation', repo_root='fixture', request='preserve the complete declared obligations',
                  allowed_paths=['logic.py'],success_conditions=[dict(criterion_id='C',description='review exact output',evidence_method='human_review')])
        body.update(overrides)
        return TaskSpec.model_validate(body)

    def test_each_existing_intent_kind_is_admitted_without_dropping_it(self):
        for kind,params in ASSERTIONS:
            with self.subTest(kind=kind):
                spec=self.spec(intent_assertions=[dict(assertion_id='I',criterion_ids=['C'],kind=kind,params=params)])
                before=spec.model_dump(mode='json')
                NativeAcceptanceService.validate_spec(spec)
                self.assertEqual(spec.model_dump(mode='json'),before)

    def test_protected_check_surface_is_an_obligation_not_unsupported(self):
        NativeAcceptanceService.validate_spec(self.spec(protected_checks=[dict(path='checks.py',min_methods=1,min_assertions=1)]))

    def test_must_not_modify_is_admitted_and_preserved(self):
        spec=self.spec(must_not_modify=['keep.txt'])
        NativeAcceptanceService.validate_spec(spec)
        self.assertEqual(spec.must_not_modify,['keep.txt'])

    def test_expected_artifact_change_is_admitted_not_replaced_by_human_review(self):
        spec=self.spec(expects_artifact_change=True)
        NativeAcceptanceService.validate_spec(spec)
        self.assertIs(spec.expects_artifact_change,True)

    def test_human_workspace_evidence_requires_snapshot_not_blanket_refusal(self):
        spec=self.spec(success_conditions=[dict(criterion_id='C',description='review output and explicit file',evidence_method='human_review',evidence_paths=['logic.py'])])
        NativeAcceptanceService.validate_spec(spec)
        self.assertEqual(spec.success_conditions[0].evidence_paths,['logic.py'])

    def test_inapplicable_check_is_not_executed_or_treated_as_pass(self):
        spec=self.spec(verification_plan=[dict(check_id='optional',criterion_ids=['C'],argv=['fixture'],applicable=False)])
        NativeAcceptanceService.validate_spec(spec)
        self.assertFalse(spec.verification_plan[0].applicable)

    def test_explicit_check_linked_to_human_remains_an_independent_obligation(self):
        spec=self.spec(success_conditions=[dict(criterion_id='C',description='user reviews plus declared check',evidence_method='human_review',evidence_paths=['logic.py'])],verification_plan=[dict(check_id='check',criterion_ids=['C'],argv=['python','logic.py'],applicable=True)])
        NativeAcceptanceService.validate_spec(spec)
        self.assertEqual(spec.success_conditions[0].evidence_method,'human_review')
        self.assertTrue(spec.verification_plan[0].applicable)

    def test_identical_dispatch_cannot_select_a_different_environment_by_order(self):
        from veritas.durable_authority import AuthorityRefused
        spec=self.spec(success_conditions=[dict(criterion_id='C',description='check',evidence_method='run_tests',evidence_paths=['logic.py'])],verification_plan=[dict(check_id='one',criterion_ids=['C'],argv=['python','logic.py'],environment_profile='one'),dict(check_id='two',criterion_ids=['C'],argv=['python','logic.py'],environment_profile='two')])
        NativeAcceptanceService.validate_spec(spec)
        self.assertEqual({c.environment_profile for c in spec.verification_plan},{'one','two'})

    def test_explicit_relative_check_cwd_is_not_blanket_refused(self):
        spec=self.spec(success_conditions=[dict(criterion_id='C',description='declared check',evidence_method='run_tests',evidence_paths=['checks/check.py'])],
                       verification_plan=[dict(check_id='check',criterion_ids=['C'],argv=['python','check.py'],cwd='checks')])
        NativeAcceptanceService.validate_spec(spec)
        self.assertEqual(spec.verification_plan[0].cwd,'checks')


class FrozenIntentSemanticsTests(unittest.TestCase):
    def test_all_nine_kinds_use_the_existing_verifier_meaning_without_execution(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary)
            (root/'logic.py').write_text('from upstream import produce\nVALUE = 2\ndef result():\n    return produce() + 1\ndef constant():\n    return VALUE\nclass Worker:\n    pass\n',encoding='utf-8')
            verifier=RuleVerifier(workspace_root=root)
            for kind,params in ASSERTIONS:
                with self.subTest(kind=kind):
                    assertion=IntentAssertion(assertion_id='I',criterion_ids=['C'],kind=kind,params=params)
                    ok,_=verifier._evaluate_intent_assertion(assertion,root,{'logic.py'})
                    self.assertTrue(ok)
            self.assertNotIn('required_changed',SEMANTIC_ANCHOR_ASSERTION_KINDS)
            self.assertNotIn('unchanged',SEMANTIC_ANCHOR_ASSERTION_KINDS)


if __name__=='__main__':unittest.main()
