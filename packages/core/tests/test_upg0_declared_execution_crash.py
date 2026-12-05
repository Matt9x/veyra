"""Kill real declared-check host processes at distinct VC_* boundaries."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from veritas import process_tree
from veritas.store import StateStore
from veritas.recovery import build_recovery_report


def test_disposable_scope_binds_the_resolved_temporary_root():
    from types import SimpleNamespace
    from unittest.mock import patch

    from veritas.owner_migration import DisposableFixtureScope

    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary).resolve() / "scope"
        anchor = root / "anchor"
        anchor.mkdir(parents=True)
        alias = SimpleNamespace(name=str(anchor / ".."), cleanup=lambda: None)
        with patch("veritas.owner_migration.tempfile.TemporaryDirectory", return_value=alias):
            with DisposableFixtureScope() as scope:
                workspace = root / "workspace"
                workspace.mkdir()
                provider = scope.bind_provider(object())
                assert scope.root == root
                assert scope.permits(provider, workspace, root / "state.sqlite3")


class DeclaredExecutionCrashTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(importlib.util.find_spec('veritas.declared_execution'),'Declared checks need a durable execution seam')
        from veritas.owner_migration import DisposableFixtureScope
        self.scope=DisposableFixtureScope();self.addCleanup(self.scope.close)
        self.root=self.scope.root;self.work=self.root/'workspace';self.work.mkdir()
        (self.work/'check.py').write_text("import time\nfrom pathlib import Path\ntime.sleep(0.6)\np=Path('effect-count');p.write_text(str(int(p.read_text())+1) if p.exists() else '1')\nprint('rejected')\nraise SystemExit(1)\n",encoding='utf-8')
        self.driver=self.root/'driver.py'
        self.driver.write_text('''import json,sys
from pathlib import Path
from veritas.contracts import VerificationCheck,TaskSpec,Criterion,ActorDecision
from veritas.runner import AgentRunner
from veritas.provider import ScriptedProvider
from veritas.store import StateStore
from veritas.tools import ToolRuntime
from veritas.declared_execution import execute_declared_check,VerificationCrashFixture
from veritas.owner_migration import DisposableFixtureScope
import shutil
original=Path(sys.argv[1]);scope=DisposableFixtureScope();root=scope.root
(original/'child-scope.json').write_text(json.dumps(str(root)),encoding='utf-8')
shutil.copytree(original/'workspace',root/'workspace');work=root/'workspace'
store=StateStore(root/'state.sqlite3')
check=VerificationCheck(check_id='check',criterion_ids=['C'],argv=[sys.executable,'-B','check.py'],expected_exit=1)
fixture=VerificationCrashFixture(phase=sys.argv[2],receipt_path=root/'receipt.json',workspace=work)
spec=TaskSpec(task_id='task',repo_root=str(work),request='check rejects input',allowed_paths=['.'],success_conditions=[Criterion(criterion_id='C',description='check rejects input',evidence_method='run_tests')],verification_plan=[check])
provider=scope.bind_provider(ScriptedProvider([ActorDecision(kind='propose_finish',criterion_evidence_refs={'C':['declared:check']},rationale='Run declared negative check')]))
AgentRunner(provider=provider,runtime=ToolRuntime(work,allow_commands=True,cancel_predicate=(lambda:False) if len(sys.argv)>3 else None),store=store,verification_crash_fixture=fixture,fixture_scope=scope).run(spec)
raise SystemExit('fixture did not fire')
''',encoding='utf-8')

    def run_crash(self,phase,cancellable=False):
        env=dict(os.environ,PYTHONPATH=str(Path(__file__).resolve().parents[1]/'src'))
        argv=[sys.executable,'-B',str(self.driver),str(self.root),phase]+(['cancel'] if cancellable else [])
        result=subprocess.run(argv,capture_output=True,timeout=20,env=env)
        self.assertEqual(result.returncode,93,result.stderr.decode(errors='replace'))
        import shutil
        child=Path(json.loads((self.root/'child-scope.json').read_text(encoding='utf-8'))).resolve()
        self.assertEqual(child.parent,Path(tempfile.gettempdir()).resolve());self.assertTrue(child.name.startswith('veritas-offline-'))
        self.addCleanup(shutil.rmtree,child);self.root=child;self.work=child/'workspace'
        receipt=json.loads((self.root/'receipt.json').read_text(encoding='utf-8'))
        evidence=os.environ.get('UPG0_TEST_EVIDENCE_DIR')
        if evidence:
            target=Path(evidence);target.mkdir(parents=True,exist_ok=True)
            (target/(phase+('-cancellable' if cancellable else '')+'.json')).write_text(json.dumps(dict(receipt=receipt,exit_code=result.returncode),indent=2),encoding='utf-8')
        self.run_id=receipt['run_id']
        self.assertEqual(receipt['phase'],phase)
        store=StateStore(self.root/'state.sqlite3');self.addCleanup(store.close)
        return receipt,store

    def preserve_recovery(self,store,report):
        target=os.environ.get('UPG0_TEST_EVIDENCE_DIR')
        if target:
            path=Path(target)/(self._testMethodName+'-recovery.json')
            path.write_text(json.dumps(dict(report=report,invocations=store.tool_invocations(self.run_id)),indent=2,default=str),encoding='utf-8')

    def test_invalid_utf8_capture_is_unknown_in_both_real_process_branches(self):
        from veritas.subprocess_util import run_bounded,observe_started_process
        from veritas.subprocess_cancellable import run_bounded_cancellable
        expected_error = (
            (UnicodeDecodeError, ValueError) if process_tree.ISOLATION_SUPPORTED
            else process_tree.ProcessTreeIsolationError
        )
        for cancellable in (False,True):
            with self.subTest(cancellable=cancellable):
                started=[]
                with observe_started_process(lambda process,job: started.append(process.pid)):
                    with self.assertRaises(expected_error):
                        if cancellable:
                            run_bounded_cancellable([sys.executable,'-c',"import sys;sys.stdout.buffer.write(bytes([255]))"],cwd=str(self.work),timeout_s=5,cancel_predicate=lambda:False)
                        else:
                            run_bounded([sys.executable,'-c',"import sys;sys.stdout.buffer.write(bytes([255]))"],cwd=str(self.work),timeout_s=5)
                self.assertEqual(bool(started), process_tree.ISOLATION_SUPPORTED)

    @unittest.skipUnless(process_tree.ISOLATION_SUPPORTED, "observer runs after Windows Job Object creation")
    def test_observer_failure_reclaims_started_owned_process(self):
        from veritas.subprocess_util import run_bounded,observe_started_process
        seen=[]
        def fail(process,job):
            seen.append(process)
            raise RuntimeError('fixture failure')
        with observe_started_process(fail):
            with self.assertRaisesRegex(RuntimeError,'fixture failure'):
                run_bounded([sys.executable,'-c','import time;time.sleep(10)'],cwd=str(self.work),timeout_s=15)
        self.assertIsNotNone(seen[0].poll())

    def test_before_dispatch_is_recorded_and_never_started(self):
        receipt,store=self.run_crash('VC_BEFORE_DISPATCH')
        self.assertEqual(store.tool_invocations(self.run_id)[0]['state'],'INTENT_RECORDED')
        self.assertFalse((self.work/'effect-count').exists())
        report=build_recovery_report(store,'task',prior_run_id=self.run_id,workspace=self.work)
        self.preserve_recovery(store,report)
        self.assertEqual(report['replay_guard'],[])

    @unittest.skipUnless(sys.platform=='win32','formal process ownership is Windows Job Object')
    def test_actual_executing_child_is_owned_and_killed_on_parent_crash(self):
        receipt,store=self.run_crash('VC_EXECUTING')
        self.assertTrue(receipt['child_alive']);self.assertTrue(receipt['job_owned'])
        import ctypes
        from ctypes import wintypes
        kernel=ctypes.WinDLL('kernel32',use_last_error=True)
        kernel.OpenProcess.argtypes=[wintypes.DWORD,wintypes.BOOL,wintypes.DWORD];kernel.OpenProcess.restype=wintypes.HANDLE
        kernel.GetExitCodeProcess.argtypes=[wintypes.HANDLE,ctypes.POINTER(wintypes.DWORD)]
        kernel.CloseHandle.argtypes=[wintypes.HANDLE]
        handle=kernel.OpenProcess(0x1000,False,receipt['pid'])
        if handle:
            code=wintypes.DWORD();kernel.GetExitCodeProcess(handle,ctypes.byref(code));kernel.CloseHandle(handle)
            self.assertNotEqual(code.value,259,'owned child survived killed host')
        report=build_recovery_report(store,'task',prior_run_id=self.run_id,workspace=self.work)
        self.preserve_recovery(store,report)
        self.assertTrue(report['replay_guard'])
        self.assertEqual(store.tool_invocations(self.run_id)[0]['outcome'],'OUTCOME_UNKNOWN')

    @unittest.skipUnless(process_tree.ISOLATION_SUPPORTED, "real declared-check effect requires Windows Job Objects")
    def test_after_effect_recovery_does_not_replay_check(self):
        receipt,store=self.run_crash('VC_AFTER_EFFECT')
        self.assertEqual((self.work/'effect-count').read_text(),'1')
        report=build_recovery_report(store,'task',prior_run_id=self.run_id,workspace=self.work)
        self.preserve_recovery(store,report)
        from veritas.declared_execution import execute_declared_check
        from veritas.tools import ToolRuntime
        from veritas.contracts import VerificationCheck
        state=store.load_state(self.run_id)
        check=VerificationCheck(check_id='check',criterion_ids=['C'],argv=[sys.executable,'-B','check.py'],expected_exit=1)
        observed=execute_declared_check(ToolRuntime(self.work,allow_commands=True),store,state,check,replay_guard=set(report['replay_guard']))
        self.assertEqual(observed.status.value,'OUTCOME_UNKNOWN')
        self.assertEqual((self.work/'effect-count').read_text(),'1')
        self.assertIsNone(store.load_state(self.run_id).verification_status)

    def test_full_runner_negative_check_reaches_done_and_settled_lifecycle(self):
        from veritas.runner import AgentRunner
        from veritas.provider import ScriptedProvider
        from veritas.contracts import TaskSpec,Criterion,VerificationCheck,ActorDecision
        from veritas.tools import ToolRuntime
        spec=TaskSpec(task_id='negative-runner',repo_root=str(self.work),request='check rejects input',allowed_paths=['.'],
            success_conditions=[Criterion(criterion_id='C',description='check rejects input',evidence_method='run_tests')],
            verification_plan=[VerificationCheck(check_id='check',criterion_ids=['C'],argv=[sys.executable,'-B','check.py'],expected_exit=1)])
        store=StateStore(self.root/'runner.sqlite3');self.addCleanup(store.close)
        result=AgentRunner(provider=self.scope.bind_provider(ScriptedProvider([ActorDecision(kind='propose_finish',criterion_evidence_refs={'C':['declared:check']},rationale='Run declared negative check')])),
            runtime=ToolRuntime(self.work,allow_commands=True),store=store,fixture_scope=self.scope).run(spec)
        if not process_tree.ISOLATION_SUPPORTED:
            self.assertEqual(result.terminal_status, 'BLOCKED')
            observations = [e['payload'] for e in store.events(result.run_id)
                            if e['event_type'] == 'OBSERVATION']
            self.assertEqual(observations[-1]['data']['results'][0]['error_class'], 'POLICY_DENIED')
            self.assertFalse((self.work / 'effect-count').exists())
            return
        self.assertEqual(result.terminal_status,'DONE')
        invocation=next(row for row in store.tool_invocations(result.run_id) if row['correlation_id']=='declared:check')
        self.assertEqual(invocation['state'],'SETTLED')
        typed = [event for event in store.typed_events(result.run_id)
                 if event['payload'].get('invocation_id') == invocation['invocation_id']]
        self.assertEqual(
            ['TOOL_INTENT_RECORDED','AUTHORIZATION_DECIDED','TOOL_EXECUTION_STARTED','TOOL_SETTLED'],
            [event['kind'] for event in typed],
        )
        self.assertTrue(all(event['payload']['tool']=='run_tests' for event in typed))
        self.assertEqual('ALLOW',typed[1]['payload']['decision'])
        observations=[e['payload'] for e in store.events(result.run_id) if e['event_type']=='OBSERVATION']
        self.assertEqual(observations[-1]['status'],'FAILED')
        self.assertEqual(observations[-1]['data']['results'][0]['exit_code'],1)

    def test_request_input_does_not_spawn_a_declared_check(self):
        from veritas.runner import AgentRunner
        from veritas.provider import ScriptedProvider
        from veritas.contracts import TaskSpec,Criterion,VerificationCheck,ActorDecision
        from veritas.tools import ToolRuntime
        spec=TaskSpec(task_id='ask-before-check',repo_root=str(self.work),request='ask before checking',allowed_paths=['.'],
            success_conditions=[Criterion(criterion_id='C',description='check rejects input',evidence_method='run_tests')],
            verification_plan=[VerificationCheck(check_id='check',criterion_ids=['C'],argv=[sys.executable,'-B','check.py'],expected_exit=1)])
        runtime=ToolRuntime(self.work,allow_commands=True)
        def forbidden_dispatch(invocation,args):
            raise AssertionError('a declared check must not spawn while the task waits for input')
        runtime._handlers['run_tests']=forbidden_dispatch
        store=StateStore(self.root/'ask.sqlite3');self.addCleanup(store.close)
        result=AgentRunner(provider=self.scope.bind_provider(ScriptedProvider([ActorDecision(kind='request_input',question='which input?')])),
            runtime=runtime,store=store,fixture_scope=self.scope).run(spec)
        self.assertEqual(result.terminal_status,'WAITING_FOR_INPUT')
        self.assertEqual(store.tool_invocations(result.run_id),[])
        self.assertFalse((self.work/'effect-count').exists())

    def test_refused_declared_check_has_no_execution_start_event(self):
        from veritas.runner import AgentRunner
        from veritas.provider import ScriptedProvider
        from veritas.contracts import TaskSpec,Criterion,VerificationCheck,ActorDecision
        from veritas.tools import ToolRuntime
        spec=TaskSpec(task_id='refused-check',repo_root=str(self.work),request='check rejects input',allowed_paths=['.'],
            success_conditions=[Criterion(criterion_id='C',description='check rejects input',evidence_method='run_tests')],
            verification_plan=[VerificationCheck(check_id='check',criterion_ids=['C'],argv=[sys.executable,'-B','check.py'],expected_exit=1)])
        runtime=ToolRuntime(self.work,allow_commands=False)
        def forbidden_dispatch(invocation,args):
            raise AssertionError('a refused declared check must not start its process')
        runtime._handlers['run_tests']=forbidden_dispatch
        store=StateStore(self.root/'refused.sqlite3');self.addCleanup(store.close)
        result=AgentRunner(provider=self.scope.bind_provider(ScriptedProvider([ActorDecision(kind='propose_finish',criterion_evidence_refs={'C':['declared:check']},rationale='Run declared negative check')])),
            runtime=runtime,store=store,fixture_scope=self.scope).run(spec)
        invocation=next(row for row in store.tool_invocations(result.run_id) if row['correlation_id']=='declared:check')
        self.assertEqual(invocation['state'],'DENIED')
        self.assertEqual(invocation['outcome'],'not_applied')
        typed=[event for event in store.typed_events(result.run_id)
            if event['payload'].get('invocation_id')==invocation['invocation_id']]
        self.assertEqual(['TOOL_INTENT_RECORDED','AUTHORIZATION_DECIDED','TOOL_SETTLED'],[event['kind'] for event in typed])
        self.assertTrue(typed[1]['payload']['decision'].startswith('DENIED:'))
        self.assertEqual('not_applied',typed[2]['payload']['outcome'])
        self.assertFalse((self.work/'effect-count').exists())

    def test_v2_profile_authorization_is_not_duplicated(self):
        from veritas.runner import AgentRunner,PROVIDER_PROTOCOL_V2
        from veritas.contracts import TaskSpec,Criterion,VerificationCheck
        from veritas.permission_profile import PermissionProfileV2,PermissionRule
        from veritas.tools import ToolRuntime
        class FinishProvider:
            provider_id='fixture-v2';model_id='declared-check'
            def __init__(self):self.calls=0
            @property
            def manifest(self):return {'provider_id':self.provider_id,'model_id':self.model_id,'config_hash':'fixture'}
            def decide_response_payload(self,context):
                self.calls+=1
                decision={'kind':'propose_finish','rationale':'run declared check',
                    'criterion_evidence_refs':{'C':['declared:check']}}
                return {'id':f'v2-{self.calls}','choices':[{'index':0,
                    'message':{'role':'assistant','content':json.dumps(decision)},'finish_reason':'stop'}]}
        spec=TaskSpec(task_id='v2-negative-runner',repo_root=str(self.work),request='check rejects input',allowed_paths=['.'],
            success_conditions=[Criterion(criterion_id='C',description='check rejects input',evidence_method='run_tests')],
            verification_plan=[VerificationCheck(check_id='check',criterion_ids=['C'],argv=[sys.executable,'-B','check.py'],expected_exit=1)])
        profile=PermissionProfileV2(rules=[PermissionRule(id='allow-check',capabilities=['read','command'],authorization='allow')])
        store=StateStore(self.root/'v2-profile.sqlite3');self.addCleanup(store.close)
        provider=self.scope.bind_provider(FinishProvider())
        runner=AgentRunner(provider=provider,runtime=ToolRuntime(self.work,allow_commands=True,permission_profile=profile),
            store=store,fixture_scope=self.scope,provider_protocol=PROVIDER_PROTOCOL_V2)
        result=runner.run(spec)
        invocation=next(row for row in store.tool_invocations(result.run_id) if row['correlation_id']=='declared:check')
        typed=[event for event in store.typed_events(result.run_id)
            if event['payload'].get('invocation_id')==invocation['invocation_id']]
        kinds = ['TOOL_INTENT_RECORDED', 'AUTHORIZATION_DECIDED']
        if process_tree.ISOLATION_SUPPORTED:
            kinds.append('TOOL_EXECUTION_STARTED')
        self.assertEqual(kinds + ['TOOL_SETTLED'], [event['kind'] for event in typed])
        self.assertTrue(all(event['payload']['tool']=='run_tests' for event in typed))
        self.assertEqual(1,sum(event['kind']=='AUTHORIZATION_DECIDED' for event in typed))
        self.assertEqual('FAILED',[event['payload']['status'] for event in store.events(result.run_id)
            if event['event_type']=='OBSERVATION'][-1])

    @unittest.skipUnless(sys.platform=='win32','formal Windows owned process branch')
    def test_cancellable_branch_has_actual_started_job_window(self):
        receipt,store=self.run_crash('VC_EXECUTING',cancellable=True)
        self.assertTrue(receipt['child_alive']);self.assertTrue(receipt['job_owned'])
        report=build_recovery_report(store,'task',prior_run_id=self.run_id,workspace=self.work)
        self.preserve_recovery(store,report)
        self.assertTrue(report['replay_guard'])

    def test_legacy_nonempty_matcher_never_dispatches_without_host_readmission(self):
        from veritas.declared_execution import execute_declared_check
        from veritas.tools import ToolRuntime
        from veritas.contracts import VerificationCheck
        from veritas.state import RunState
        store=StateStore(self.root/'legacy.sqlite3');self.addCleanup(store.close)
        state=RunState(run_id='legacy',task_id='task');store.create_run(state);state.start();state.begin_verification();store.save_state(state)
        check=VerificationCheck(check_id='c',criterion_ids=['C'],argv=[sys.executable,'-B','check.py'],expected_exit=1,result_match=dict(stdout_contains=['rejected']))
        observed=execute_declared_check(ToolRuntime(self.work,allow_commands=True),store,state,check)
        self.assertEqual(observed.error_class,'READMIT_REQUIRED')
        self.assertFalse((self.work/'effect-count').exists())
