"""Real SQLite behavior: total budget, restart, ownership and child conservation."""
import importlib.util
import tempfile
import unittest
from datetime import datetime, timezone, timedelta
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path


class DurableAuthorityTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(importlib.util.find_spec('veritas.durable_authority'),
                             'Core needs a durable authority implementation')
        from veritas.durable_authority import DurableAuthorityStore, AuthorityRefused
        self.Store, self.Refused = DurableAuthorityStore, AuthorityRefused
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / 'authority.sqlite'
        self.store = self.Store(self.path)
        self.store.register_task(task_id='task', workspace_id='workspace', authority_revision=1,
                                 engine_generation=1, budget=self.bounds(10), capabilities=['read'])
        self.lease = self.store.acquire_owner('task', 'runtime', expires_at='2999-01-01T00:00:00Z')
        self.store.bind_run('task', 'run', 'runtime', self.lease['epoch'])

    @staticmethod
    def bounds(n):
        return dict(requests=n, tool_calls=n, tokens=n, output_bytes=n, wall_seconds=n)

    def reserve(self, key='one', n=6, **kw):
        return self.store.reserve(run_id='run', holder='runtime', epoch=self.lease['epoch'],
                                  idempotency_key=key, action_class='tool_call', bounds=self.bounds(n),
                                  expires_at='2999-01-01T00:00:00Z', **kw)

    def test_pending_reservations_exhaust_total_across_restart(self):
        self.reserve()
        self.store = self.Store(self.path)
        with self.assertRaises(self.Refused) as error:
            self.reserve('two')
        self.assertEqual(error.exception.code, 'BUDGET_EXHAUSTED')

    def test_idempotent_retry_and_conflict(self):
        first = self.reserve()
        self.assertEqual(first, self.reserve())
        with self.assertRaises(self.Refused):
            self.reserve(n=7)

    def test_concurrent_reservations_cannot_overspend(self):
        def attempt(key):
            try:
                return self.Store(self.path).reserve(run_id='run', holder='runtime', epoch=1,
                    idempotency_key=key, action_class='tool_call', bounds=self.bounds(6),
                    expires_at='2999-01-01T00:00:00Z')
            except self.Refused:
                return None
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(attempt, ['a', 'b']))
        self.assertEqual(sum(r is not None for r in results), 1)

    def test_unknown_retains_bounds_and_blocks_drain(self):
        r = self.reserve()
        self.store.dispatch_started(r['reservation_id'], 'run', 'runtime', 1)
        self.store.settle(r['reservation_id'], 'run', 'runtime', 1, actual=None,
                          outcome_certainty='unknown')
        self.store.quiesce('task', 'runtime', 1)
        with self.assertRaises(self.Refused) as error:
            self.store.mark_drained('task', 'runtime', 1)
        self.assertEqual(error.exception.code, 'UNKNOWN_EFFECTS_UNRESOLVED')
        self.assertEqual(self.store.view('task')['occupied']['tokens'], 6)

    def test_known_usage_and_lost_ack_only_charge_once(self):
        r = self.reserve()
        self.store.dispatch_started(r['reservation_id'], 'run', 'runtime', 1)
        args = (r['reservation_id'], 'run', 'runtime', 1)
        first = self.store.settle(*args, actual=self.bounds(3), outcome_certainty='known')
        self.store = self.Store(self.path)
        self.assertEqual(first, self.store.settle(*args, actual=self.bounds(3), outcome_certainty='known'))
        self.assertEqual(self.store.view('task')['occupied']['tokens'], 3)
        with self.assertRaises(self.Refused):
            self.store.settle(*args, actual=self.bounds(4), outcome_certainty='known')

    def test_overrun_keeps_actual_and_stops_new_dispatch(self):
        r = self.reserve()
        self.store.dispatch_started(r['reservation_id'], 'run', 'runtime', 1)
        result = self.store.settle(r['reservation_id'], 'run', 'runtime', 1,
                                  actual=self.bounds(12), outcome_certainty='known')
        self.assertTrue(result['overrun'])
        self.assertEqual(self.store.view('task')['occupied']['tokens'], 12)
        with self.assertRaises(self.Refused):
            self.reserve('two', 1)

    def test_expired_owner_and_reservation_are_refused(self):
        with self.assertRaises(self.Refused):
            self.store.acquire_owner('task', 'runtime', expires_at='2000-01-01T00:00:00Z')
        with self.assertRaises(self.Refused):
            self.store.reserve(run_id='run', holder='runtime', epoch=1, idempotency_key='expired',
                action_class='tool_call', bounds=self.bounds(1), expires_at='2000-01-01T00:00:00Z')

    def test_second_holder_and_engine_takeover_are_refused(self):
        with self.assertRaises(self.Refused):
            self.store.acquire_owner('task', 'other', expires_at='2999-01-01T00:00:00Z')
        with self.assertRaises(self.Refused):
            self.store.bind_run('task', 'run', 'runtime', 1, engine_generation=2)

    def test_child_slices_share_parent_capacity_and_capabilities(self):
        parent = self.reserve(n=10)
        self.store.allocate_child(parent['reservation_id'], 'run', 'runtime', 1,
                                  child_session_id='c1', bounds=self.bounds(6), capabilities=['read'])
        with self.assertRaises(self.Refused):
            self.store.allocate_child(parent['reservation_id'], 'run', 'runtime', 1,
                                      child_session_id='c2', bounds=self.bounds(6), capabilities=['read'])
        with self.assertRaises(self.Refused):
            self.store.allocate_child(parent['reservation_id'], 'run', 'runtime', 1,
                                      child_session_id='c3', bounds=self.bounds(1), capabilities=['write'])

    def test_no_direct_drain_or_switch_with_pending_dispatch(self):
        with self.assertRaises(self.Refused):
            self.store.mark_drained('task', 'runtime', 1)
        self.reserve()
        self.store.quiesce('task', 'runtime', 1)
        with self.assertRaises(self.Refused):
            self.store.mark_drained('task', 'runtime', 1)

    def test_release_requires_no_dispatch(self):
        r = self.reserve()
        self.store.dispatch_started(r['reservation_id'], 'run', 'runtime', 1)
        with self.assertRaises(self.Refused):
            self.store.settle(r['reservation_id'], 'run', 'runtime', 1, actual=None,
                              outcome_certainty='known', release=True)

    def test_wall_seconds_are_measured_by_core_not_guest(self):
        now=[datetime(2026,10,13,tzinfo=timezone.utc)]
        self.store=self.Store(self.path,clock=lambda:now[0])
        r=self.reserve(n=10)
        self.store.dispatch_started(r['reservation_id'],'run','runtime',1)
        now[0]+=timedelta(seconds=4)
        actual=self.bounds(1); actual['wall_seconds']=0
        result=self.store.settle(r['reservation_id'],'run','runtime',1,actual=actual,outcome_certainty='known')
        self.assertEqual(result['actual']['wall_seconds'],4)
        now[0]+=timedelta(seconds=5)
        self.assertEqual(result,self.store.settle(r['reservation_id'],'run','runtime',1,actual=actual,outcome_certainty='known'))

    def test_child_consumption_releases_only_known_terminal_remainder(self):
        parent=self.reserve(n=10)
        self.store.allocate_child(parent['reservation_id'],'run','runtime',1,child_session_id='c',
                                  bounds=self.bounds(6),capabilities=['read'])
        child=self.reserve('child',3,parent_reservation_id=parent['reservation_id'],child_session_id='c')
        self.store.dispatch_started(child['reservation_id'],'run','runtime',1)
        with self.assertRaises(self.Refused):
            self.store.close_child('c','run','runtime',1)
        self.store.settle(child['reservation_id'],'run','runtime',1,actual=self.bounds(2),outcome_certainty='known')
        self.store.close_child('c','run','runtime',1)
        self.store.close_parent(parent['reservation_id'],'run','runtime',1)
        self.assertEqual(self.store.view('task')['occupied']['tokens'],2)
        self.reserve('after',8)

    def test_repeated_host_admission_reuses_authority_across_restart(self):
        from veritas.authority import TaskDraft,DraftField,DraftOrigin
        draft=TaskDraft(draft_id='d',user_intent='read',request=DraftField(value='read',origin=DraftOrigin.USER),
            success_conditions=[DraftField(value='user checks',origin=DraftOrigin.USER)])
        args=dict(draft=draft,confirmation=None,task_id='new',workspace_id='workspace',
                  budget=self.bounds(10),capabilities=['read'])
        first=self.store.admit_host_draft(**args)
        second=self.Store(self.path).admit_host_draft(**args)
        self.assertEqual(first,second)

    def test_expired_owner_can_settle_owned_dispatch_but_cannot_dispatch(self):
        now=[datetime(2026,10,13,tzinfo=timezone.utc)]
        self.store=self.Store(self.path,clock=lambda:now[0])
        self.store.acquire_owner('task','runtime',expires_at='2026-10-13T00:00:10Z')
        r=self.reserve()
        self.store.dispatch_started(r['reservation_id'],'run','runtime',1)
        now[0]+=timedelta(seconds=11)
        with self.assertRaises(self.Refused): self.reserve('later',1)
        result=self.store.settle(r['reservation_id'],'run','runtime',1,actual=self.bounds(2),outcome_certainty='known')
        self.assertEqual(result['actual']['tokens'],2)

    def test_model_request_cannot_reserve_or_settle_zero_request_count(self):
        zero=self.bounds(1); zero['requests']=0
        with self.assertRaises(self.Refused):
            self.store.reserve(run_id='run',holder='runtime',epoch=1,idempotency_key='zero',
                action_class='model_request',bounds=zero,expires_at='2999-01-01T00:00:00Z')
        r=self.store.reserve(run_id='run',holder='runtime',epoch=1,idempotency_key='model',
            action_class='model_request',bounds=self.bounds(2),expires_at='2999-01-01T00:00:00Z')
        self.store.dispatch_started(r['reservation_id'],'run','runtime',1)
        result=self.store.settle(r['reservation_id'],'run','runtime',1,actual=zero,outcome_certainty='known')
        self.assertEqual(result['actual']['requests'],1)

    def test_child_overrun_preserves_actual_in_parent_task_before_close(self):
        parent=self.reserve(n=10)
        self.store.allocate_child(parent['reservation_id'],'run','runtime',1,child_session_id='c',
                                  bounds=self.bounds(10),capabilities=['read'])
        child=self.reserve('child',10,parent_reservation_id=parent['reservation_id'],child_session_id='c')
        self.store.dispatch_started(child['reservation_id'],'run','runtime',1)
        self.store.settle(child['reservation_id'],'run','runtime',1,actual=self.bounds(12),outcome_certainty='known')
        self.assertEqual(self.store.view('task')['occupied']['tokens'],12)
        self.assertTrue(self.store.view('task')['halted'])

    def test_new_owner_epoch_cannot_claim_old_pending_reservation(self):
        now=[datetime(2026,10,13,tzinfo=timezone.utc)]
        self.store=self.Store(self.path,clock=lambda:now[0])
        self.store.acquire_owner('task','runtime',expires_at='2026-10-13T00:00:10Z')
        reservation=self.reserve()
        now[0]+=timedelta(seconds=11)
        renewed=self.store.acquire_owner('task','runtime',expires_at='2999-01-01T00:00:00Z')
        self.assertEqual(renewed['epoch'],2)
        with self.assertRaises(self.Refused) as error:
            self.store.claim_effect(reservation['reservation_id'],'run','runtime',2,
                dict(invocation_id='old-pending',action='read_file',args_digest='a',
                     binding_digest='b',effect_class='PURE_READ'))
        self.assertEqual(error.exception.code,'RESERVATION_OWNER_STALE')
        with self.assertRaises(self.Refused):
            self.store.dispatch_started(reservation['reservation_id'],'run','runtime',2)
        with self.store._tx() as db:
            row=db.execute('SELECT started FROM reservations WHERE reservation_id=?',
                           (reservation['reservation_id'],)).fetchone()
            self.assertEqual(row['started'],0)
            self.assertIsNone(db.execute('SELECT 1 FROM effect_bindings WHERE invocation_id=?',
                                        ('old-pending',)).fetchone())
