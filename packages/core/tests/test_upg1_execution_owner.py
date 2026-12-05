"""Native execution-owner boundaries through real persistent SQLite public APIs.

No peer/Actor/process/provider is constructed. Lease idempotence is not a grant
to another process; process-singleton qualification is tested in its own suite.
"""
from datetime import datetime,timedelta,timezone
from pathlib import Path
import tempfile
import unittest

from veritas.durable_authority import DurableAuthorityStore,AuthorityRefused


class ExecutionOwnerPersistenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)/'owner.sqlite3';self.now=datetime(2026,10,14,tzinfo=timezone.utc)
        self.store=DurableAuthorityStore(self.path,clock=lambda:self.now)
        self.bounds=dict(requests=10,tool_calls=10,tokens=100,output_bytes=1000,wall_seconds=100)
        self.store.register_task(task_id='task',workspace_id='workspace',authority_revision=1,engine_generation=1,budget=self.bounds,capabilities=['read'])
        self.lease=self.store.acquire_owner('task','owner',expires_at=(self.now+timedelta(seconds=10)).strftime('%Y-%m-%dT%H:%M:%SZ'))
        self.store.bind_run('task','run','owner',self.lease['epoch'])

    def reserve(self,holder='owner',epoch=1,key='reservation'):
        return self.store.reserve(run_id='run',holder=holder,epoch=epoch,idempotency_key=key,action_class='tool_call',bounds=dict(requests=0,tool_calls=1,tokens=0,output_bytes=20,wall_seconds=5),expires_at=(self.now+timedelta(seconds=100)).strftime('%Y-%m-%dT%H:%M:%SZ'))

    def test_restart_preserves_owner_epoch_and_denies_cross_holder(self):
        first=self.reserve();self.store=DurableAuthorityStore(self.path,clock=lambda:self.now)
        self.assertEqual(self.reserve(),first)
        for holder in ('other-owner','owner '):
            with self.subTest(holder=holder),self.assertRaises(AuthorityRefused):self.reserve(holder=holder,key='foreign')
        with self.assertRaises(AuthorityRefused):self.store.acquire_owner('task','other-owner',expires_at=(self.now+timedelta(seconds=10)).strftime('%Y-%m-%dT%H:%M:%SZ'))

    def test_duplicate_same_lease_does_not_mint_generation_or_reset_budget(self):
        reservation=self.reserve()
        duplicate=self.store.acquire_owner('task','owner',expires_at=self.lease['expires_at'])
        self.assertEqual(duplicate,self.lease);self.assertEqual(self.reserve(),reservation)
        with self.assertRaises(AuthorityRefused):self.store.bind_run('task','run','owner',1,engine_generation=2)

    def test_expired_renewal_increments_epoch_old_reserved_intent_cannot_dispatch(self):
        reservation=self.reserve();self.now+=timedelta(seconds=11)
        with self.assertRaises(AuthorityRefused):self.reserve(key='expired')
        lease=self.store.acquire_owner('task','owner',expires_at=(self.now+timedelta(seconds=10)).strftime('%Y-%m-%dT%H:%M:%SZ'))
        self.assertEqual(lease['epoch'],2)
        with self.assertRaises(AuthorityRefused):self.store.dispatch_started(reservation['reservation_id'],'run','owner',2)
        with self.assertRaises(AuthorityRefused):self.reserve(epoch=1,key='stale')
        self.reserve(epoch=2,key='new-epoch')

    def test_rejected_expired_lease_does_not_overwrite_original_owner(self):
        with self.assertRaises(AuthorityRefused):self.store.acquire_owner('task','owner',expires_at=self.now.strftime('%Y-%m-%dT%H:%M:%SZ'))
        self.assertEqual(self.store.check_run('run','owner',1,1)['task_id'],'task')
        with self.assertRaises(AuthorityRefused):self.store.check_run('run','owner',1,2)


if __name__=='__main__':unittest.main()
