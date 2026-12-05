"""Actual SQLite and synthetic HOST_ATTESTED bytes; no OS/network/Peer."""
from tests.test_upg5_native_mcp_core import actual
from veritas.durable_authority import RESOURCES
from veritas.durable_authority import AuthorityRefused
from veritas.owner_migration import MCP_NEW_EXECUTION_OPERATIONS,MCP_RECEIPT_OPERATIONS
import pytest


def test_owner_requires_registered_original_legacy_origin(actual):
    f=actual.start()
    f.raw(f.claimed['claim_id'],'stdout',b'proof')
    f.raw(f.claimed['claim_id'],'stderr',b'')
    assert f.terminal()['state']=='KNOWN'
    usage=dict.fromkeys(RESOURCES,0)
    usage.update(f.service.usage_floor('r',f.action['reservation_id']))
    f.store.settle(f.action['reservation_id'],'r','h',1,actual=usage,outcome_certainty='known')
    def snapshot():
        with f.migration._tx() as db:
            return f.migration.snapshot(db)
    assert 'lifecycle-proof:i' in snapshot()['blocked']
    f.migration.register_owned_legacy_ledger(f.legacy.path)
    assert 'lifecycle-proof:i' not in snapshot()['blocked']
    with f.store._tx() as db:
        db.execute('UPDATE reservations SET owner_epoch=2')
    assert 'lifecycle-proof:i' in snapshot()['blocked']
    with f.store._tx() as db:
        db.execute('UPDATE reservations SET owner_epoch=1')
    with f.migration._tx() as db:
        db.execute('UPDATE workspace_tasks SET generation=2')
    assert 'lifecycle-proof:i' in snapshot()['blocked']
    with f.migration._tx() as db:
        db.execute('UPDATE workspace_tasks SET generation=1')
    with f.migration._tx() as db:
        db.execute("UPDATE qualified_ledgers SET qualification='{}'")
    assert 'lifecycle-proof:i' in snapshot()['blocked']
    with f.migration._tx() as db:
        db.execute('UPDATE qualified_ledgers SET qualification=?',(f.migration.task_qualification,))
    f.legacy.connection.execute("UPDATE events SET payload_json='{}' WHERE event_type='OBSERVATION'")
    f.legacy.connection.commit()
    assert 'lifecycle-proof:i' in snapshot()['blocked']


def test_mcp_cleanup_names_never_allow_new_dispatch_after_quiesce(actual):
    f=actual.start()
    with f.migration._tx() as db:
        db.execute("UPDATE workspaces SET state='QUIESCING'")
    for operation in MCP_NEW_EXECUTION_OPERATIONS:
        with pytest.raises(AuthorityRefused):
            with f.migration.guard(operation,'r'):
                pytest.fail('new execution entered quiescing workspace')
    for operation in MCP_RECEIPT_OPERATIONS:
        with f.migration.guard(operation,'r'):
            pass
    # Guard only selects a receipt lane. Service still rejects a forged
    # original attempt before touching legacy row/Observation.
    before=f.legacy.connection.execute("SELECT COUNT(*) FROM events WHERE event_type='OBSERVATION'").fetchone()[0]
    with pytest.raises(AuthorityRefused):
        f.terminal(attempt_id='wrong-original-attempt')
    assert f.legacy.connection.execute("SELECT COUNT(*) FROM events WHERE event_type='OBSERVATION'").fetchone()[0]==before


def test_unknown_terminal_and_usage_never_qualify_owner_projection(actual):
    f=actual.start()
    f.raw(f.claimed['claim_id'],'stdout',b'partial',complete=False)
    f.raw(f.claimed['claim_id'],'stderr',b'')
    assert f.terminal(stdout_eof=False,stop_reason='capture_lost')['state']=='UNKNOWN'
    f.store.settle(f.action['reservation_id'],'r','h',1,actual=None,outcome_certainty='unknown')
    f.migration.register_owned_legacy_ledger(f.legacy.path)
    with f.migration._tx() as db:
        blocked=f.migration.snapshot(db)['blocked']
    assert 'lifecycle-proof:i' in blocked
    assert f.action['reservation_id'] in blocked
    with f.store._tx() as db:
        with pytest.raises(AuthorityRefused):
            f.service.known_usage(db,'r',f.action['reservation_id'])


def test_native_seam_factory_uses_already_owned_database_and_actual_legacy_run(actual):
    from veritas.zr_abi import Peer,_Run
    from veritas.zr_abi_v05 import PeerV05
    from veritas.settlement_seam import EffectSettlement
    f=actual.start()
    peer=PeerV05.__new__(PeerV05)
    peer.legacy=Peer(meta_root=f.root,profile=f.profile)
    peer.legacy.runs['r']=_Run(spec=f.seam.spec,store=f.legacy,state=f.seam.state,profile=f.profile)
    # The actual callback is executed inside the actual BEGIN IMMEDIATE.
    # It has no ExactApprovalService/second DAS connection to fall back to.
    with f.store._tx() as db:
        seam=peer._mcp_seam('r',f.action,db)
        assert isinstance(seam,EffectSettlement)
        assert seam.store is f.legacy
        assert seam._authorization_row('r','i')['args_digest']==f.action['args_digest']


