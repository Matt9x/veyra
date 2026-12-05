import hashlib,json
from pathlib import Path
import pytest
from zonghe_runtime.runtime.native_paths import NativePathPolicy

def journal(tmp_path):
    from zonghe_runtime.runtime.native_edit_journal import NativeEditJournal
    workspace=tmp_path/'workspace';workspace.mkdir(exist_ok=True)
    policy=lambda:NativePathPolicy(workspace,read_scopes=('.',),write_scopes=('.',))
    return NativeEditJournal(tmp_path/'private/journal.json',policy=policy,task_id='task',run_id='run'),workspace,policy

def test_raw_crlf_nul_restart_and_rollback_operations(tmp_path):
    from zonghe_runtime.runtime.native_edit_journal import NativeEditJournal
    store,work,policy=journal(tmp_path);before=b'a\r\n\x00\xff';after=b'b\n\x00'
    (work/'answer.bin').write_bytes(before)
    store.capture_before(work,['answer.bin'],'apply_patch')
    assert store.change_view()['items'][0]['state']=='UNKNOWN'
    assert store.rollback_preview()['state']=='UNKNOWN'
    (work/'answer.bin').write_bytes(after);store.mark_applied(work,['answer.bin'])
    reopened=NativeEditJournal(store.path,policy=policy,task_id='task',run_id='run')
    view=reopened.change_view();assert view['items'][0]['beforeSha']==hashlib.sha256(before).hexdigest()
    assert 'before_bytes' not in json.dumps(view) and 'base64' not in json.dumps(view)
    plan=reopened.rollback_preview();assert plan['state']=='READY'
    assert reopened.rollback_operations(plan['planId'],plan['digest'])==(('answer.bin',before,hashlib.sha256(after).hexdigest()),)
    (work/'answer.bin').write_bytes(before);reopened.mark_restored('answer.bin')
    assert reopened.change_view()['items'][0]['state']=='UNCHANGED'

def test_repeated_edit_keeps_initial_bytes_and_rejects_external_conflict(tmp_path):
    from zonghe_runtime.runtime.native_edit_journal import NativeEditJournalRefused
    store,work,_=journal(tmp_path);target=work/'a';target.write_bytes(b'first')
    for body in (b'second',b'third'):
        store.capture_before(work,['a'],'apply_patch');assert store.preimages_unchanged(work,['a'])
        target.write_bytes(body);store.mark_applied(work,['a'])
    plan=store.rollback_preview();assert store.rollback_operations(plan['planId'],plan['digest'])[0][1]==b'first'
    target.write_bytes(b'external')
    assert store.rollback_preview()['state']=='CONFLICT'
    with pytest.raises(NativeEditJournalRefused):store.capture_before(work,['a'],'apply_patch')
    with pytest.raises(NativeEditJournalRefused):store.rollback_operations(plan['planId'],plan['digest'])

def test_created_deleted_move_paths_are_raw_known_absence(tmp_path):
    store,work,_=journal(tmp_path);(work/'source').write_bytes(b'original')
    store.capture_before(work,['source','dest'],'move_path')
    (work/'source').rename(work/'dest');store.mark_applied(work,['source','dest'])
    plan=store.rollback_preview();ops=dict((p,(data,sha)) for p,data,sha in store.rollback_operations(plan['planId'],plan['digest']))
    assert ops['source']==(b'original',None)
    assert ops['dest']==(None,hashlib.sha256(b'original').hexdigest())

def test_capture_disk_failure_stops_before_effect_and_scope_bounds(tmp_path,monkeypatch):
    from zonghe_runtime.runtime.native_edit_journal import NativeEditJournalRefused
    store,work,_=journal(tmp_path);target=work/'answer';target.write_bytes(b'original')
    monkeypatch.setattr(store,'_persist',lambda records:(_ for _ in ()).throw(OSError('synthetic disk full')))
    with pytest.raises(NativeEditJournalRefused):store.capture_before(work,['answer'],'apply_patch')
    assert target.read_bytes()==b'original' and store.change_view()['items']==[]
    with pytest.raises(NativeEditJournalRefused):store.capture_before(work,['../outside'],'apply_patch')
    (work/'.env.synthetic').write_bytes(b'synthetic')
    with pytest.raises(NativeEditJournalRefused):store.capture_before(work,['.env.synthetic'],'apply_patch')

def test_preimage_byte_and_total_limits_and_wrong_identity(tmp_path):
    from zonghe_runtime.runtime.native_edit_journal import NativeEditJournal,NativeEditJournalRefused
    store,work,policy=journal(tmp_path)
    (work/'large').write_bytes(b'x'*(256*1024+1))
    with pytest.raises(NativeEditJournalRefused,match='EDIT_PREIMAGE_BYTE_LIMIT'):store.capture_before(work,['large'],'apply_patch')
    store.policy=lambda:NativePathPolicy(work,read_scopes=('.',),write_scopes=('.',),max_file_bytes=1<<20)
    paths=[]
    for i in range(9):
        name=f'part-{i}';(work/name).write_bytes(b'x'*(1<<20));paths.append(name)
    with pytest.raises(NativeEditJournalRefused,match='JOURNAL_BACKUP_LIMIT'):store.capture_before(work,paths,'apply_patch')
    assert not store.path.exists()
    store.capture_before(work,['part-0'],'apply_patch')
    with pytest.raises(NativeEditJournalRefused,match='IDENTITY_MISMATCH'):
        NativeEditJournal(store.path,policy=policy,task_id='other-task',run_id='run')

def test_scope_change_and_plan_hash_change_refuse_private_operations(tmp_path):
    from zonghe_runtime.runtime.native_edit_journal import NativeEditJournalRefused
    store,work,_=journal(tmp_path);(work/'answer').write_bytes(b'before')
    store.capture_before(work,['answer'],'apply_patch');(work/'answer').write_bytes(b'after');store.mark_applied(work,['answer'])
    plan=store.rollback_preview()
    with pytest.raises(NativeEditJournalRefused):store.rollback_operations(plan['planId'],'0'*64)
    store.policy=lambda:NativePathPolicy(work,read_scopes=('.',),write_scopes=('elsewhere',))
    assert store.rollback_preview()['state']=='UNKNOWN'
    with pytest.raises(NativeEditJournalRefused):store.rollback_operations(plan['planId'],plan['digest'])

def test_reparse_target_is_refused_without_capturing_body(tmp_path):
    import os,subprocess
    from zonghe_runtime.runtime.native_edit_journal import NativeEditJournalRefused
    if os.name!='nt':pytest.skip('Windows junction contract')
    store,work,_=journal(tmp_path);target=tmp_path/'synthetic-target';target.mkdir();(target/'file').write_bytes(b'synthetic-private')
    link=work/'alias'
    assert subprocess.run(['cmd','/c','mklink','/J',str(link),str(target)],capture_output=True).returncode==0
    with pytest.raises(NativeEditJournalRefused,match='REPARSE_PATH'):store.capture_before(work,['alias/file'],'apply_patch')
    assert not store.path.exists()

def test_corrupt_raw_backup_cannot_be_recovered_as_absent(tmp_path):
    from zonghe_runtime.runtime.native_edit_journal import NativeEditJournal,NativeEditJournalRefused
    store,work,policy=journal(tmp_path);(work/'a').write_bytes(b'original');store.capture_before(work,['a'],'apply_patch')
    document=json.loads(store.path.read_bytes());document['body']['records'][0]['before_base64']='!corrupt!'
    encoded=json.dumps(document['body'],sort_keys=True,separators=(',',':'),ensure_ascii=True).encode()
    document['sha256']=hashlib.sha256(encoded).hexdigest();store.path.write_text(json.dumps(document))
    with pytest.raises(NativeEditJournalRefused,match='JOURNAL_CORRUPT'):NativeEditJournal(store.path,policy=policy,task_id='task',run_id='run')

def test_mark_restored_never_accepts_unchanged_afterbytes_as_success(tmp_path):
    from zonghe_runtime.runtime.native_edit_journal import NativeEditJournalRefused
    store,work,_=journal(tmp_path);(work/'a').write_bytes(b'before')
    store.capture_before(work,['a'],'apply_patch');(work/'a').write_bytes(b'after');store.mark_applied(work,['a'])
    with pytest.raises(NativeEditJournalRefused,match='RESTORE_BYTES_NOT_CONFIRMED'):store.mark_restored('a')
    assert store.change_view()['items'][0]['state']=='APPLIED'

def test_stale_journal_instance_cannot_overwrite_newer_durable_capture(tmp_path):
    from zonghe_runtime.runtime.native_edit_journal import NativeEditJournal,NativeEditJournalRefused
    first,work,policy=journal(tmp_path);(work/'a').write_bytes(b'a');(work/'b').write_bytes(b'b')
    first.capture_before(work,['a'],'apply_patch')
    stale=NativeEditJournal(first.path,policy=policy,task_id='task',run_id='run')
    first.capture_before(work,['b'],'apply_patch')
    with pytest.raises(NativeEditJournalRefused,match='JOURNAL_STORAGE_CHANGED'):stale.capture_before(work,['a'],'apply_patch')
    current=NativeEditJournal(first.path,policy=policy,task_id='task',run_id='run')
    assert {item['path'] for item in current.change_view()['items']}=={'a','b'}

def test_pending_recreate_after_confirmed_delete_survives_restart_as_unknown(tmp_path):
    from zonghe_runtime.runtime.native_edit_journal import NativeEditJournal
    store,work,policy=journal(tmp_path);(work/'a').write_bytes(b'original')
    store.capture_before(work,['a'],'delete_path');(work/'a').unlink();store.mark_applied(work,['a'])
    store.capture_before(work,['a'],'apply_patch')
    reopened=NativeEditJournal(store.path,policy=policy,task_id='task',run_id='run')
    assert reopened.change_view()['items'][0]['state']=='UNKNOWN'
    assert reopened.preimages_unchanged(work,['a'])
    assert reopened.rollback_preview()['state']=='UNKNOWN'

def test_policy_tightened_file_limit_disables_large_restore_preimage(tmp_path):
    from zonghe_runtime.runtime.native_edit_journal import NativeEditJournalRefused
    store,work,_=journal(tmp_path);(work/'a').write_bytes(b'large original preimage')
    store.capture_before(work,['a'],'apply_patch');(work/'a').write_bytes(b'x');store.mark_applied(work,['a'])
    old=store.rollback_preview()
    store.policy=lambda:NativePathPolicy(work,read_scopes=('.',),write_scopes=('.',),max_file_bytes=4)
    assert store.rollback_preview()['state']=='UNKNOWN'
    with pytest.raises(NativeEditJournalRefused):store.rollback_operations(old['planId'],old['digest'])
