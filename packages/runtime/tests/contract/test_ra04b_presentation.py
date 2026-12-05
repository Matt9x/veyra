"""RA04-B strict semantic controls. These synthetic controls are not human UAT."""
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import hashlib
import json
from types import SimpleNamespace

import pytest

from zonghe_runtime.desktop import contracts
from zonghe_runtime.desktop.facade import IntegratedDesktopFacade
from test_ra03_review_alignment import fixture


def capture_value(*, selector=True):
    sample = fixture()
    identity = sample['identity']
    review = sample['reviews'][0]
    review['expires_at'] = (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat()
    model = 'Full model response: 完整回复\n'
    body = "print('complete file')\n"
    sha = lambda text: hashlib.sha256(text.encode('utf-8')).hexdigest()
    review['artifacts'][0].update(sha256=sha(model), size_bytes=len(model.encode('utf-8')))
    criterion = dict(criterion_id='human', description='Full original human criterion',
                     evidence_method='human_review', evidence_paths=['hello.py'] if selector else [])
    documents = [dict(kind='REGISTERED_ARTIFACT', artifactId='artifact', sourceRef='body-model',
                      sha256=sha(model), sizeBytes=len(model.encode('utf-8')), complete=True, content=model)]
    files, captures = [], []
    if selector:
        ns = 1792865000123456789
        documents.append(dict(kind='WORKSPACE_FILE', path='hello.py', sourceRef='body-file',
                              sha256=sha(body), sizeBytes=len(body.encode('utf-8')), complete=True, content=body))
        files.append(dict(path='hello.py', sha256=sha(body), sizeBytes=len(body.encode('utf-8')),
                          fileIdentity=dict(device='1', fileId='2', mtimeNs=ns, mtimeNsDecimal=str(ns), size=len(body.encode('utf-8'))),
                          documentSourceRef='body-file', manifestSourceRef='review-source-capture'))
        manifest = dict(binding={wire: identity[key] for key, wire in contracts._ra03_BINDING.items()},
                        files={'hello.py': dict(path='hello.py', exists=True, sha256=sha(body), size_bytes=len(body.encode('utf-8')),
                                                file_id=['1', '2'], mtime_ns=ns)},
                        selectors={'hello.py': dict(selector='hello.py', rule='core-matches-v1', complete=True, exists=True,
                                                   directories=[], members=['hello.py'])})
        canonical = json.dumps(manifest, ensure_ascii=False, sort_keys=True, separators=(',', ':'))
        review['workspace_snapshot_digest'] = hashlib.sha256(canonical.encode()).hexdigest()
        captures.append(dict(manifest=manifest, manifestCanonicalJson=canonical,
                             expectedWorkspaceDigest=review['workspace_snapshot_digest'], invocationId='capture-invocation'))
    return dict(state='VERIFIED', reviewId='review', documentBatchId='document-batch', identity=identity,
                review=review, criterion=criterion, declaredWorkspaceSelectors=criterion['evidence_paths'],
                registeredBodiesStatus='VERIFIED', fileBindingStatus='VERIFIED' if selector else 'NOT_DECLARED',
                files=files, documents=documents, captures=captures, captureSourceRef='review-source-capture')


def present(tmp_path, capture=None):
    return contracts.make_review_presentation(capture or capture_value(), session_id='task', projection_id='projection',
        workspace_path=str(tmp_path), source_refs=dict(authoritySourceRef='review-source-authority',
        reviewSourceRef='review-source-list', captureSourceRef='review-source-capture'))


def test_complete_literal_and_model_are_distinct_objects(tmp_path):
    p = present(tmp_path)
    assert p['objectKind'] == 'MODEL_RESPONSE_WITH_FILES'
    assert p['documents'][0]['sha256'] != p['documents'][1]['sha256']
    assert p['files'][0]['fileIdentity']['mtimeNsDecimal'] == '1792865000123456789'
    assert 'mtimeNs' not in p['files'][0]['fileIdentity']
    assert p['files'][0]['displayPath'] == str(tmp_path / 'hello.py')
    assert contracts.validate_review_display(p, deepcopy(p)) is None


def test_empty_selector_never_borrows_neighbor_file(tmp_path):
    c = capture_value(selector=False)
    p = present(tmp_path, c)
    assert p['objectKind'] == 'MODEL_RESPONSE' and p['files'] == []
    c['files'] = capture_value()['files']
    with pytest.raises(contracts.RequestError): present(tmp_path, c)


@pytest.mark.parametrize('change', ['criterion', 'selector', 'artifact', 'content', 'truncated', 'batch', 'stale_digest',
                                  'nanoseconds', 'nanoseconds_number', 'missing', 'extra', 'bool_int', 'identity', 'source', 'complete'])
def test_actual_display_changes_are_rejected(tmp_path, change):
    p = present(tmp_path)
    shown = deepcopy(p)
    if change == 'criterion': shown['criterionDescription'] += ' changed'
    elif change == 'selector': shown['declaredWorkspaceSelectors'] = []
    elif change == 'artifact': shown['artifacts'] = []
    elif change in {'content', 'truncated', 'stale_digest'}:
        doc = shown['documents'][1]
        doc['content'] = 'replacement' if change != 'truncated' else doc['content'][:3]
        if change != 'stale_digest':
            doc['sha256'] = hashlib.sha256(doc['content'].encode()).hexdigest()
            doc['sizeBytes'] = len(doc['content'].encode())
    elif change == 'batch': shown['documentBatchId'] = 'other-batch'
    elif change == 'nanoseconds': shown['files'][0]['fileIdentity']['mtimeNsDecimal'] = str(int(float('1792865000123456789')))
    elif change == 'nanoseconds_number': shown['files'][0]['fileIdentity']['mtimeNsDecimal'] = 1792865000123456789
    elif change == 'missing': del shown['documents'][0]['content']
    elif change == 'extra': shown['documents'][0]['hiddenPage'] = 'extra'
    elif change == 'bool_int': shown['schemaVersion'] = True
    elif change == 'identity': shown['identity']['ownerEpoch'] += 1
    elif change == 'source': shown['documents'][0]['sourceRef'] = 'foreign-source'
    elif change == 'complete': shown['documents'][0]['complete'] = False
    with pytest.raises(contracts.RequestError, match='REVIEW_DISPLAY_MISMATCH'):
        contracts.validate_review_display(p, shown)


@pytest.mark.parametrize('change', ['pending', 'capture_incomplete', 'body_incomplete', 'bad_sha', 'wrong_ids', 'wrong_ns',
                                  'manifest', 'missing_artifact_body', 'unlinked_file', 'expired', 'superseded', 'cross_identity'])
def test_incomplete_or_untrusted_capture_cannot_issue(tmp_path, change):
    c = capture_value()
    if change == 'pending': c['state'] = 'QUEUED'
    elif change == 'capture_incomplete': c['fileBindingStatus'] = 'UNAVAILABLE'
    elif change == 'body_incomplete': c['documents'][1]['complete'] = False
    elif change == 'bad_sha': c['documents'][0]['sha256'] = '0' * 64
    elif change == 'wrong_ids': c['review']['artifact_ids'] = ['unknown']
    elif change == 'wrong_ns': c['files'][0]['fileIdentity']['mtimeNsDecimal'] = str(int(float('1792865000123456789')))
    elif change == 'manifest': c['captures'][0]['manifest']['files']['hello.py']['mtime_ns'] += 1
    elif change == 'missing_artifact_body': c['documents'].pop(0)
    elif change == 'unlinked_file': c['files'][0]['documentSourceRef'] = 'other-source'
    elif change == 'expired': c['review']['expires_at'] = '2000-01-01T00:00:00Z'
    elif change == 'superseded': c['review']['state'] = 'REVIEW_SUPERSEDED'
    elif change == 'cross_identity': c['identity']['ownerEpoch'] += 1
    with pytest.raises(contracts.RequestError): present(tmp_path, c)


def test_fresh_capture_compares_semantics_without_random_source_equivalence(tmp_path):
    p = present(tmp_path)
    fresh = capture_value()
    fresh['review']['expires_at'] = p['expiresAt']
    fresh['documentBatchId'] = 'new-batch'
    fresh['captureSourceRef'] = 'new-capture-source'
    for d in fresh['documents']: d['sourceRef'] += '-new'
    fresh['files'][0]['documentSourceRef'] += '-new'
    fresh['files'][0]['manifestSourceRef'] = 'new-capture-source'
    fresh['captures'][0]['invocationId'] = 'new-read-invocation'
    assert contracts.validate_review_recapture(p, fresh) is None
    fresh['documents'][0]['content'] += 'changed'
    with pytest.raises(contracts.RequestError): contracts.validate_review_recapture(p, fresh)


def test_facade_corrupted_display_never_invokes_core(tmp_path):
    p = present(tmp_path)
    displayed = deepcopy(p)
    displayed['documents'][0]['content'] = 'changed renderer text'
    calls = []
    facade = object.__new__(IntegratedDesktopFacade)
    facade._session = SimpleNamespace(core=SimpleNamespace(host_decide_human_review=lambda **kw: calls.append(kw)),
                                     _require_owner_thread=lambda: None)
    facade.native_capture_review = lambda *args: pytest.fail('display must fail before new capture')
    with pytest.raises(Exception):
        facade.native_decide_review(request_id='decision', presentation=p, display_binding=displayed)
    assert calls == []


def test_present_and_decide_schema_are_bounded(tmp_path):
    p = present(tmp_path)
    def request(payload):
        return contracts.validate_request(dict(requestId='r', method='workbench.decideReview', payload=payload))
    assert contracts.validate_request(dict(requestId='p', method='workbench.presentReview',
        payload=dict(sessionId='task', reviewId='review'))).method == 'workbench.presentReview'
    assert request(dict(reviewRef='review-ref-1', decision='accept', objectKind=p['objectKind'], displayBinding=p))
    assert request(dict(reviewRef='review-ref-1', decision='reject', objectKind=p['objectKind']))
    with pytest.raises(contracts.RequestError): request(dict(reviewRef='review-ref-1', decision='accept', objectKind=p['objectKind']))
    with pytest.raises(contracts.RequestError): request(dict(reviewRef='review-ref-1', decision='accept', objectKind=p['objectKind'], displayBinding=p, authority='injected'))


@pytest.mark.parametrize('field,value', [('executionStatus', []), ('sourceKind', []), ('producerKind', {}), ('stream', []),
                                        ('artifactId', []), ('captureComplete', 1)])
def test_malformed_nested_binding_is_typed_refusal(tmp_path, field, value):
    p = present(tmp_path)
    p['artifacts'][0][field] = value
    with pytest.raises(contracts.RequestError):
        contracts.validate_request(dict(requestId='r', method='workbench.decideReview',
            payload=dict(reviewRef='review-ref-1', decision='accept', objectKind='MODEL_RESPONSE_WITH_FILES', displayBinding=p)))


def test_facade_valid_capture_then_submit_order_and_original_receipt(tmp_path):
    c = capture_value()
    p = present(tmp_path, c)
    calls = []
    receipt = object()
    facade = object.__new__(IntegratedDesktopFacade)
    def decide(**kwargs):
        calls.append(('decide', kwargs))
        return receipt
    facade._session = SimpleNamespace(core=SimpleNamespace(host_decide_human_review=decide),
                                     _require_owner_thread=lambda: calls.append('owner'))
    def recapture(request_id, review_id):
        calls.append(('capture', request_id, review_id))
        return deepcopy(c), {}
    facade.native_capture_review = recapture
    assert facade.native_decide_review(request_id='click', presentation=p, display_binding=deepcopy(p),
        on_submit=lambda: calls.append('submit')) is receipt
    assert calls[0] == 'owner' and calls[1][0] == 'capture'
    assert calls[2] == 'submit' and calls[3] == ('decide', dict(idempotency_key='click', review_id='review', decision='accept'))


def test_facade_changed_current_capture_never_marks_submission(tmp_path):
    c = capture_value()
    p = present(tmp_path, c)
    c['documents'][1]['content'] = 'external modification'
    calls = []
    facade = object.__new__(IntegratedDesktopFacade)
    facade._session = SimpleNamespace(core=SimpleNamespace(host_decide_human_review=lambda **kw: calls.append('decide')),
                                     _require_owner_thread=lambda: None)
    facade.native_capture_review = lambda *args: (c, {})
    with pytest.raises(Exception, match='REVIEW_PRESENTATION_STALE'):
        facade.native_decide_review(request_id='click', presentation=p, display_binding=p, on_submit=lambda: calls.append('submit'))
    assert calls == []


@pytest.mark.parametrize('refused', [False, True])
def test_facade_preserves_recapture_before_validation_without_callback_authority(tmp_path, refused):
    c = capture_value()
    p = present(tmp_path, c)
    sample = {'verified': True, 'source': 'independent-owner-sample'}
    if refused:
        c['state'] = 'REFUSED'
        c['reasonCode'] = 'READ_SCOPE'
    calls = []
    facade = object.__new__(IntegratedDesktopFacade)
    facade._session = SimpleNamespace(core=SimpleNamespace(host_decide_human_review=lambda **kw: calls.append('decide')),
                                     _require_owner_thread=lambda: None)
    facade.native_capture_review = lambda *args: (c, sample)
    def preserve(captured, sampled):
        calls.append(('source', deepcopy(captured), deepcopy(sampled)))
        # A source-cache callback receives a detached copy and cannot repair or
        # corrupt the live validation input.
        captured['state'] = 'VERIFIED' if refused else 'REFUSED'
        sampled['verified'] = False
    action = lambda: facade.native_decide_review(request_id='click', presentation=p, display_binding=p,
        on_capture=preserve, on_submit=lambda: calls.append('submit'))
    if refused:
        with pytest.raises(Exception, match='REVIEW_PRESENTATION_STALE'): action()
        assert len(calls) == 1
    else:
        action()
        assert calls[1:] == ['submit', 'decide']
    assert calls[0][0] == 'source' and calls[0][1] == c and calls[0][2] == sample
    assert sample['verified'] is True
