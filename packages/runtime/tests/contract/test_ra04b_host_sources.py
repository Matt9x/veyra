"""Independent Host source joins and issuance withdrawal, synthetic no-Core controls."""
from copy import deepcopy
import time
from types import SimpleNamespace
import pytest
from test_ra03_backend_provenance import backend_value
from test_ra04b_presentation import capture_value
from zonghe_runtime.desktop.contracts import DesktopRequest, make_review_presentation


def issuance(tmp_path):
    backend = backend_value(tmp_path)
    backend._review_presentations = {}
    backend._file_action_waiters = {'issue': object()}
    backend._review_capture_deadlines = {'issue': time.monotonic()+20}
    capture = capture_value()
    capture['captureSourceRef'] = backend._review_source_locked('OWNER_REVIEW_CAPTURE', capture)
    sample = dict(authoritySourceRef=backend._review_source_locked('OWNER_AUTHORITY_SAMPLE', {}),
                  reviewSourceRef=backend._review_source_locked('CORE_LIST_HUMAN_REVIEWS', [capture['review']]))
    for file in capture['files']: file['manifestSourceRef'] = capture['captureSourceRef']
    presentation = make_review_presentation(capture, session_id='task', projection_id='projection',
        workspace_path=str(tmp_path), source_refs=dict(sample, captureSourceRef=capture['captureSourceRef']))
    row = deepcopy(presentation)
    for artifact in row['artifacts']: artifact.pop('kind')
    row.update(canReject=True, actionReasonCodes=[], canAcceptModelResponse=False, canAcceptFileVersion=False)
    record = dict(task_id='task', payload=dict(workspacePath=str(tmp_path)))
    req = DesktopRequest('issue','workbench.presentReview',dict(sessionId='task',reviewId='review'))
    return backend, req, record, row, capture, sample


@pytest.mark.parametrize('field', ['criterionDescription', 'workspaceSnapshotDigest', 'identity', 'declaredWorkspaceSelectors'])
def test_issuance_requires_independent_sample_join(tmp_path, field):
    backend, req, record, row, capture, sample = issuance(tmp_path)
    if field == 'identity': row[field]['ownerEpoch'] += 1
    elif field == 'declaredWorkspaceSelectors': row[field] = []
    else: row[field] += '-different'
    backend._issue_review_presentation_locked(req, record, row, capture, sample)
    assert capture['presentation'] is None
    assert not backend._review_presentations


def test_late_capture_cannot_issue_a_click_target(tmp_path):
    backend, req, record, row, capture, sample = issuance(tmp_path)
    backend._review_capture_deadlines['issue'] = time.monotonic()-1
    backend._issue_review_presentation_locked(req, record, row, capture, sample)
    assert capture['presentation'] is None
    assert not backend._review_presentations


def test_unavailable_presentation_response_keeps_top_level_documents_metadata_only(tmp_path):
    backend, req, record, row, capture, sample = issuance(tmp_path)
    row['canReject'] = False
    backend._issue_review_presentation_locked(req, record, row, capture, sample)
    assert capture['presentation'] is None
    assert all('content' not in document for document in capture['documents'])
