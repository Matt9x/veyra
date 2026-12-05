import pytest

from zonghe_runtime.desktop.contracts import READ_METHODS, RequestError, validate_request


def request(method, payload):
    return dict(requestId="inspector", method=method, payload=payload)


@pytest.mark.parametrize("method,payload", [
    ("workbench.files", {}), ("workbench.changes", {}), ("workbench.rollbackPreview", {}),
    ("workbench.readFile", {"path": "目录/文件.txt"}),
    ("workbench.rollback", {"planId": "restore-example", "digest": "a" * 64}),
])
def test_named_workbench_methods_have_closed_payloads(method, payload):
    assert validate_request(request(method, payload)).method == method
    with pytest.raises(RequestError):
        validate_request(request(method, {**payload, "authority": "ALLOW"}))


@pytest.mark.parametrize("payload", [
    {"path": "a" * 2049}, {"path": "a\x00b"}, {"path": "\ud800"},
    {"planId": "a" * 129, "digest": "a" * 64},
    {"planId": "restore", "digest": "g" * 64},
    {"planId": "restore", "digest": "a" * 63},
])
def test_workbench_paths_and_plan_identity_are_bounded(payload):
    method = "workbench.readFile" if "path" in payload else "workbench.rollback"
    with pytest.raises(RequestError):
        validate_request(request(method, payload))


def test_read_and_rollback_commands_keep_durable_ack_receipts():
    assert {"workbench.files", "workbench.changes", "workbench.rollbackPreview"} <= READ_METHODS
    assert "workbench.readFile" not in READ_METHODS
    assert "workbench.rollback" not in READ_METHODS
