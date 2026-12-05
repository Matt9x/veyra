"""Slice 1 RED — the finite `workbench.mcpOperation` public contract.

The six operations the frozen HTTP Host contract names are the ONLY things a renderer or CLI
may ask for, and every one of them is a HOST operation over an already-reviewed resource:
`get_events`, `delete_session`, `respond`, `cancel`, `enable`, `disable`. `respond` carries
exactly one extra field (`serverRequestRef`) and `cancel` exactly one (`exchangeRef`); the
rest carry none. A tool call is NOT here -- that stays a reviewed tool action through the
existing dispatch path, so this surface cannot become a second, unclassified executor.

What is deliberately refused, because the whole point of a finite surface is that it stays
finite:

  * an operation outside the closed set;
  * any extra field on any operation, including on `respond`/`cancel`;
  * a `serverRequestRef`/`exchangeRef` on an operation that has no use for one;
  * anything that looks like a wire field -- `url`, `endpoint`, `headers`, `body`, `argv`,
    `env`, `method`, `params`, `session_id`, `result`, `error`, `permission`;
  * an empty or non-string opaque field.

The Core-derived answer never comes from here either: `respond` names a Core server-request
ref, and Core derives the reply from its own record. A renderer that supplied the result
would be answering its own homework.
"""
import pytest

from zonghe_runtime.desktop.contracts import RequestError, validate_request

BASE = {"taskId": "task-1", "extensionId": "ext-1", "resourceId": "server-1"}

OPERATIONS = ("get_events", "delete_session", "respond", "cancel", "enable", "disable")


def request_for(operation, **extra):
    payload = dict(BASE, operation=operation, **extra)
    return {"requestId": "mcp-op-1", "method": "workbench.mcpOperation", "payload": payload}


@pytest.mark.parametrize("operation", OPERATIONS)
def test_every_finite_operation_is_accepted_by_the_real_desktop_contract(operation):
    extra = {"respond": {"serverRequestRef": "core-request-1"}, "cancel": {"exchangeRef": "core-exchange-1"}}.get(operation, {})
    request = validate_request(request_for(operation, **extra))
    assert request.method == "workbench.mcpOperation"
    assert request.payload["operation"] == operation


def test_the_acknowledgement_shape_carries_no_authority():
    """An ACK is `accepted/state=QUEUED` plus the request and task identity -- never a result."""
    request = validate_request(request_for("get_events"))
    assert set(request.payload) == {"taskId", "extensionId", "resourceId", "operation"}


@pytest.mark.parametrize("operation", ["startup", "tools_list", "ping", "list_tools", "invoke", "call_tool", "exec"])
def test_an_operation_outside_the_closed_set_is_refused(operation):
    with pytest.raises(RequestError):
        validate_request(request_for(operation))


@pytest.mark.parametrize("field", ["serverRequestRef", "exchangeRef"])
def test_a_ref_is_refused_on_an_operation_that_has_no_use_for_one(field):
    with pytest.raises(RequestError):
        validate_request(request_for("get_events", **{field: "core-ref-1"}))


@pytest.mark.parametrize("field", ["sessionId", "session_id", "url", "endpoint", "headers", "header", "body",
                                   "argv", "env", "method", "params", "result", "error", "permission",
                                   "capability", "requestId", "toolId", "tool_id", "arguments", "args"])
def test_no_extra_field_is_accepted_on_any_operation(field):
    for operation in OPERATIONS:
        extra = {"respond": {"serverRequestRef": "core-request-1"}, "cancel": {"exchangeRef": "core-exchange-1"}}.get(operation, {})
        with pytest.raises(RequestError):
            validate_request(request_for(operation, **dict(extra, **{field: "value"})))


@pytest.mark.parametrize("field", ["serverRequestRef", "exchangeRef"])
@pytest.mark.parametrize("value", ["", "   ", None, 5, True, [], {}])
def test_a_ref_must_be_a_non_empty_bounded_string(field, value):
    with pytest.raises(RequestError):
        validate_request(request_for("respond" if field == "serverRequestRef" else "cancel", **{field: value}))


@pytest.mark.parametrize("field", ["taskId", "extensionId", "resourceId"])
@pytest.mark.parametrize("value", ["", "   ", None, 7])
def test_the_identity_fields_must_be_non_empty_strings(field, value):
    with pytest.raises(RequestError):
        validate_request(request_for("get_events", **{field: value}))


def test_a_missing_identity_field_is_refused():
    payload = {"taskId": "task-1", "extensionId": "ext-1", "operation": "get_events"}
    with pytest.raises(RequestError):
        validate_request({"requestId": "mcp-op-1", "method": "workbench.mcpOperation", "payload": payload})


def test_a_renderer_cannot_supply_the_server_answer_itself():
    """`respond` names the Core ref; the result/error body is never a caller field."""
    with pytest.raises(RequestError):
        validate_request(request_for("respond", serverRequestRef="core-request-1",
                                     result={"content": [{"type": "text", "text": "self-answered"}]}))
