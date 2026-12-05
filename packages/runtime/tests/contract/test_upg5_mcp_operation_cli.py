"""Slice 1 CLI RED — `zonghe mcp` reaches the same finite Host surface as the desktop.

The CLI is a consumer of the SAME service, not a second executor: `command_request` must
produce exactly the `workbench.mcpOperation` request the desktop contract accepts, and the
CLI must not be able to express anything the contract refuses. In particular:

  * `--ref` is only accepted for `respond` and `cancel`, because those are the only two
    operations that take one;
  * an unknown operation is an argument error (`CONTRACT_UNSUPPORTED`), not a request that
    reaches the service and fails there;
  * no flag exists for a URL, header, body, environment or argument vector -- the CLI has no
    way to name wire material even if it wanted to.

This is a projection test. It proves the CLI speaks the reviewed contract; it does not prove
the Host performed the operation.
"""
import pytest

from zonghe_runtime.desktop.contracts import validate_request
from zonghe_runtime.runtime.native_cli import NativeArgumentsError, command_request, parser


def request_for(*argv):
    return command_request(parser().parse_args(["--request-id", "stable", *argv]))


@pytest.mark.parametrize("operation", ["get_events", "delete_session", "enable", "disable"])
def test_a_plain_operation_reaches_the_shared_desktop_contract(operation):
    request = request_for("mcp", "--task", "task-1", "--extension", "ext-1", "--resource", "server-1", operation)
    assert request == {
        "requestId": "stable",
        "method": "workbench.mcpOperation",
        "payload": {"taskId": "task-1", "extensionId": "ext-1", "resourceId": "server-1", "operation": operation},
    }
    assert validate_request(request).payload["operation"] == operation


def test_respond_carries_only_the_core_server_request_ref():
    request = request_for("mcp", "--task", "task-1", "--extension", "ext-1", "--resource", "server-1",
                          "respond", "--ref", "core-request-1")
    assert request["payload"] == {"taskId": "task-1", "extensionId": "ext-1", "resourceId": "server-1",
                                  "operation": "respond", "serverRequestRef": "core-request-1"}
    assert validate_request(request).payload["serverRequestRef"] == "core-request-1"


def test_cancel_carries_only_the_core_exchange_ref():
    request = request_for("mcp", "--task", "task-1", "--extension", "ext-1", "--resource", "server-1",
                          "cancel", "--ref", "core-exchange-1")
    assert request["payload"] == {"taskId": "task-1", "extensionId": "ext-1", "resourceId": "server-1",
                                  "operation": "cancel", "exchangeRef": "core-exchange-1"}
    assert validate_request(request).payload["exchangeRef"] == "core-exchange-1"


@pytest.mark.parametrize("operation", ["get_events", "delete_session", "enable", "disable"])
def test_a_ref_is_refused_by_the_parser_on_an_operation_that_takes_none(operation):
    with pytest.raises(NativeArgumentsError):
        request_for("mcp", "--task", "task-1", "--extension", "ext-1", "--resource", "server-1", operation, "--ref", "core-ref-1")


@pytest.mark.parametrize("operation", ["startup", "tools_list", "ping", "invoke", "call", "exec", "list"])
def test_an_operation_outside_the_frozen_set_is_an_argument_error(operation):
    with pytest.raises(NativeArgumentsError):
        request_for("mcp", "--task", "task-1", "--extension", "ext-1", "--resource", "server-1", operation)


@pytest.mark.parametrize("operation", ["respond", "cancel"])
def test_a_ref_requiring_operation_without_a_ref_is_an_argument_error(operation):
    with pytest.raises(NativeArgumentsError):
        request_for("mcp", "--task", "task-1", "--extension", "ext-1", "--resource", "server-1", operation)


def test_the_identity_flags_are_required():
    with pytest.raises(NativeArgumentsError):
        request_for("mcp", "--extension", "ext-1", "--resource", "server-1", "get_events")
    with pytest.raises(NativeArgumentsError):
        request_for("mcp", "--task", "task-1", "--resource", "server-1", "get_events")
    with pytest.raises(NativeArgumentsError):
        request_for("mcp", "--task", "task-1", "--extension", "ext-1", "get_events")


def test_no_cli_flag_can_name_wire_or_authority_material():
    """The parser has no such option, so no argv can express one -- the refusal is structural."""
    import inspect

    import zonghe_runtime.runtime.native_cli as module
    source = inspect.getsource(module)
    for forbidden in ("--url", "--endpoint", "--header", "--body", "--env", "--argv", "--method",
                      "--params", "--session-id", "--permission", "--capability", "--result", "--error"):
        assert forbidden not in source, f"the CLI exposes a forbidden option {forbidden}"
