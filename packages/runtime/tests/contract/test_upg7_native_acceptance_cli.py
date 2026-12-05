import pytest

from zonghe_runtime.desktop.contracts import validate_request
from zonghe_runtime.runtime.native_cli import parser, command_request


@pytest.mark.parametrize("argv,method,payload", [
    (["verify"], "workbench.verify", {}),
    (["confirm-draft", "draft-1", "sha256:" + "a" * 64, "accept"], "workbench.confirmDraft", dict(draftId="draft-1", digest="sha256:" + "a" * 64, decision="accept")),
    # The CLI can echo the displayed version too; the frame layer accepts it and the
    # Host requires it for ACCEPT.
    (["confirm-draft", "draft-1", "sha256:" + "a" * 64, "accept", "--display-binding", "sha256:" + "b" * 64],
     "workbench.confirmDraft",
     dict(draftId="draft-1", digest="sha256:" + "a" * 64, decision="accept", displayBinding="sha256:" + "b" * 64)),
    (["review", "review-1", "reject"], "workbench.reviewOutput", dict(reviewId="review-1", decision="reject")),
])
def test_acceptance_cli_uses_same_closed_desktop_commands(argv, method, payload):
    request = command_request(parser().parse_args(["--request-id", "stable", *argv]))
    assert request == dict(requestId="stable", method=method, payload=payload)
    assert validate_request(request).method == method


def test_cli_rejects_a_malformed_display_binding_at_the_frame():
    from zonghe_runtime.desktop.contracts import RequestError

    request = command_request(parser().parse_args(
        ["--request-id", "stable", "confirm-draft", "d", "sha256:" + "a" * 64, "accept",
         "--display-binding", "sha256:zz"]))
    with pytest.raises(RequestError) as refused:
        validate_request(request)
    assert refused.value.code == "DRAFT_DISPLAY_BINDING_INVALID"

