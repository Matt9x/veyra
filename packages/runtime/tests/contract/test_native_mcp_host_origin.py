"""Slice 0 RED — the Host contract's own origin grammar, mirrored from Core exactly.

`HostMcpContract` calls `_validate_request_origin` in its `model_validator`, and that name does
not exist in the module. Every `HostMcpContract(...)` construction therefore raises `NameError`
instead of validating — which silently disabled the whole typed MCP contract surface (30 existing
tests currently fail on it) and, worse, means the origin rules Core froze in
`veritas/native_mcp.py:318-341` are not enforced anywhere on the Runtime side.

The rules mirrored here are Core's, byte for byte in behaviour:

  * stdio refuses any origin AND any endpoint policy;
  * a numeric-loopback fixture refuses a caller-supplied origin override (Core derives its own);
  * `reviewed_https` requires an exact canonical `https://host[:port]` origin — no userinfo, path,
    query, fragment, control characters, percent-encoding, non-canonical port or non-canonical
    host form. It is not a network grant; it is a shape check on a reviewed value.

The point of asserting these here is that a Runtime-side mirror which is *not* identical to Core's
is a second policy, and the second policy is the one a hostile value meets.
"""
from pathlib import Path

import pytest

from zonghe_runtime.runtime.real_core_client_v05 import HostMcpContract

BASE = dict(
    extension_id='ext', resource_id='server', startup_action='start', startup_descriptor={},
    package_root='/tmp/package', manifest_path='manifest.json', package_digest='sha256:' + 'a' * 64,
    package_files=[dict(resource_id='server', kind='mcp_stdio_server', path='fixture.py', sha256='b' * 64)],
)


def http_contract(**overrides):
    values = dict(BASE, transport='streamable_http', endpoint='https://mcp.example.invalid/mcp',
                  endpoint_policy='reviewed_https')
    values.update(overrides)
    return HostMcpContract(**values)


def test_constructing_the_host_contract_does_not_raise_a_name_error(tmp_path):
    """The current RED: the model validator names a function that does not exist."""
    contract = http_contract(package_root=str(tmp_path))
    assert contract.transport == 'streamable_http'


def test_a_numeric_loopback_fixture_contract_can_be_constructed(tmp_path):
    contract = HostMcpContract(**dict(BASE, package_root=str(tmp_path), transport='streamable_http',
        endpoint='http://127.0.0.1:9/mcp', endpoint_policy='numeric_loopback_fixture'))
    assert contract.request_origin is None


def test_stdio_refuses_any_origin_or_endpoint_policy(tmp_path):
    values = dict(BASE, package_root=str(tmp_path), transport='stdio', executable='reviewed',
        executable_sha256='c' * 64, argv=['reviewed'], cwd=str(tmp_path))
    with pytest.raises(ValueError):
        HostMcpContract(**dict(values, endpoint_policy='reviewed_https', request_origin='https://mcp.example.invalid'))
    with pytest.raises(ValueError):
        HostMcpContract(**dict(values, endpoint_policy='numeric_loopback_fixture'))


def test_a_fixture_cannot_override_the_core_derived_origin(tmp_path):
    with pytest.raises(ValueError):
        http_contract(package_root=str(tmp_path), endpoint='http://127.0.0.1:9/mcp',
            endpoint_policy='numeric_loopback_fixture', request_origin='https://attacker.invalid')


@pytest.mark.parametrize('origin', [
    'https://mcp.example.invalid',          # canonical host
    'https://mcp.example.invalid:8443',     # canonical host with a non-default port
    'https://93.184.216.34',                # canonical IPv4 literal
    'https://[2001:db8::1]',                # canonical IPv6 literal
])
def test_canonical_reviewed_origins_are_accepted(tmp_path, origin):
    assert http_contract(package_root=str(tmp_path), request_origin=origin).request_origin == origin


@pytest.mark.parametrize('origin', [
    'http://mcp.example.invalid',                 # wrong scheme
    'https://mcp.example.invalid/',               # trailing path
    'https://mcp.example.invalid/mcp',            # path
    'https://mcp.example.invalid?tenant=1',       # query
    'https://mcp.example.invalid#frag',           # fragment
    'https://user@mcp.example.invalid',           # userinfo
    'https://fixture:invalid@mcp.example.invalid',        # userinfo with a password
    'https://mcp.example.invalid:443',            # non-canonical default port
    'https://mcp.example.invalid:0',              # invalid port
    'https://mcp.example.invalid:70000',          # out-of-range port
    'https://mcp.example.invalid:8443/',          # port plus path
    'https://MCP.EXAMPLE.INVALID',                # non-canonical host case
    'https://mcp..invalid',                       # empty label
    'https://-mcp.example.invalid',               # leading hyphen label
    'https://mcp-.example.invalid',               # trailing hyphen label
    'https://mcp.example.invalid:8443:9000',      # malformed authority
    'https://mcp%2einvalid',                      # percent-encoded host
    'https://mcp.example.invalid\n',              # control character
    'HTTPS://MCP.EXAMPLE.INVALID',                # non-canonical scheme case
])
def test_non_canonical_or_refused_origins_are_rejected(tmp_path, origin):
    with pytest.raises(ValueError):
        http_contract(package_root=str(tmp_path), request_origin=origin)


def test_an_empty_origin_is_refused_rather_than_treated_as_absent(tmp_path):
    with pytest.raises(ValueError):
        http_contract(package_root=str(tmp_path), request_origin='')


def test_an_origin_is_refused_without_the_reviewed_https_policy(tmp_path):
    """An origin only means something under `reviewed_https`; under any other policy it is noise."""
    with pytest.raises(ValueError):
        http_contract(package_root=str(tmp_path), endpoint='https://mcp.example.invalid/mcp',
            endpoint_policy=None, request_origin='https://mcp.example.invalid')


def test_reviewed_https_without_an_origin_stays_allowed(tmp_path):
    """`request_origin` is optional: a reviewed HTTPS endpoint without a client origin is legal."""
    assert http_contract(package_root=str(tmp_path), request_origin=None).endpoint_policy == 'reviewed_https'
