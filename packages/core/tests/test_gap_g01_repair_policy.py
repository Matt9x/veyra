"""The Host's public-repair declaration grants no generic artifact access."""
import copy
import hashlib
import importlib
import importlib.util
import json

import pytest
from pydantic import ValidationError

def _contract():
    name = "veritas.native_repair_policy"
    assert importlib.util.find_spec(name) is not None, "Required Host repair-policy contract is missing"
    return importlib.import_module(name)


def validate_policy(raw):
    return _contract().NativeRepairPolicy.model_validate(raw)


def repair_policy_digest(policy):
    return _contract().repair_policy_digest(policy)


def policy_data():
    return {
        "version": 1,
        "mode": "model_coding_nonphase",
        "diagnostics": {
            "version": 1,
            "purpose": "public_repair_v1",
            "allowed_checks": [{
                "check_id": "synthetic-public-check",
                "check_contract_sha256": "a" * 64,
                "checker_resources": [{"path": "checks/test_public.py", "sha256": "b" * 64}],
            }],
            "max_page_bytes": 1024,
            "max_pages_per_evidence": 8,
            "max_bytes_per_evidence": 8192,
            "max_bytes_per_run": 32768,
        },
    }


def test_none_has_no_policy_identity_and_does_not_enable_repair():
    assert repair_policy_digest(None) is None


def test_digest_covers_exact_declaration_with_canonical_key_order():
    raw = policy_data()
    parsed = validate_policy(raw)
    expected = hashlib.sha256(json.dumps(raw, ensure_ascii=False, sort_keys=True,
                                        separators=(",", ":")).encode("utf-8")).hexdigest()
    assert repair_policy_digest(parsed) == expected
    reverse_keys = {key: raw[key] for key in reversed(raw)}
    assert repair_policy_digest(validate_policy(reverse_keys)) == expected


@pytest.mark.parametrize("where,key,value", [
    ((), "version", True),
    ((), "version", "1"),
    ((), "version", 2),
    ((), "mode", "verification_only"),
    ((), "arbitrary_public", True),
    (("diagnostics",), "version", True),
    (("diagnostics",), "purpose", "general_artifact_read"),
    (("diagnostics",), "max_page_bytes", 1025),
    (("diagnostics",), "max_page_bytes", 0),
    (("diagnostics",), "max_pages_per_evidence", 9),
    (("diagnostics",), "max_pages_per_evidence", True),
    (("diagnostics",), "max_bytes_per_evidence", 8193),
    (("diagnostics",), "max_bytes_per_run", 32769),
    (("diagnostics",), "max_bytes_per_run", 1.0),
    (("diagnostics",), "max_bytes_per_run", "32768"),
    (("diagnostics", "allowed_checks", 0), "check_contract_sha256", "A" * 64),
    (("diagnostics", "allowed_checks", 0), "check_contract_sha256", "a" * 63),
    (("diagnostics", "allowed_checks", 0), "public", True),
    (("diagnostics", "allowed_checks", 0, "checker_resources", 0), "sha256", "x" * 64),
])
def test_rejects_unknown_modes_fields_coercion_and_larger_ceilings(where, key, value):
    raw = policy_data()
    target = raw
    for component in where:
        target = target[component]
    target[key] = value
    with pytest.raises(ValidationError):
        validate_policy(raw)


@pytest.mark.parametrize("path", ["", "/checks/a.py", "../a.py", "checks/../a.py",
                                  "checks/./a.py", "checks//a.py", "checks/",
                                  "D:/checks/a.py", "checks\\a.py", "checks/a\x00.py"])
def test_checker_resources_are_exact_relative_files(path):
    raw = policy_data()
    raw["diagnostics"]["allowed_checks"][0]["checker_resources"][0]["path"] = path
    with pytest.raises(ValidationError):
        validate_policy(raw)


def test_requires_explicit_nonempty_unique_checks_and_resources():
    empty_checks = policy_data()
    empty_checks["diagnostics"]["allowed_checks"] = []
    duplicate_checks = policy_data()
    duplicate_checks["diagnostics"]["allowed_checks"] *= 2
    empty_resources = policy_data()
    empty_resources["diagnostics"]["allowed_checks"][0]["checker_resources"] = []
    duplicate_resources = policy_data()
    resources = duplicate_resources["diagnostics"]["allowed_checks"][0]["checker_resources"]
    resources.append({"path": "CHECKS/test_public.py", "sha256": "c" * 64})
    for raw in (empty_checks, duplicate_checks, empty_resources, duplicate_resources):
        with pytest.raises(ValidationError):
            validate_policy(raw)


@pytest.mark.parametrize("mutation", ["contract", "resource_hash", "resource_path", "ceiling"])
def test_changed_scope_or_limits_get_a_distinct_policy_identity(mutation):
    original = policy_data()
    changed = copy.deepcopy(original)
    diagnostics = changed["diagnostics"]
    check = diagnostics["allowed_checks"][0]
    if mutation == "contract":
        check["check_contract_sha256"] = "c" * 64
    elif mutation == "resource_hash":
        check["checker_resources"][0]["sha256"] = "c" * 64
    elif mutation == "resource_path":
        check["checker_resources"][0]["path"] = "checks/other.py"
    else:
        diagnostics["max_bytes_per_run"] = 16384
    assert repair_policy_digest(validate_policy(original)) != repair_policy_digest(validate_policy(changed))
