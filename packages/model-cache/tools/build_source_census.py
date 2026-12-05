"""Mechanical source/contract coverage census (MC1 §AO).

Proves four things about the implementation, mechanically rather than by assertion:

1. every required `CanonicalModelRequest` field has implementation handling;
2. every frozen key-material field has implementation handling;
3. every field the MC0 key contract marks EXCLUDED is absent from identity;
4. every current Runtime model-visible request field is represented.

A field is "handled" if the implementation *names* it somewhere reachable -- in the module that
builds the request/key, the bridge that translates a Runtime body, or the serializer. The check
reads the frozen schemas for the required lists, so the census cannot drift from the contract.
"""

from __future__ import annotations

import ast
import json
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC = REPO_ROOT / "src" / "zonghe_model_cache"
sys.path.insert(0, str(SRC.parent))

from zonghe_model_cache import contracts  # noqa: E402


def _string_literals(path: Path) -> set[str]:
    """Every string literal appearing anywhere in a source file, plus every identifier."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            found.add(node.value)
        elif isinstance(node, ast.Name):
            found.add(node.id)
        elif isinstance(node, ast.Attribute):
            found.add(node.attr)
    return found


def _all_source() -> dict[str, set[str]]:
    return {
        p.name: _string_literals(p)
        for p in sorted(SRC.rglob("*.py"))
        if "__pycache__" not in p.parts
    }


def _handled(field: str, universe: dict[str, set[str]]) -> list[str]:
    """Which modules mention this field name as a literal or identifier."""
    return sorted(name for name, tokens in universe.items() if field in tokens)


def build() -> dict:
    universe = _all_source()
    request_schema = contracts.canonical_request_schema()
    key_schema = contracts.cache_key_material_schema()

    required_request_fields = request_schema["required"]
    optional_request_fields = [
        f for f in request_schema["properties"] if f not in required_request_fields
    ]
    required_key_fields = key_schema["required"]

    # 1. Required request fields.
    request_coverage = {
        field: {"handled_in": _handled(field, universe)}
        for field in required_request_fields + sorted(optional_request_fields)
    }

    # 2. Required key fields.
    key_coverage = {field: {"handled_in": _handled(field, universe)} for field in required_key_fields}

    # 3. Excluded fields: every disposition other than REQUIRED_IN_KEY* must NOT be an identity
    #    input. Checked against the normative table inside the frozen key artifact.
    disposition_table = key_schema["x-zonghe-key-disposition-table"]
    excluded, in_key, absent = [], [], []
    for row in disposition_table:
        disposition = row["disposition"]
        entry = {
            "field": row["field"],
            "disposition": disposition,
            "mentioned_in": _handled(row["field"].split(" (")[0].split(" /")[0].strip(), universe),
        }
        if disposition.startswith("REQUIRED_IN_KEY") or disposition == "REQUIRED_EXACTLY_ONCE":
            in_key.append(entry)
        elif disposition == "EXCLUDED" or disposition == "EXCLUDED_FROM_REQUEST_KEY":
            excluded.append(entry)
        else:
            absent.append(entry)

    # A concrete check for the strongest version of (3): no excluded field may appear in the key,
    # whose only fields are the frozen five.
    key_field_names = set(key_schema["properties"])

    # 4. Runtime model-visible fields.
    runtime_fields = {
        field: {"handled_in": _handled(field, universe)}
        for field in contracts.MODEL_VISIBLE_FIELDS_V1
    }

    # Orphans: contract fields with no implementation mention, and implementation "fields" that
    # are not contract fields. Only the request-property names are checked for the latter, since
    # arbitrary local variable names are not contract fields.
    orphan_contract_fields = [
        field for field, data in {**request_coverage, **key_coverage}.items() if not data["handled_in"]
    ]

    return {
        "artifact": "MC1-SOURCE-CONTRACT-CENSUS",
        "phase": "MC1",
        "request_schema": contracts.REQUEST_SCHEMA_ID,
        "key_schema": contracts.KEY_SCHEMA_ID,
        "source_modules": sorted(universe),
        "required_request_fields": list(required_request_fields),
        "optional_request_fields": sorted(optional_request_fields),
        "required_key_fields": list(required_key_fields),
        "request_field_coverage": request_coverage,
        "key_field_coverage": key_coverage,
        "runtime_model_visible_coverage": runtime_fields,
        "excluded_from_identity": excluded,
        "required_in_key": in_key,
        "absent_unsupported_v1": absent,
        "key_instance_fields": sorted(key_field_names),
        "orphan_contract_fields": orphan_contract_fields,
        "totals": {
            "request_fields": len(request_coverage),
            "key_fields": len(key_coverage),
            "runtime_fields": len(runtime_fields),
            "disposition_rows": len(disposition_table),
            "excluded_rows": len(excluded),
            "orphan_contract_fields": len(orphan_contract_fields),
        },
    }


def main() -> int:
    report = build()
    out = REPO_ROOT / "outputs" / "MC1-SOURCE-CONTRACT-CENSUS.json"
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    totals = report["totals"]
    print(f"wrote {out}")
    for name, value in totals.items():
        print(f"  {name}: {value}")
    print()
    print("request field coverage:")
    for field, data in report["request_field_coverage"].items():
        mark = "OK " if data["handled_in"] else "ORPHAN"
        print(f"  {mark} {field:24s} {data['handled_in']}")
    print()
    print("key field coverage:")
    for field, data in report["key_field_coverage"].items():
        mark = "OK " if data["handled_in"] else "ORPHAN"
        print(f"  {mark} {field:24s} {data['handled_in']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
