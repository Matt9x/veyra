"""Laya advisory contract tests: the structural guards (G-1..G-10) and field validation.

Split from the boundary tests on purpose. THIS file answers "is the type shaped
right and is the module unable to reach authority?"; the sibling
`test_laya_advisory_boundary.py` answers "does an advisory change any run?".

The guards here are tests rather than comments because the contract's highest
residual risk (T10: a future developer treating the score as authority) is a
*process* risk. A convention can be forgotten; a red test cannot.
"""

from __future__ import annotations

import ast
import inspect
import unittest
from pathlib import Path

from veritas import advisory
from veritas.advisory import (
    ADVISORY_MAX_AGE_S,
    INPUT_FINGERPRINT_DOMAIN,
    LayaAdvisory,
    LayaAdvisoryStatus,
    LayaRecommendation,
    build_input_fingerprint,
    is_stale,
)

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "veritas"
ADVISORY_PY = SRC / "advisory.py"


def valid_payload(**overrides) -> dict:
    payload = {
        "advisory_id": "adv-1",
        "run_id": "run-1",
        "task_id": "task-1",
        "observed_at": "2026-10-10T00:00:00Z",
        "provider_id": "laya-http",
        "model_id": "laya",
        "model_version": "1",
        "formula_version": "1",
        "input_fingerprint": "0" * 64,
        "uncertainty": 0.25,
        "recommendation": LayaRecommendation.REVIEW_SUGGESTED,
        "advisory_status": LayaAdvisoryStatus.PRESENT,
    }
    payload.update(overrides)
    return payload


class ImportGuardsTests(unittest.TestCase):
    """G-2/G-3: authority modules are not merely unused, they are unreachable."""

    #: Everything that would let an advisory touch a decision. None may appear.
    FORBIDDEN = (
        "contracts",
        "evidence_validity",
        "verifier",
        "tools",
        "settlement",
        "recovery",
        "state",
        "permission_profile",
        "runner",
        "store",
        "oracle",
    )

    def imported_modules(self) -> set[str]:
        """Every module name `advisory.py` imports, from the AST.

        Read from the source rather than `sys.modules`: the source is what a
        reviewer sees, and an import hidden behind a lazy `importlib` call would
        still be a real dependency.
        """
        tree = ast.parse(ADVISORY_PY.read_text(encoding="utf-8"))
        names: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                if node.module:
                    names.add(node.module.split(".")[0])
                names.update(alias.name for alias in node.names)
        return names

    def test_no_authority_module_is_imported(self):
        imported = self.imported_modules()
        leaked = sorted(set(self.FORBIDDEN) & imported)
        self.assertEqual(
            leaked,
            [],
            f"advisory.py imported {leaked}; influence on a decision must be inexpressible",
        )

    def code_without_prose(self) -> str:
        """The module's executable tokens, with docstrings removed.

        Scanning raw text fails on the module's own docstring, which
        legitimately *names* `EvidenceRecord` in order to explain why it is NOT
        imported. Explaining a prohibition is not violating it, so the guard
        must read code, not prose.
        """
        tree = ast.parse(ADVISORY_PY.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                body = getattr(node, "body", ())
                if (
                    body
                    and isinstance(body[0], ast.Expr)
                    and isinstance(body[0].value, ast.Constant)
                    and isinstance(body[0].value.value, str)
                ):
                    body[0].value.value = ""
        # Comments do not survive `unparse`, so the rendered tree is code only.
        return ast.unparse(tree)

    def test_evidence_record_and_context_are_unreachable(self):
        """G-2: the mission's core prohibition, as a test rather than a comment."""
        code = self.code_without_prose()
        self.assertNotIn("EvidenceRecord", code)
        self.assertNotIn("EvidenceContext", code)
        self.assertNotIn("evidence_validity", code)

    def test_the_import_set_is_exactly_the_allowed_one(self):
        """Assert VALUES, not absence: a new import must be a deliberate edit."""
        allowed = {
            "__future__",  # from __future__ import annotations
            "annotations",
            "enum", "hashlib", "json", "math", "re", "datetime", "typing", "pydantic",
            # Names bound BY those imports -- the AST walk records them too.
            "StrEnum", "Any", "Protocol", "runtime_checkable", "timezone",
            "BaseModel", "ConfigDict", "Field", "StrictFloat", "StrictInt", "StrictStr",
            "field_validator", "model_validator",
        }
        extra = sorted(self.imported_modules() - allowed)
        self.assertEqual(extra, [], f"advisory.py gained imports: {extra}")


class SignatureCensusTests(unittest.TestCase):
    """G-7: the advisory adds no channel to the boundary this repo already guards."""

    def test_no_advisory_parameter_reaches_the_tool_boundary(self):
        """`model_risk` is already forbidden here by ADR-0025; Laya must not widen it.

        Pattern reused from tests/levels/l1_wp15_tool_boundary.py:138-146.
        """
        from veritas.tools import ToolRuntime

        for method in ("authorize", "call", "approve", "deny", "revalidate"):
            target = getattr(ToolRuntime, method, None)
            self.assertIsNotNone(target, f"ToolRuntime.{method} disappeared")
            params = inspect.signature(target).parameters
            for banned in ("model_risk", "laya", "advisory", "uncertainty"):
                self.assertNotIn(
                    banned,
                    params,
                    f"ToolRuntime.{method} grew a {banned!r} channel",
                )

    def test_the_permission_evaluator_has_no_advisory_parameter(self):
        from veritas.permission_profile import evaluate

        params = inspect.signature(evaluate).parameters
        for banned in ("laya", "advisory", "uncertainty"):
            self.assertNotIn(banned, params, f"evaluate grew a {banned!r} channel")


class EnumCensusTests(unittest.TestCase):
    """G-6: a closed vocabulary, pinned by a membership census."""

    def test_recommendation_membership_is_closed(self):
        self.assertEqual(
            {m.value for m in LayaRecommendation},
            {
                "no_opinion",
                "review_suggested",
                "review_unnecessary",
                "escalate_suggested",
                "more_evidence_advised",
            },
        )

    def test_deny_and_allow_tokens_do_not_exist(self):
        """Structural half of NC-10: `recommendation == DENY` is unspellable."""
        names = {m.name for m in LayaRecommendation} | {m.value for m in LayaRecommendation}
        for token in ("DENY", "deny", "ALLOW", "allow", "GRANT", "grant"):
            self.assertNotIn(token, names, f"{token!r} is a verdict, not an opinion")

    def test_advisory_status_membership_is_closed(self):
        self.assertEqual(
            {m.value for m in LayaAdvisoryStatus},
            {"present", "absent", "malformed", "timeout", "stale"},
        )


class UncertaintyValidationTests(unittest.TestCase):
    """Contract §5.2: reject, never clamp; absence is legal and explicit."""

    def test_none_is_admitted_and_means_not_estimated(self):
        got = LayaAdvisory.model_validate(valid_payload(uncertainty=None))
        self.assertIsNone(got.uncertainty)

    def test_bounds_are_inclusive(self):
        for value in (0.0, 1.0):
            self.assertEqual(LayaAdvisory.model_validate(valid_payload(uncertainty=value)).uncertainty, value)

    def test_out_of_range_is_rejected_not_clamped(self):
        for value in (-0.001, 1.001, -1.0, 2.0, 10**308):
            with self.assertRaises(ValueError, msg=f"{value} must be rejected, not clamped"):
                LayaAdvisory.model_validate(valid_payload(uncertainty=value))

    def test_nan_and_infinity_are_rejected(self):
        for value in (float("nan"), float("inf"), float("-inf")):
            with self.assertRaises(ValueError, msg=f"{value} must be rejected"):
                LayaAdvisory.model_validate(valid_payload(uncertainty=value))

    def test_a_bool_is_not_a_number(self):
        """`True` is not `1.0`; pydantic would coerce without this guard."""
        with self.assertRaises(ValueError):
            LayaAdvisory.model_validate(valid_payload(uncertainty=True))

    def test_missing_uncertainty_key_is_rejected_but_null_is_legal(self):
        """Contract §5.2: "required field, nullable value" -- both halves asserted."""
        payload = valid_payload()
        del payload["uncertainty"]
        with self.assertRaises(ValueError, msg="an absent key must not read as 'not estimated'"):
            LayaAdvisory.model_validate(payload)
        self.assertIsNone(LayaAdvisory.model_validate(valid_payload(uncertainty=None)).uncertainty)

    def test_the_field_has_no_default(self):
        """G-5: the `fresh` lesson -- a default would be filled in silently.

        `None` is a legal VALUE, but the field is NOT optional: the key must be
        sent. A default would let a truncated payload claim "not estimated".
        """
        from pydantic_core import PydanticUndefined

        field = LayaAdvisory.model_fields["uncertainty"]
        self.assertIs(field.default, PydanticUndefined, "uncertainty grew a default value")
        self.assertTrue(field.is_required(), "the KEY is required even though its value may be null")


class CoherenceTests(unittest.TestCase):
    def test_a_non_present_status_may_not_carry_a_number(self):
        """A discarded opinion must not be readable from its own record."""
        for status in (LayaAdvisoryStatus.ABSENT, LayaAdvisoryStatus.MALFORMED,
                       LayaAdvisoryStatus.TIMEOUT, LayaAdvisoryStatus.STALE):
            with self.assertRaises(ValueError, msg=f"{status} carried a value"):
                LayaAdvisory.model_validate(valid_payload(advisory_status=status, uncertainty=0.5))
            got = LayaAdvisory.model_validate(valid_payload(advisory_status=status, uncertainty=None))
            self.assertFalse(got.is_usable())

    def test_extra_fields_are_forbidden(self):
        """G-4: a bag is how a schema stops describing reality."""
        with self.assertRaises(ValueError):
            LayaAdvisory.model_validate(valid_payload(safe=True))

    def test_rationale_is_length_capped(self):
        got = LayaAdvisory.model_validate(valid_payload(rationale="x" * 5000))
        self.assertEqual(len(got.rationale), advisory.RATIONALE_MAX_CHARS)

    def test_rationale_may_be_omitted(self):
        """Contract §4.1 marks rationale OPTIONAL -- unlike uncertainty."""
        payload = valid_payload()
        self.assertNotIn("rationale", payload)
        self.assertIsNone(LayaAdvisory.model_validate(payload).rationale)


class FingerprintTests(unittest.TestCase):
    """§8.4: the digest is its own domain, and the digest is a JOIN KEY, not a warrant."""

    def test_the_domain_prefix_is_laya_specific(self):
        self.assertEqual(INPUT_FINGERPRINT_DOMAIN, b"veritas.laya-advisory.v1\x00")

    def test_the_domain_does_not_collide_with_any_existing_domain(self):
        """ADR-0041: Laya's digest must not share a domain with an authority digest.

        Read from source, and the count is asserted so this test cannot pass
        vacuously if the scan silently stops matching.
        """
        import re

        found = set()
        for path in SRC.rglob("*.py"):
            for match in re.findall(rb'b"(veritas\.[a-z0-9.-]+\\x00)"', path.read_bytes()):
                found.add(match)
        self.assertGreaterEqual(len(found), 15, f"the domain scan reached only {len(found)} domains")
        self.assertNotIn(b"veritas.laya-advisory.v1\x00", found,
                         "the advisory digest reuses an existing domain")

    def test_key_order_does_not_change_the_digest(self):
        self.assertEqual(
            build_input_fingerprint({"a": 1, "b": 2}),
            build_input_fingerprint({"b": 2, "a": 1}),
        )

    def test_different_inputs_give_different_digests(self):
        self.assertNotEqual(build_input_fingerprint({"a": 1}), build_input_fingerprint({"a": 2}))

    def test_the_digest_is_a_sha256_hex_string(self):
        digest = build_input_fingerprint({"a": 1})
        self.assertEqual(len(digest), 64)
        int(digest, 16)


class StalenessTests(unittest.TestCase):
    """§11.3: Option A+B -- measured and displayable, never influencing runtime."""

    def test_an_unparseable_timestamp_is_stale_not_fresh(self):
        """Fail-closed: "we could not tell" must never read as "current"."""
        for bad in ("", "not-a-time", "2026-13-45T99:99:99Z", None):
            self.assertTrue(is_stale(bad or ""), f"{bad!r} was treated as fresh")

    def test_an_old_advisory_is_stale(self):
        self.assertTrue(is_stale("2020-01-01T00:00:00Z"))
        self.assertGreater(ADVISORY_MAX_AGE_S, 0)

    def test_the_ttl_constant_is_not_imported_by_the_evidence_system(self):
        """G-4: an advisory is not proof, so its TTL must not become a proof rule."""
        text = (SRC / "evidence_validity.py").read_text(encoding="utf-8")
        self.assertNotIn("ADVISORY_MAX_AGE_S", text)
        self.assertNotIn("advisory", text.lower())


if __name__ == "__main__":
    unittest.main()
