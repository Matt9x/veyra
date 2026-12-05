import unittest

from pydantic import ValidationError

from veritas.contracts import (
    CURRENT_SPEC_VERSION,
    ActorDecision,
    EvidenceRecord,
    ProviderResponse,
    ProviderProfile,
    TaskResult,
)
from veritas.evidence_validity import EvidenceContext
from veritas.provider import OpenAICompatibleProvider, ScriptedProvider


class M0ContractTests(unittest.TestCase):
    def test_evidence_record_is_bound_to_run_and_artifact(self):
        record = EvidenceRecord(
            evidence_id="ev-1",
            run_id="run-1",
            source="read_file",
            locator="README.md:1",
            artifact_ref="artifact:run-1",
            criterion_id="C1",
            invocation_id="inv-1",
            **EvidenceContext.current(CURRENT_SPEC_VERSION).bindings("README.md:1"),
        )
        self.assertEqual(record.run_id, "run-1")
        self.assertEqual(record.artifact_ref, "artifact:run-1")

    def test_evidence_cannot_assert_its_own_freshness(self):
        """ADR-0036: `fresh` is not a field a producer can write.

        It used to default to True and be read by exactly one of the eleven gates, which
        made freshness a claim about one's own proof with a fail-open default. The
        replacement is not a stricter default -- it is that the record cannot say it, and
        the verdict comes from comparing its bindings against the judging context.
        """
        self.assertNotIn("fresh", EvidenceRecord.model_fields)
        with self.assertRaises(ValidationError):
            EvidenceRecord(
                evidence_id="ev-1",
                run_id="run-1",
                source="read_file",
                locator="README.md:1",
                artifact_ref="artifact:run-1",
                fresh=True,
            )

    def test_evidence_without_bindings_does_not_exist_as_proof(self):
        """No default fills in what this observation was an observation of.

        A default here would be the same defect wearing another hat: a record that can be
        built without saying which spec or which machine it came from cannot be compared
        against either, so it would be admitted by whoever forgot to ask.
        """
        for missing in ("volatility", "spec_version", "env_fingerprint"):
            payload = {
                "evidence_id": "ev-1",
                "run_id": "run-1",
                "source": "read_file",
                "locator": "README.md:1",
                "artifact_ref": "artifact:run-1",
                **EvidenceContext.current(CURRENT_SPEC_VERSION).bindings("README.md:1"),
            }
            with self.subTest(missing=missing):
                del payload[missing]
                with self.assertRaises(ValidationError):
                    EvidenceRecord(**payload)

    def test_provider_response_keeps_safe_request_metadata(self):
        response = ProviderResponse(
            decision=ActorDecision(kind="request_input", question="clarify"),
            request_id="req-1",
            finish_reason="stop",
            usage={"input_tokens": 10, "output_tokens": 4},
            retryable=False,
        )
        self.assertEqual(response.request_id, "req-1")
        self.assertEqual(response.usage["output_tokens"], 4)
        self.assertNotIn("api_key", response.model_dump())

    def test_task_result_separates_agent_and_oracle_outcomes(self):
        result = TaskResult(
            run_id="run-1",
            task_id="B20",
            terminal_status="DONE",
            summary="verified by agent",
            agent_done=True,
            oracle_success=False,
            verified_success=False,
            false_done=True,
        )
        self.assertTrue(result.agent_done)
        self.assertFalse(result.oracle_success)
        self.assertTrue(result.false_done)

    def test_scripted_provider_exposes_a_provider_response(self):
        provider = ScriptedProvider([ActorDecision(kind="request_input", question="clarify")])
        response = provider.decide_response("context")
        self.assertEqual(response.decision.kind, "request_input")
        self.assertEqual(response.provider_error_class, None)

    def test_provider_manifest_contains_public_profile_hash_without_secret(self):
        provider = OpenAICompatibleProvider(base_url="https://example.test/v1", model="fixture")
        manifest = provider.manifest
        self.assertIn("config_hash", manifest)
        self.assertEqual(manifest["api_key_env"], "OPENAI_API_KEY")
        self.assertNotIn("api_key", manifest)

    def test_provider_profile_keeps_endpoint_and_model_runtime_configurable(self):
        profile = ProviderProfile(
            provider_id="fixture-compatible",
            base_url="https://example.test/v1",
            completion_path="/chat/completions",
            model_id="fixture-model",
            api_key_env="FIXTURE_API_KEY",
        )
        provider = OpenAICompatibleProvider(profile=profile)
        self.assertEqual(provider.model_id, "fixture-model")
        self.assertEqual(provider.manifest["api_key_env"], "FIXTURE_API_KEY")
        self.assertEqual(provider.manifest["completion_path"], "/chat/completions")


if __name__ == "__main__":
    unittest.main()
