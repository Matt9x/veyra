import os
import unittest
from unittest.mock import patch

from veritas.provider import (
    ENV_PROVIDER_PROFILES,
    ProviderConfigError,
    OpenAICompatibleProvider,
    SENSENOVA_BASE_URL,
    DEEPSEEK_BASE_URL,
    MISSING_CREDENTIAL_HINT,
    missing_credential_message,
    resolve_profile_name,
    resolve_provider_settings,
)


def _clear_provider_env() -> dict[str, str]:
    clean = {}
    for name in ("AGNES_API_KEY", "AGNES_BASE_URL", "AGNES_MODEL", "SENSENOVA_API_KEY", "SENSENOVA_MODEL", "DEEPSEEK_API_KEY", "DEEPSEEK_BASE_URL", "DEEPSEEK_MODEL", "OPENAI_API_KEY", "OPENAI_BASE_URL", "OPENAI_MODEL"):
        clean[name] = ""
    return clean


class ProviderEnvResolutionTests(unittest.TestCase):
    def test_no_credential_in_environment_fails_with_actionable_message(self):
        with patch.dict(os.environ, _clear_provider_env(), clear=False):
            with self.assertRaises(ProviderConfigError) as caught:
                resolve_provider_settings()
        message = str(caught.exception)
        self.assertIn("AGNES_API_KEY", message)
        self.assertIn("SENSENOVA_API_KEY", message)
        self.assertIn(SENSENOVA_BASE_URL, message)

    def test_agnes_profile_is_preferred_when_present(self):
        env = {**_clear_provider_env(), "AGNES_API_KEY": "k", "AGNES_BASE_URL": "https://agnes.test/v1", "AGNES_MODEL": "m", "SENSENOVA_API_KEY": "s", "SENSENOVA_MODEL": "sm", "OPENAI_API_KEY": "o", "OPENAI_BASE_URL": "https://openai.test/v1", "OPENAI_MODEL": "om"}
        with patch.dict(os.environ, env, clear=False):
            profile = resolve_provider_settings()
        self.assertEqual(profile.provider_id, "agnes")
        self.assertEqual(profile.api_key_env, "AGNES_API_KEY")
        self.assertEqual(profile.base_url, "https://agnes.test/v1")
        self.assertEqual(profile.model_id, "m")

    def test_sensenova_profile_uses_fixed_base_url(self):
        env = {**_clear_provider_env(), "SENSENOVA_API_KEY": "k", "SENSENOVA_MODEL": "m"}
        with patch.dict(os.environ, env, clear=False):
            profile = resolve_provider_settings()
        self.assertEqual(profile.provider_id, "sensenova")
        self.assertEqual(profile.base_url, SENSENOVA_BASE_URL)
        self.assertEqual(profile.api_key_env, "SENSENOVA_API_KEY")

    def test_deepseek_profile_uses_fixed_base_url(self):
        env = {**_clear_provider_env(), "DEEPSEEK_API_KEY": "k", "DEEPSEEK_MODEL": "deepseek-v4-flash"}
        with patch.dict(os.environ, env, clear=False):
            profile = resolve_provider_settings()
        self.assertEqual(profile.provider_id, "deepseek")
        self.assertEqual(profile.base_url, DEEPSEEK_BASE_URL)
        self.assertEqual(profile.api_key_env, "DEEPSEEK_API_KEY")
        self.assertEqual(profile.model_id, "deepseek-v4-flash")

    def test_deepseek_base_url_can_be_overridden_by_environment(self):
        env = {**_clear_provider_env(), "DEEPSEEK_API_KEY": "k", "DEEPSEEK_MODEL": "m", "DEEPSEEK_BASE_URL": "https://proxy.test/v1"}
        with patch.dict(os.environ, env, clear=False):
            profile = resolve_provider_settings(profile="deepseek")
        self.assertEqual(profile.base_url, "https://proxy.test/v1")

    def test_no_credential_message_mentions_deepseek(self):
        self.assertIn("DEEPSEEK_API_KEY", MISSING_CREDENTIAL_HINT)

    def test_missing_base_url_is_reported_by_variable_name(self):
        env = {**_clear_provider_env(), "AGNES_API_KEY": "k", "AGNES_MODEL": "m"}
        with patch.dict(os.environ, env, clear=False):
            with self.assertRaises(ProviderConfigError) as caught:
                resolve_provider_settings()
        self.assertIn("AGNES_BASE_URL", str(caught.exception))

    def test_missing_model_is_reported_by_variable_name(self):
        env = {**_clear_provider_env(), "AGNES_API_KEY": "k", "AGNES_BASE_URL": "https://agnes.test/v1"}
        with patch.dict(os.environ, env, clear=False):
            with self.assertRaises(ProviderConfigError) as caught:
                resolve_provider_settings()
        self.assertIn("AGNES_MODEL", str(caught.exception))

    def test_explicit_profile_overrides_detection_order(self):
        env = {**_clear_provider_env(), "AGNES_API_KEY": "k", "AGNES_BASE_URL": "https://agnes.test/v1", "AGNES_MODEL": "m", "SENSENOVA_API_KEY": "s", "SENSENOVA_MODEL": "sm"}
        with patch.dict(os.environ, env, clear=False):
            profile = resolve_provider_settings(profile="sensenova")
        self.assertEqual(profile.provider_id, "sensenova")

    def test_explicit_arguments_win_over_environment(self):
        env = {**_clear_provider_env(), "AGNES_API_KEY": "k", "AGNES_BASE_URL": "https://agnes.test/v1", "AGNES_MODEL": "m"}
        with patch.dict(os.environ, env, clear=False):
            profile = resolve_provider_settings(model="override-model", base_url="https://override.test/v1/")
        self.assertEqual(profile.model_id, "override-model")
        self.assertEqual(profile.base_url, "https://override.test/v1")

    def test_unknown_profile_name_is_rejected(self):
        with self.assertRaises(ProviderConfigError):
            resolve_profile_name("nope")

    def test_resolution_never_returns_the_secret(self):
        env = {**_clear_provider_env(), "AGNES_API_KEY": "super-secret", "AGNES_BASE_URL": "https://agnes.test/v1", "AGNES_MODEL": "m"}
        with patch.dict(os.environ, env, clear=False):
            profile = resolve_provider_settings()
            text = profile.model_dump_json()
        self.assertNotIn("super-secret", text)
        self.assertNotIn("super-secret", missing_credential_message("AGNES_API_KEY"))

    def test_from_env_builds_adapter_without_key_in_manifest(self):
        env = {**_clear_provider_env(), "SENSENOVA_API_KEY": "super-secret", "SENSENOVA_MODEL": "sense-model"}
        with patch.dict(os.environ, env, clear=False):
            provider = OpenAICompatibleProvider.from_env()
            manifest = provider.manifest
        self.assertEqual(manifest["provider_id"], "sensenova")
        self.assertEqual(manifest["model_id"], "sense-model")
        self.assertEqual(manifest["api_key_env"], "SENSENOVA_API_KEY")
        self.assertNotIn("super-secret", str(manifest))

    def test_egress_reports_missing_key_by_variable_name(self):
        env = {**_clear_provider_env(), "AGNES_API_KEY": "", "AGNES_BASE_URL": "https://agnes.test/v1", "AGNES_MODEL": "m"}
        with patch.dict(os.environ, env, clear=False):
            provider = OpenAICompatibleProvider(base_url="https://agnes.test/v1", model="m", api_key_env="AGNES_API_KEY")
            with self.assertRaises(Exception) as caught:
                provider.decide("context")
        self.assertIn("AGNES_API_KEY", str(caught.exception))

    def test_profiles_are_declared_without_endpoints_in_source(self):
        for name, profile in ENV_PROVIDER_PROFILES.items():
            self.assertTrue(profile["api_key_env"].isupper(), name)
            self.assertNotIn("sk-", str(profile))


if __name__ == "__main__":
    unittest.main()


class CanonicalBuilderTests(unittest.TestCase):
    """D2: one provider-spec path, so the CLI and the facade cannot disagree."""

    def test_the_cli_and_the_facade_resolve_the_same_spec_identically(self):
        import os

        from veritas.dailydriver import VeritasApp
        from veritas.provider import build_provider

        os.environ["CLI_PARITY_KEY"] = "dummy-not-a-real-key"
        try:
            spec = {
                "profile": "openai-compatible",
                "model": "parity-model",
                "base_url": "https://parity.example.com/v1",
                "api_key_env": "CLI_PARITY_KEY",
            }
            cli_manifest = build_provider(spec, system_prompt="x").manifest
            facade_manifest = VeritasApp._build_provider(spec).manifest
        finally:
            del os.environ["CLI_PARITY_KEY"]
        for field in ("provider_id", "model_id", "base_url", "api_key_env"):
            self.assertEqual(cli_manifest[field], facade_manifest[field], field)

    def test_a_builtin_profile_still_resolves_through_the_canonical_builder(self):
        import os

        from veritas.provider import build_provider

        os.environ["DEEPSEEK_API_KEY"] = "dummy-not-a-real-key"
        try:
            manifest = build_provider({"profile": "deepseek", "model": "deepseek-v4-flash"}, system_prompt="x").manifest
        finally:
            del os.environ["DEEPSEEK_API_KEY"]
        self.assertEqual(manifest["provider_id"], "deepseek")
        self.assertEqual(manifest["model_id"], "deepseek-v4-flash")
