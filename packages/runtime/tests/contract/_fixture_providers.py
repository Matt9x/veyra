"""Fixture providers for adapter-level tests.

Owner decision 2026-10-04 removed the four built-in placeholder providers from product code
(`runtime/providers.py` now ships zero vendor names). These fixtures keep the same four
vendor shapes as *test data* so the R7 adapter, qualification-mechanics and differential
suites keep exercising exactly the behaviours they always did: rate pacing, retry bounds,
usage aliasing, multi-vendor neutrality.

The provider ids are unchanged (they are catalogue vocabulary, not secrets); everything here
is inert data — the real-gate suites additionally require environment credentials before any
request is actually sent.
"""

from __future__ import annotations

from zonghe_runtime.runtime.providers import (
    ProviderFailure,
    ProviderFailureKind,
    ProviderSpec,
    RateLimitProfile,
)

SENSENOVA = ProviderSpec(
    provider_id="sensenova",
    model="deepseek-flash",
    base_url="https://token.sensenova.cn/v1",
    api_key_env="ZONGHE_SENSENOVA_API_KEY",
    rate_limit=RateLimitProfile(min_interval_s=1.0, max_retries=2),
    note="prone to HTTP 429 under qualification traffic; do not read 429 as model semantics",
)

ALIYUN_QWEN = ProviderSpec(
    provider_id="aliyun-qwen",
    model="qwen3.8-flash",
    base_url="https://ws-x2pfymmvhpoeoohg.cn-beijing.maas.aliyuncs.com/compatible-mode/v1",
    api_key_env="ZONGHE_ALI_API_KEY",
)

AGNES = ProviderSpec(
    provider_id="agnes",
    model="agnes-3.0-flash",
    base_url="https://api.agnes-ai.cn/v1",
    api_key_env="ZONGHE_AGNES_API_KEY",
)

NVIDIA = ProviderSpec(
    provider_id="nvidia",
    model="deepseek-ai/deepseek-v4.1-flash",
    base_url="https://integrate.api.nvidia.com/v1",
    api_key_env="ZONGHE_NVIDIA_API_KEY",
)

PROVIDER_CATALOGUE: tuple[ProviderSpec, ...] = (SENSENOVA, ALIYUN_QWEN, AGNES, NVIDIA)


def provider_by_id(provider_id: str) -> ProviderSpec:
    """Lookup over the fixture catalogue. Unknown ids raise the typed provider failure."""
    for spec in PROVIDER_CATALOGUE:
        if spec.provider_id == provider_id:
            return spec
    raise ProviderFailure(
        f"no fixture provider with id {provider_id!r}",
        kind=ProviderFailureKind.CAPABILITY_UNSUPPORTED,
        provider_id=provider_id,
    )
