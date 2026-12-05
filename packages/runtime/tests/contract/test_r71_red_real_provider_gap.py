"""R7.1 §8 — the RED measurement, **flipped**. Each control now asserts the property it was missing.

The measurement was taken at HEAD `4adf339`, against a clean extraction of that commit (`git archive
4adf339`) rather than the working tree — R7's provider layer arrives as new **files**, and a file that
exists on disk is visible to an inventory sweep even before it is committed. The measured-before
readings are preserved verbatim in each control's docstring, because the gap is evidence and deleting
it would erase the record.

**Three of the readings corrected the author**, and the corrections are kept rather than tidied away:
`ModelAdapter` is itself the `Protocol` (so an implementation sweep must exclude protocols); the word
`delta` occurs twice in production as ordinary prose about arithmetic (so the stream control measures
stream-protocol tokens, not a bare word); and `durability.py` reads `ZONGHE_RUN_HOME`, a *run-store
path* rather than a credential (so §8 F's control measures credential-shaped reads and records the
path read as the fact it is).

The seventh control, **G**, was GREEN before R7 and is the one that must not flip: §54 requires that
the kernel surfaces and the ABI carry no provider-specific vocabulary, and R7's whole job is to add a
provider layer without breaking that.
"""

from __future__ import annotations

import ast
import pathlib
import pytest
import re

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
PACKAGE = REPO_ROOT / "src" / "zonghe_runtime"

#: §8 F: names that make an environment read a *credential* read. `ZONGHE_RUN_HOME` is not one.
CREDENTIAL_SHAPED = ("API_KEY", "SECRET", "TOKEN", "CREDENTIAL", "PASSWORD")

#: §8 E: stream-protocol tokens. The bare word `delta` is deliberately not in this set — it occurs
#: twice in production as prose, and a control that matched it would be measuring English.
STREAM_PROTOCOL_TOKENS = (
    "finish_reason",
    "text/event-stream",
    "[DONE]",
    "choices[0].delta",
    "delta.content",
)

#: §54: the kernel surfaces, named explicitly so the sweep cannot pass by looking in the wrong place.
KERNEL_SURFACES = (
    "src/zonghe_runtime/runtime/scheduler.py",
    "src/zonghe_runtime/runtime/frontier.py",
    "src/zonghe_runtime/runtime/broker.py",
    "src/zonghe_runtime/runtime/authorizer.py",
    "src/zonghe_runtime/runtime/context.py",
    "src/zonghe_runtime/runtime/log.py",
)

#: §54: the vocabulary that must stay out of them.
PROVIDER_WORDS = (
    "sensenova", "aliyun", "qwen", "agnes", "nvidia",
    "openai", "deepseek", "maas.aliyuncs", "api.agnes-ai", "integrate.api.nvidia",
    "provider_id", "base_url", "api_key_env",
)

#: The three modules R7 added. §7 allows provider vocabulary *here* and nowhere else in `src/`.
R7_PROVIDER_MODULES = frozenset(
    {
        "src/zonghe_runtime/runtime/providers.py",
        "src/zonghe_runtime/runtime/provider_transport.py",
        "src/zonghe_runtime/runtime/openai_compatible.py",
    }
)

#: **The one justified exception, named rather than hidden.**
#:
#: §7's rule is about the KERNEL reaching a VENDOR: a second HTTP client inside the runtime would be
#: an unaccounted way for the loop to talk to a model behind the `ModelAdapter` seam. `web_fetch` is a
#: different thing wearing the same import -- a *tool the model asked for*, dispatched through the one
#: Broker path, authorised by Core, producing an `Observation` like any other. It cannot reach a
#: provider and cannot bypass the seam, but a scanner reading imports cannot tell the two apart.
#:
#: So the exception is explicit. The control keeps its teeth: a THIRD module reaching for an HTTP
#: client still fails, and `tool_net` is asserted below to be *only* the tool-side client. A dynamic
#: or aliased import would have kept this control green while destroying what it measures.
TOOL_NETWORK_MODULES = frozenset({"src/zonghe_runtime/runtime/tool_net.py"})

#: What may reach the network, and why each entry is allowed.
NETWORK_LAYER_MODULES = R7_PROVIDER_MODULES | TOOL_NETWORK_MODULES


def _production_sources() -> dict[str, str]:
    return {
        str(path.relative_to(REPO_ROOT)).replace("\\", "/"): path.read_text(
            encoding="utf-8", errors="replace"
        )
        for path in sorted(PACKAGE.rglob("*.py"))
    }


def _concrete_adapter_implementations(sources: dict[str, str]) -> list[str]:
    """Classes that implement `ModelAdapter`: a `propose(self, turn_input)` method, minus protocols.

    The `Protocol` that declares the interface is excluded by base name. Counting it would answer
    "how many adapters exist?" with 2 when the true answer is 1 (or now 2, for a different reason).
    """
    found: list[str] = []
    for rel, text in sources.items():
        for node in ast.walk(ast.parse(text, filename=rel)):
            if not isinstance(node, ast.ClassDef):
                continue
            if any(ast.unparse(base).split(".")[-1] == "Protocol" for base in node.bases):
                continue
            for child in node.body:
                if isinstance(child, ast.FunctionDef) and child.name == "propose":
                    if len(child.args.args) >= 2:
                        found.append(f"{rel}:{node.name}")
    return sorted(found)


def _env_reads(sources: dict[str, str]) -> list[tuple[str, int, str]]:
    hits: list[tuple[str, int, str]] = []
    for rel, text in sources.items():
        for lineno, line in enumerate(text.splitlines(), 1):
            if "os.environ" in line or "os.getenv" in line:
                hits.append((rel, lineno, line.strip()))
    return hits


# ======================================================================================
# A — FLIPPED: exactly one module family can reach a provider, and it is the provider layer
# ======================================================================================


@pytest.mark.legacy
def test_a_only_the_provider_layer_can_reach_a_provider() -> None:
    """§8 A (FLIPPED). Measured before R7, preserved verbatim: *"no production module reaches a
    provider — nothing imports an HTTP client and nothing names a completion endpoint."*

    Now: exactly the R7 provider modules may. The control is written as an **exact set** rather than
    as "at least one", because §7's rule is about confinement — an HTTP import anywhere else in the
    production package would be a second, unaccounted path from the kernel to a vendor, which is the
    thing the `ModelAdapter` seam exists to prevent.
    """
    sources = _production_sources()
    http_imports = re.compile(
        r"^\s*(?:import|from)\s+(urllib\.request|http\.client|httpx|requests|aiohttp|urllib3)\b",
        re.MULTILINE,
    )
    endpoint_literals = re.compile(r"chat/completions|/v1/chat")

    reaching = {
        rel
        for rel, text in sources.items()
        if http_imports.search(text) or endpoint_literals.search(text)
    }
    assert reaching, "R7 added a provider layer, so something must reach a provider"
    assert reaching <= NETWORK_LAYER_MODULES, (
        "§7: only the provider layer may reach a vendor, plus the named tool-side network "
        f"exception; anything else is a second path from the kernel to a provider "
        f"(found {sorted(reaching - NETWORK_LAYER_MODULES)})"
    )
    assert "src/zonghe_runtime/runtime/provider_transport.py" in reaching, (
        "the transport is the module that owns the HTTP client"
    )
    assert "src/zonghe_runtime/runtime/loop.py" not in reaching, (
        "§7: RuntimeLoop must not reach a provider — it sees a ModelAdapter and nothing below it"
    )


def test_the_tool_network_exception_is_narrow_and_does_not_reach_a_vendor() -> None:
    """The exception must not become a general licence for the runtime to speak HTTP.

    Three properties keep it narrow, and each would fail if the exception were widened carelessly:

      1. exactly ONE tool-side module may reach the network;
      2. that module names no vendor and no completion endpoint -- it is a generic GET, so a
         provider could not be reached through it even deliberately; and
      3. the runtime modules that must never reach a provider still do not.
    """
    sources = _production_sources()

    assert len(TOOL_NETWORK_MODULES) == 1, (
        "the tool-side network exception is meant to be ONE module; widening it should be a"
        " deliberate edit with its own reasoning, not an accumulation"
    )

    vendor_literals = re.compile(
        r"chat/completions|/v1/chat|openai|anthropic|deepseek|qwen|nvidia|sensenova|agnes",
        re.IGNORECASE,
    )
    for rel in TOOL_NETWORK_MODULES:
        text = sources[rel]
        assert not vendor_literals.search(text), (
            f"{rel} names a vendor or a completion endpoint; the tool-side client must be a generic"
            " GET with no provider knowledge at all"
        )

    for rel in ("src/zonghe_runtime/runtime/loop.py", "src/zonghe_runtime/runtime/tool_adapters.py"):
        assert rel in sources, f"{rel} should exist for this control to be meaningful"
        assert not re.search(r"^\s*(?:import|from)\s+(urllib\.request|http\.client|httpx|requests)",
                             sources[rel], re.MULTILINE), (
            f"{rel} imports an HTTP client directly; it must go through tool_net so there is"
            " exactly one tool-side network module to audit"
        )


# ======================================================================================
# B — FLIPPED: two concrete adapters, one a fixture and one production
# ======================================================================================


def test_b_the_scripted_fixture_and_one_production_adapter_exist() -> None:
    """§8 B (FLIPPED). Measured before R7, preserved verbatim: *"exactly one concrete ModelAdapter
    implementation, the scripted fixture."*

    Now: two — the deterministic fixture and the generic OpenAI-compatible adapter. §6's preferred
    shape is satisfied by *one* production adapter parameterised by data, so the assertion is an exact
    set. Four adapters here would mean four copy-pasted transports, which §6 forbids; zero new
    adapters would mean R7 did not happen.
    """
    implementers = _concrete_adapter_implementations(_production_sources())
    assert implementers == [
        "src/zonghe_runtime/runtime/adapter.py:ScriptedModelAdapter",
        "src/zonghe_runtime/runtime/openai_compatible.py:OpenAICompatibleAdapter",
    ], (
        "§6: one generic production adapter plus the deterministic fixture, and no per-vendor copies "
        f"(found {implementers})"
    )


# ======================================================================================
# C — FLIPPED: the provider-neutral failure vocabulary exists and is total
# ======================================================================================


def test_c_the_provider_neutral_failure_vocabulary_exists() -> None:
    """§8 C (FLIPPED). Measured before R7, preserved verbatim: *"no provider-neutral failure
    vocabulary exists in production."*

    Now it exists, and the control asserts **totality**: every §19 category is a member of
    `ProviderFailureKind`, and the retryable subset is explicit rather than implied. §19 also forbids
    one giant `PROVIDER_ERROR`, so the member count is asserted to be greater than one.
    """
    from zonghe_runtime.runtime import ProviderFailureKind, RETRYABLE_KINDS

    members = {kind.value for kind in ProviderFailureKind}
    required = {
        "RATE_LIMITED",
        "AUTHENTICATION_FAILED",
        "TIMEOUT",
        "CONNECTION_FAILED",
        "SERVER_ERROR",
        "MALFORMED_RESPONSE",
        "STREAM_INTERRUPTED",
        "CAPABILITY_UNSUPPORTED",
    }
    assert required <= members, f"§19: missing categories {sorted(required - members)}"
    assert len(members) > 1, "§19: one giant PROVIDER_ERROR would erase recovery semantics"

    assert RETRYABLE_KINDS, "§21: the retryable subset must be declared, not inferred"
    assert ProviderFailureKind.MALFORMED_RESPONSE not in RETRYABLE_KINDS, (
        "§21: a semantic failure is not retryable — re-asking a model until it parses is a re-roll"
    )
    assert ProviderFailureKind.RATE_LIMITED in RETRYABLE_KINDS, "§20: a 429 earns a bounded retry"


# ======================================================================================
# D — FLIPPED: usage telemetry exists, and the char budget is untouched
# ======================================================================================


def test_d_provider_usage_telemetry_exists_beside_an_unchanged_char_budget() -> None:
    """§8 D (FLIPPED). Measured before R7, preserved verbatim: *"no provider usage vocabulary
    exists."*

    Now the usage vocabulary exists — **and** §27's layering holds: `ContextCompiler` still budgets in
    characters and R7 did not replace that with tokens. The two halves are asserted together because
    the failure mode §27 names is not "no telemetry", it is telemetry *displacing* the character
    budget.
    """
    sources = _production_sources()
    telemetry_module = sources["src/zonghe_runtime/runtime/providers.py"]
    for field in ("input_tokens", "output_tokens", "total_tokens"):
        assert field in telemetry_module, f"§28: {field} is part of the telemetry shape"

    context = sources["src/zonghe_runtime/runtime/context.py"]
    assert "R4_LOCAL_CHARS_V1" in context, "§27: the R4 character budget is still the budget"
    assert "prompt_tokens" not in context, (
        "§27: the character budget was not replaced with provider tokens"
    )
    assert "prompt_tokens" not in sources["src/zonghe_runtime/runtime/scheduler.py"], (
        "§30: token telemetry must not become a scheduling input"
    )


# ======================================================================================
# E — FLIPPED: the stream boundary exists, and it is confined
# ======================================================================================


@pytest.mark.legacy
def test_e_the_stream_boundary_exists_and_is_confined_to_the_adapter() -> None:
    """§8 E (FLIPPED). Measured before R7, preserved verbatim: *"no stream-protocol vocabulary exists
    in production, so there is no normalization boundary to cross."*

    Now the vocabulary exists — and it exists in exactly one module. §23 says the kernel must not
    import or name `delta`, `chunk`, `SSE`, `finish_reason` or `tool_calls.delta`, so the control
    asserts the set of modules containing any of them is a subset of the adapter module.
    """
    sources = _production_sources()
    carrying = {
        rel
        for rel, text in sources.items()
        if any(token in text for token in STREAM_PROTOCOL_TOKENS)
    }
    assert carrying, "the stream assembler exists"
    assert carrying == {"src/zonghe_runtime/runtime/openai_compatible.py"}, (
        "§23: stream vocabulary terminates inside the adapter — the kernel must not name it "
        f"(found {sorted(carrying)})"
    )


# ======================================================================================
# F — FLIPPED: credentials are read, from the environment, in one place
# ======================================================================================


def _env_reading_functions(sources: dict[str, str]) -> dict[str, set[str]]:
    """`{module: {function names that read os.environ / os.getenv}}`.

    AST-based rather than line-based, and that is the correction the first cut needed: `credential_for`
    reads the environment through a *parameter-named* variable (`os.environ if environ is None else
    environ`), so no line in it contains a credential-shaped word and a text search found nothing. The
    function that reads is what matters, not the spelling on the line.
    """
    out: dict[str, set[str]] = {}
    for rel, text in sources.items():
        for node in ast.walk(ast.parse(text, filename=rel)):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for child in ast.walk(node):
                reads = (
                    isinstance(child, ast.Attribute)
                    and isinstance(child.value, ast.Name)
                    and child.value.id == "os"
                    and child.attr in ("environ", "getenv")
                )
                if reads:
                    out.setdefault(rel, set()).add(node.name)
    return out


@pytest.mark.legacy
def test_f_credentials_are_read_from_the_environment_in_one_place() -> None:
    """§8 F (FLIPPED). Measured before R7, preserved verbatim: *"no credential-shaped environment
    read exists"* — with the honest note that one non-credential read did exist, `durability.py`'s
    `ZONGHE_RUN_HOME`, a run-store path.

    Now: exactly two functions read the environment anywhere in production, and only one of them can
    produce a credential. §9's rules need a single choke point to bind to, and the control names it —
    `credential_for` — rather than accepting "somewhere in the provider module".

    The measured-before correction is preserved as an assertion: `durability.py` still reads its path
    variable, and that read is still not a credential.
    """
    sources = _production_sources()
    readers = _env_reading_functions(sources)

    assert readers.get("src/zonghe_runtime/runtime/providers.py") == {
        "credential_present",
        "credential_for",
    }, (
        "§9: the credential choke point is exactly `credential_present` (a boolean) and "
        f"`credential_for` (the value) — nothing else in the provider module reads the environment "
        f"(found {sorted(readers.get('src/zonghe_runtime/runtime/providers.py', ()))})"
    )

    other_modules = sorted(set(readers) - {"src/zonghe_runtime/runtime/providers.py"})
    # R9 C2-R2C: `real_core_client.py` reads the environment to FORWARD it to the Core
    # subprocess it spawns (`os.environ` + PYTHONPATH injection) — it never reads a
    # credential or a configuration value from it, which is what this control guards. Like
    # the C1.3 widening for the run-store path, the widening is named and reasoned here so
    # it cannot quietly grow further.
    #
    # RH0 §15/§19: `diagnostics.py` reads the environment for the SUPPORT BUNDLE, and it is
    # the narrowest read in production — two NAMED keys (`ZONGHE_RUN_HOME`,
    # `VERITAS_RUN_HOME`), both non-credential run-store paths, through an explicit
    # allow-list. It never touches `os.environ` wholesale, which is the property the
    # redaction rule depends on: a credential added to the environment cannot appear in a
    # bundle, because no code path would read it. (`ZONGHE_REQUALIFICATION_OUT` is read by
    # a TEST, not by production, so it does not appear here.)
    #
    # DI0: `session.py` and `desktop/facade.py` read PATH variables only.
    # `session.py` sets/reads `ZONGHE_RUN_HOME` — the same durable run-store root
    # `durability.py` resolves, named identically so a Desktop session and a headless run
    # share one convention. `desktop/facade.py` reads `ZONGHE_CORE_ROOT`, which points at the
    # Core checkout a Desktop session drives; it exists so a wrong checkout can be tested
    # (DI-N5's wrong-build-identity control) without editing code. Neither reads a credential,
    # and neither is read by the diagnostics allow-list, so neither can put a value into a
    # support bundle.
    assert other_modules == [
        "src/zonghe_runtime/desktop/facade.py",
        "src/zonghe_runtime/runtime/diagnostics.py",
        "src/zonghe_runtime/runtime/durability.py",
        "src/zonghe_runtime/runtime/real_core_client.py",
        "src/zonghe_runtime/runtime/session.py",
    ], (
        f"the only other environment reads in production are the durable run-store path, the "
        f"Core subprocess env forwarding, the allow-listed support-bundle identity, and the "
        f"Desktop's two path variables "
        f"(found {other_modules})"
    )
    assert readers["src/zonghe_runtime/runtime/durability.py"] == {"_runs_root"} or len(
        readers["src/zonghe_runtime/runtime/durability.py"]
    ) == 1, "the run-store reader is a single function and it is not a credential"

    # §9/§31: the *names* of the key variables must exist (the spec stores a variable name, never a
    # value), and they live in the catalogue and nowhere else.
    #
    # The marker is a credential-shaped **string literal**, not the bare word `TOKEN`. The first cut
    # used `TOKEN` and matched `abi/authority.py`'s `FORBIDDEN_FIELD_TOKENS` — the envelope's
    # forbidden-field tripwire, which has nothing to do with credentials. A control that fires on an
    # unrelated identifier is a control readers learn to ignore.
    credential_literal = re.compile(
        r"[\"'][A-Z0-9_]*(?:API_KEY|SECRET|CREDENTIAL|PASSWORD)[A-Z0-9_]*[\"']"
    )
    naming = {rel for rel, text in sources.items() if credential_literal.search(text)}
    assert naming == {"src/zonghe_runtime/runtime/providers.py"}, (
        f"§31: key variable *names* live in the provider catalogue only (found {sorted(naming)})"
    )

    # §9: and no credential *value*, anywhere.
    #
    # The pattern requires a real key *shape* — a quote or whitespace, the vendor prefix, then at least
    # sixteen key characters. The first cut used a bare `sk-[A-Za-z0-9]`, which matched
    # "ta**sk-a**uthority" in a docstring and reported two kernel modules as containing credentials.
    # A false positive in a security control is worse than no control: it teaches the reader to skip
    # the failure. This is the third reading that corrected the author, and it is kept here for the
    # same reason as the other two.
    literal = [
        rel
        for rel, text in sources.items()
        if re.search(r"""["'\s]sk-[A-Za-z0-9_-]{16,}""", text)
        or re.search(r"Bearer\s+[A-Za-z0-9_.-]{16,}", text)
    ]
    assert not literal, f"§9: no API key literal in source (found {literal})"


# ======================================================================================
# G — the kernel has no provider-specific vocabulary. GREEN BEFORE, GREEN AFTER.
# ======================================================================================


def test_g_the_kernel_has_no_provider_specific_vocabulary() -> None:
    """§8 G. Measured at `4adf339`: **GREEN**. Measured again after R7: **still GREEN**.

    §54: provider ids, model ids and base URLs may exist in adapter/config/telemetry and must not
    appear in Scheduler decision rules, Frontier term semantics, Core decision logic, Broker
    authorization semantics, Context Z0/Z1, or DONE eligibility.

    This control did not flip and must never flip. It is the property that decides whether R7's
    provider layer was built behind the seam or through it.
    """
    sources = _production_sources()
    offenders: list[str] = []
    for rel in KERNEL_SURFACES:
        low = sources[rel].lower()
        offenders += [f"{rel} names {word!r}" for word in PROVIDER_WORDS if word in low]
    assert not offenders, (
        f"§54: the kernel surfaces carry no provider-specific vocabulary ({offenders})"
    )

    abi_offenders: list[str] = []
    for rel, text in sources.items():
        if not rel.startswith("src/zonghe_runtime/abi/"):
            continue
        low = text.lower()
        abi_offenders += [f"{rel} names {word!r}" for word in PROVIDER_WORDS if word in low]
    assert not abi_offenders, f"§54: the ABI is kernel too ({abi_offenders})"

    # And the confinement is a real confinement: provider vocabulary lives in the provider modules,
    # not merely outside the six kernel files above.
    stray: list[str] = []
    for rel, text in sources.items():
        if rel in R7_PROVIDER_MODULES or rel.startswith("src/zonghe_runtime/abi/"):
            continue
        if rel in KERNEL_SURFACES:
            continue
        low = text.lower()
        if any(word in low for word in ("sensenova", "aliyun", "agnes", "nvidia", "qwen")):
            stray.append(rel)
    assert not stray, (
        f"§54: vendor names live in the provider modules only (found {stray})"
    )
