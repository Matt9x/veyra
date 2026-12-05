"""TB-M3 capability registry tests (R01–R25).

Each test pins one frozen M3 rule: deterministic insertion/dedupe, frozen
capability indexing, UNMAPPED evidence, deterministic queries, source/tool
failure containment, order independence, the no-ranking structural contract, and
the M3-scoped hygiene boundary.
"""

import ast
import random
from pathlib import Path

import pytest

import toolbridge
from toolbridge.domain.errors import ErrorCode
from toolbridge.domain.models import (
    Availability,
    AvailabilityReason,
    AvailabilityStatus,
    BindingOrigin,
    CapabilityBinding,
    NormalizationStatus,
    RawFormat,
    SchemaBlock,
    SourceType,
    ToolDescriptor,
    ToolSource,
)
from toolbridge.domain.toolid import build_tool_id
from toolbridge.normalization import InputCategory, normalize_schema
from toolbridge.registry import (
    CAPABILITY_VOCABULARY,
    KNOWN_CAPABILITIES,
    CapabilityRegistry,
    IssueScope,
    SourceKey,
    SourceStatus,
    SourceStatusRecord,
    UnmappedCapability,
    canonical_capability,
    is_known_capability,
)

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = PROJECT_ROOT / "src" / "toolbridge"
REGISTRY_SOURCE_ROOT = SRC_ROOT / "registry"

FROZEN_VOCABULARY = (
    "fs.read",
    "fs.write",
    "git.inspect",
    "git.modify",
    "shell.execute",
    "python.execute",
    "node.execute",
    "browser.navigate",
    "search.web",
    "net.http",
    "mcp.tool_invoke",
)


# --- fixtures --------------------------------------------------------------


def _tool_id(source_type, source_id, canonical_name):
    return build_tool_id(source_type, source_id, canonical_name)


def _descriptor(
    *,
    source_type="cli",
    source_id="local",
    name="read",
    description="Read files",
    capabilities=(),
    input_schema=None,
    availability=None,
):
    source = ToolSource(source_type=source_type, source_id=source_id)
    return ToolDescriptor(
        tool_id=_tool_id(source.source_type, source.source_id, name),
        canonical_name=name,
        source=source,
        description=description,
        input_schema=input_schema,
        capabilities=[
            CapabilityBinding(
                capability=capability,
                binding_origin="ADAPTER_DEFAULT",
                evidence="adapter:cli",
            )
            for capability in capabilities
        ],
        availability=availability if availability is not None else Availability(),
    )


def _candidate_set():
    """A mixed set exercising collisions, unknowns, and multiple sources."""

    return [
        _descriptor(source_id="alpha", name="read", capabilities=["fs.read"]),
        _descriptor(
            source_id="alpha",
            name="write",
            capabilities=["fs.write", "not.a.capability"],
        ),
        _descriptor(source_type="mcp", source_id="beta", name="read", capabilities=["fs.read"]),
        _descriptor(source_type="mcp", source_id="beta", name="fetch", capabilities=["net.http"]),
        # intra-source collision on the exact same tool_id
        _descriptor(source_id="gamma", name="dup", capabilities=["fs.read"], description="aaa"),
        _descriptor(source_id="gamma", name="dup", capabilities=["fs.read"], description="zzz"),
        _descriptor(source_id="delta", name="noise", capabilities=["nope.one", "nope.two"]),
    ]


# --- R01 empty registry ----------------------------------------------------


def test_r01_empty_registry_is_deterministic():
    for registry in (CapabilityRegistry(), CapabilityRegistry([])):
        assert registry.all_tools() == ()
        assert registry.source_status() == ()
        assert registry.unmapped_capabilities() == ()
        assert registry.issues() == ()
        for capability in CAPABILITY_VOCABULARY:
            assert registry.tools_by_capability(capability) == ()
        assert registry.capabilities_of("tb:cli:local:read") == ()


# --- R02 single descriptor -------------------------------------------------


def test_r02_single_descriptor_is_indexed_verbatim():
    descriptor = _descriptor(capabilities=["fs.read"])
    registry = CapabilityRegistry([descriptor])

    assert registry.all_tools() == (descriptor,)
    assert registry.all_tools()[0] is descriptor
    assert registry.tools_by_capability("fs.read") == (descriptor,)
    assert registry.capabilities_of(descriptor.tool_id) == ("fs.read",)


# --- R03 / R04 deterministic tool ordering ---------------------------------


def test_r03_enumeration_order_does_not_change_query_results():
    descriptors = _candidate_set()
    forward = CapabilityRegistry(descriptors)
    backward = CapabilityRegistry(list(reversed(descriptors)))

    assert forward.all_tools() == backward.all_tools()
    assert forward.source_status() == backward.source_status()
    assert forward.unmapped_capabilities() == backward.unmapped_capabilities()
    assert forward.issues() == backward.issues()
    for capability in CAPABILITY_VOCABULARY:
        assert forward.tools_by_capability(capability) == backward.tools_by_capability(
            capability
        )


def test_r04_all_tools_sorted_by_tool_id():
    registry = CapabilityRegistry(_candidate_set())
    ids = [descriptor.tool_id for descriptor in registry.all_tools()]

    assert ids == sorted(ids)
    assert ids == sorted(set(ids))  # one survivor per tool_id


# --- R05 / R06 capability query -------------------------------------------


def test_r05_tools_by_capability_is_exact_match_only():
    reader = _descriptor(source_id="alpha", name="read", capabilities=["fs.read"])
    writer = _descriptor(source_id="alpha", name="write", capabilities=["fs.write"])
    registry = CapabilityRegistry([reader, writer])

    assert registry.tools_by_capability("fs.read") == (reader,)
    assert registry.tools_by_capability("fs.write") == (writer,)
    assert registry.tools_by_capability("git.inspect") == ()


def test_r06_tools_by_capability_sorted_by_tool_id():
    first = _descriptor(source_id="aaa", name="zulu", capabilities=["fs.read"])
    second = _descriptor(source_id="zzz", name="alpha", capabilities=["fs.read"])
    registry = CapabilityRegistry([first, second])

    ids = [descriptor.tool_id for descriptor in registry.tools_by_capability("fs.read")]
    assert ids == sorted(ids) == [first.tool_id, second.tool_id]


def test_no_capability_is_ever_inferred_from_names_or_schema():
    descriptor = _descriptor(
        name="fs_read_file",
        description="Read a file from the filesystem using fs.read semantics",
        capabilities=(),
        input_schema=SchemaBlock(
            normalization_status="NORMALIZED",
            normalized={"type": "object"},
            raw_format=RawFormat.JSON,
        ),
    )
    registry = CapabilityRegistry([descriptor])

    assert registry.all_tools() == (descriptor,)
    assert registry.capabilities_of(descriptor.tool_id) == ()
    for capability in CAPABILITY_VOCABULARY:
        assert registry.tools_by_capability(capability) == ()
    assert registry.unmapped_capabilities() == ()
    assert registry.issues() == ()


# --- R07 capabilities_of ---------------------------------------------------


def test_r07_capabilities_of_is_sorted_and_deterministic():
    descriptor = _descriptor(
        capabilities=["net.http", "fs.read", "git.inspect", "fs.write"]
    )
    registry = CapabilityRegistry([descriptor])

    assert registry.capabilities_of(descriptor.tool_id) == (
        "fs.read",
        "fs.write",
        "git.inspect",
        "net.http",
    )
    assert registry.capabilities_of("tb:cli:absent:tool") == ()


# --- R08 cross-source identical canonical names ---------------------------


def test_r08_same_canonical_name_from_two_sources_both_survive():
    alpha = _descriptor(source_id="alpha", name="read", capabilities=["fs.read"])
    beta = _descriptor(source_id="beta", name="read", capabilities=["fs.read"])

    assert alpha.tool_id != beta.tool_id
    registry = CapabilityRegistry([alpha, beta])

    assert registry.all_tools() == (alpha, beta)
    assert registry.tools_by_capability("fs.read") == (alpha, beta)
    assert registry.issues() == ()
    assert {record.status for record in registry.source_status()} == {SourceStatus.OK}


# --- R09 / R10 / R11 duplicate containment --------------------------------


def test_r09_intra_source_duplicate_records_duplicate_id_and_degrades_source():
    first = _descriptor(source_id="local", name="dup", capabilities=["fs.read"], description="aaa")
    second = _descriptor(source_id="local", name="dup", capabilities=["fs.read"], description="zzz")
    assert first.tool_id == second.tool_id

    registry = CapabilityRegistry([first, second])

    assert len(registry.all_tools()) == 1
    issues = registry.issues()
    assert len(issues) == 1
    assert issues[0].code is ErrorCode.DUPLICATE_ID
    assert issues[0].scope is IssueScope.TOOL
    assert issues[0].tool_id == first.tool_id
    assert issues[0].source_id == "local"

    (record,) = registry.source_status()
    assert record.status is SourceStatus.PARTIAL
    assert record.tool_count == 1
    assert record.issue_count == 1


def test_r10_duplicate_survivor_is_independent_of_input_order():
    first = _descriptor(source_id="local", name="dup", capabilities=["fs.read"], description="aaa")
    second = _descriptor(source_id="local", name="dup", capabilities=["fs.read"], description="zzz")

    forward = CapabilityRegistry([first, second])
    backward = CapabilityRegistry([second, first])

    assert forward.all_tools() == backward.all_tools()
    assert forward.all_tools()[0].description == "aaa"  # canonical-byte first
    assert forward.issues() == backward.issues()
    assert forward.source_status() == backward.source_status()


def test_r11_conflicting_duplicate_metadata_yields_canonical_survivor():
    variants = [
        _descriptor(source_id="local", name="dup", capabilities=["fs.read"], description=text)
        for text in ("zzz", "mmm", "aaa")
    ]

    survivors = set()
    for seed in range(6):
        shuffled = list(variants)
        random.Random(seed).shuffle(shuffled)
        registry = CapabilityRegistry(shuffled)
        survivors.add(registry.all_tools()[0].description)
        assert [issue.code for issue in registry.issues()] == [ErrorCode.DUPLICATE_ID]
        assert registry.source_status()[0].status is SourceStatus.PARTIAL

    assert survivors == {"aaa"}


def test_exact_duplicate_descriptors_collapse_deterministically():
    first = _descriptor(source_id="local", name="dup", capabilities=["fs.read"])
    second = _descriptor(source_id="local", name="dup", capabilities=["fs.read"])

    registry = CapabilityRegistry([second, first])

    assert registry.all_tools() == (first,)
    assert [issue.code for issue in registry.issues()] == [ErrorCode.DUPLICATE_ID]


# --- R12 frozen vocabulary -------------------------------------------------


def test_r12_every_frozen_capability_indexes_normally():
    assert CAPABILITY_VOCABULARY == FROZEN_VOCABULARY
    assert len(CAPABILITY_VOCABULARY) == 11
    assert KNOWN_CAPABILITIES == frozenset(FROZEN_VOCABULARY)

    descriptors = [
        _descriptor(source_id="s", name=f"tool{i}", capabilities=[capability])
        for i, capability in enumerate(CAPABILITY_VOCABULARY)
    ]
    registry = CapabilityRegistry(descriptors)

    assert len(registry.all_tools()) == 11
    assert registry.unmapped_capabilities() == ()
    for descriptor in descriptors:
        (capability,) = registry.capabilities_of(descriptor.tool_id)
        assert registry.tools_by_capability(capability) == (descriptor,)
        assert is_known_capability(capability)
        assert canonical_capability(capability) == capability


# --- R13 / R14 unknown capabilities ---------------------------------------


def test_r13_unknown_capability_is_unmapped_evidence_and_never_indexed():
    descriptor = _descriptor(
        source_id="local", name="read", capabilities=["fs.read", "totally.unknown"]
    )
    registry = CapabilityRegistry([descriptor])

    # Not indexed...
    assert registry.tools_by_capability("totally.unknown") == ()
    assert registry.capabilities_of(descriptor.tool_id) == ("fs.read",)
    # ...but visible as evidence.
    (unmapped,) = registry.unmapped_capabilities()
    assert isinstance(unmapped, UnmappedCapability)
    assert unmapped.source_type is SourceType.CLI
    assert unmapped.source_id == "local"
    assert unmapped.tool_id == descriptor.tool_id
    assert unmapped.capability == "totally.unknown"
    assert unmapped.binding_origin is BindingOrigin.ADAPTER_DEFAULT
    assert unmapped.evidence == "adapter:cli"

    # The frozen vocabulary is never widened.
    assert "totally.unknown" not in KNOWN_CAPABILITIES
    assert CAPABILITY_VOCABULARY == FROZEN_VOCABULARY

    (record,) = registry.source_status()
    assert record.status is SourceStatus.PARTIAL
    assert record.unmapped_count == 1


def test_r14_unknown_query_capability_never_fuzzy_matches():
    descriptor = _descriptor(source_id="local", name="read", capabilities=["fs.read"])
    registry = CapabilityRegistry([descriptor])

    for query in (
        "fs.READ",
        "FS.READ",
        "fs.read ",
        " fs.read",
        "fs",
        "read",
        "fs.read_file",
        "fs.readonly",
        "git",
        "",
        "fs.read\n",
    ):
        assert registry.tools_by_capability(query) == (), query

    # A known-but-absent capability is also a deterministic empty result.
    assert registry.tools_by_capability("mcp.tool_invoke") == ()
    assert registry.tools_by_capability("fs.read") == (descriptor,)
    assert canonical_capability("fs.READ") is None
    assert canonical_capability("fs.read") == "fs.read"


# --- R15 / R16 failure isolation ------------------------------------------


def test_r15_one_bad_source_does_not_block_a_good_source():
    good = _descriptor(source_id="good", name="read", capabilities=["fs.read"])
    registry = CapabilityRegistry(
        [good],
        failed_sources=[("cli", "broken")],
        skipped_sources=[SourceKey(source_type="mcp", source_id="deferred")],
    )

    # The good source stays fully queryable.
    assert registry.tools_by_capability("fs.read") == (good,)
    assert registry.all_tools() == (good,)

    statuses = {
        (record.source_type.value, record.source_id): record.status
        for record in registry.source_status()
    }
    assert statuses == {
        ("cli", "broken"): SourceStatus.FAILED,
        ("cli", "good"): SourceStatus.OK,
        ("mcp", "deferred"): SourceStatus.SKIPPED,
    }

    # Source-level failure is structured evidence, not a swallowed exception.
    (issue,) = registry.issues()
    assert issue.code is ErrorCode.SOURCE_UNAVAILABLE
    assert issue.scope is IssueScope.SOURCE
    assert issue.source_id == "broken"
    assert issue.tool_id is None


def test_r16_one_bad_tool_does_not_erase_unrelated_valid_tools():
    colliding_a = _descriptor(
        source_id="local", name="dup", capabilities=["fs.read"], description="aaa"
    )
    colliding_b = _descriptor(
        source_id="local", name="dup", capabilities=["fs.read"], description="zzz"
    )
    sibling = _descriptor(source_id="local", name="good", capabilities=["fs.write"])
    noisy = _descriptor(source_id="local", name="noise", capabilities=["nope.one", "nope.two"])

    registry = CapabilityRegistry([colliding_a, colliding_b, sibling, noisy])
    ids = [descriptor.tool_id for descriptor in registry.all_tools()]

    assert sibling.tool_id in ids  # unrelated valid tool survives
    assert noisy.tool_id in ids  # unknown-capability tool is never dropped
    assert ids.count(colliding_a.tool_id) == 1  # collision collapsed, not erased
    assert registry.tools_by_capability("fs.write") == (sibling,)
    assert registry.capabilities_of(noisy.tool_id) == ()
    assert [issue.code for issue in registry.issues()] == [ErrorCode.DUPLICATE_ID]
    assert registry.source_status()[0].tool_count == 3


def test_r16a_unmapped_evidence_survives_a_discarded_duplicate():
    """An unknown capability that exists only on a discarded duplicate survives.

    Registered-tool semantics still come from the deterministic survivor alone,
    but UNMAPPED evidence is collected from *all* submitted candidates, so the
    observation is preserved rather than silently discarded.
    """

    survivor = _descriptor(
        source_id="local", name="dup", capabilities=["fs.read"], description="aaa"
    )
    discarded = _descriptor(
        source_id="local", name="dup", capabilities=["vendor.magic"], description="zzz"
    )
    assert survivor.tool_id == discarded.tool_id

    for candidates in ([survivor, discarded], [discarded, survivor]):
        registry = CapabilityRegistry(candidates)

        assert registry.all_tools() == (survivor,)
        assert registry.tools_by_capability("fs.read") == (survivor,)
        assert registry.tools_by_capability("vendor.magic") == ()
        assert registry.capabilities_of(survivor.tool_id) == ("fs.read",)
        assert [issue.code for issue in registry.issues()] == [ErrorCode.DUPLICATE_ID]

        (unmapped,) = registry.unmapped_capabilities()
        assert unmapped.capability == "vendor.magic"
        assert unmapped.source_id == "local"
        assert unmapped.tool_id == survivor.tool_id
        assert unmapped.binding_origin is BindingOrigin.ADAPTER_DEFAULT
        assert "vendor.magic" not in KNOWN_CAPABILITIES

        (record,) = registry.source_status()
        assert record.status is SourceStatus.PARTIAL
        assert record.tool_count == 1
        assert record.issue_count == 1
        assert record.unmapped_count == 1

    forward = CapabilityRegistry([survivor, discarded])
    backward = CapabilityRegistry([discarded, survivor])
    assert forward.all_tools() == backward.all_tools()
    assert forward.unmapped_capabilities() == backward.unmapped_capabilities()
    assert forward.source_status() == backward.source_status()
    assert forward.issues() == backward.issues()


def test_r16b_exact_duplicate_unmapped_evidence_is_deduplicated():
    """Resubmitting an identical descriptor must not multiply UNMAPPED records."""

    first = _descriptor(source_id="local", name="noise", capabilities=["vendor.magic"])
    second = _descriptor(source_id="local", name="noise", capabilities=["vendor.magic"])

    registry = CapabilityRegistry([first, second, first, second])

    assert len(registry.all_tools()) == 1
    (unmapped,) = registry.unmapped_capabilities()
    assert unmapped.capability == "vendor.magic"
    assert registry.source_status()[0].unmapped_count == 1

    # Dedupe uses the full semantic key, so the same unknown name observed with a
    # distinct binding origin / evidence is a distinct observation and is kept.
    operator_origin = ToolDescriptor(
        tool_id=first.tool_id,
        canonical_name="noise",
        source=first.source,
        capabilities=[
            CapabilityBinding(
                capability="vendor.magic",
                binding_origin="OPERATOR_MAP",
                evidence="operator:map",
            )
        ],
    )
    registry = CapabilityRegistry([first, operator_origin])
    assert len(registry.unmapped_capabilities()) == 2
    assert {item.binding_origin for item in registry.unmapped_capabilities()} == {
        BindingOrigin.ADAPTER_DEFAULT,
        BindingOrigin.OPERATOR_MAP,
    }


def test_non_descriptor_candidate_fails_closed():
    from toolbridge.domain.errors import DomainError

    for bad in ({"tool_id": "x"}, None, "tb:cli:local:read"):
        with pytest.raises(DomainError) as exc_info:
            CapabilityRegistry([bad])
        assert exc_info.value.code is ErrorCode.CONFIG_INVALID

    with pytest.raises(DomainError) as exc_info:
        CapabilityRegistry(
            [], failed_sources=[("cli", "x")], skipped_sources=[("cli", "x")]
        )
    assert exc_info.value.code is ErrorCode.CONFIG_INVALID

    with pytest.raises(DomainError) as exc_info:
        CapabilityRegistry([_descriptor(source_id="local")], failed_sources=[("cli", "local")])
    assert exc_info.value.code is ErrorCode.CONFIG_INVALID


# --- R17 source_status ----------------------------------------------------


def test_r17_source_status_is_sorted_by_source_type_then_source_id():
    registry = CapabilityRegistry(
        [
            _descriptor(source_type="mcp", source_id="aaa", name="t1"),
            _descriptor(source_type="cli", source_id="zzz", name="t2"),
            _descriptor(source_type="cli", source_id="aaa", name="t3"),
            _descriptor(source_type="native", source_id="aaa", name="t4"),
        ],
        failed_sources=[("mcp", "zzz")],
        skipped_sources=[("cli", "mmm")],
    )

    keys = [(record.source_type.value, record.source_id) for record in registry.source_status()]
    assert keys == sorted(keys)
    assert keys == [
        ("cli", "aaa"),
        ("cli", "mmm"),
        ("cli", "zzz"),
        ("mcp", "aaa"),
        ("mcp", "zzz"),
        ("native", "aaa"),
    ]
    for record in registry.source_status():
        assert isinstance(record, SourceStatusRecord)
        assert isinstance(record.status, SourceStatus)


# --- R18 immutability -----------------------------------------------------


def test_r18_returned_collections_cannot_mutate_registry_internals():
    descriptors = _candidate_set()
    registry = CapabilityRegistry(descriptors)

    for collection in (
        registry.all_tools(),
        registry.source_status(),
        registry.unmapped_capabilities(),
        registry.issues(),
        registry.tools_by_capability("fs.read"),
        registry.capabilities_of(registry.all_tools()[0].tool_id),
    ):
        assert isinstance(collection, tuple)

    with pytest.raises(TypeError):
        registry.all_tools()[0] = None
    with pytest.raises(TypeError):
        registry._tools = ()
    with pytest.raises(TypeError):
        del registry._tools

    # Mutating the caller's input after construction cannot reach registry state.
    before = registry.all_tools()
    descriptors.append(_descriptor(source_id="late", name="added"))
    descriptors.clear()
    assert registry.all_tools() == before

    # Query results are stable across repeated calls.
    assert registry.all_tools() is registry.all_tools()
    assert registry.tools_by_capability("fs.read") == registry.tools_by_capability("fs.read")


# --- R19 / R20 stored evidence is untouched -------------------------------


def test_r19_m2_schema_block_is_stored_unchanged():
    result = normalize_schema(
        {"type": "string", "pattern": "^[A-Z]+$"}, InputCategory.MAPPING
    )
    block = result.schema_block
    assert block.normalization_status is NormalizationStatus.LOSSY

    registry = CapabilityRegistry([_descriptor(input_schema=block)])
    stored = registry.all_tools()[0].input_schema

    assert stored == block
    # M3 never re-runs normalization or reinterprets the status.
    assert stored.normalization_status is NormalizationStatus.LOSSY
    assert stored.unsupported_keywords == ("/pattern",)
    assert stored.raw_digest == block.raw_digest
    assert stored.raw_format is RawFormat.JSON

    # INVALID / UNSUPPORTED stay exactly as M2 produced them.
    invalid = normalize_schema('{"type": "string",', InputCategory.DECLARED_JSON_TEXT)
    unsupported = normalize_schema("freeform text", InputCategory.FREEFORM_TEXT)
    registry = CapabilityRegistry(
        [
            _descriptor(source_id="i", name="a", input_schema=invalid.schema_block),
            _descriptor(source_id="u", name="b", input_schema=unsupported.schema_block),
        ]
    )
    statuses = {
        descriptor.input_schema.normalization_status
        for descriptor in registry.all_tools()
    }
    assert statuses == {NormalizationStatus.INVALID, NormalizationStatus.UNSUPPORTED}
    for descriptor in registry.all_tools():
        assert descriptor.input_schema.normalized is None


def test_r20_availability_evidence_is_stored_unchanged_and_never_probed():
    unprobed = Availability(
        availability_status=AvailabilityStatus.UNKNOWN,
        reason=AvailabilityReason.NOT_PROBED,
    )
    registry = CapabilityRegistry([_descriptor(availability=unprobed)])
    stored = registry.all_tools()[0].availability

    assert stored == unprobed
    assert stored.availability_status is AvailabilityStatus.UNKNOWN
    assert stored.reason is AvailabilityReason.NOT_PROBED

    unavailable = Availability(
        availability_status=AvailabilityStatus.UNAVAILABLE,
        reason=AvailabilityReason.PROBE_TIMEOUT,
    )
    registry = CapabilityRegistry([_descriptor(source_id="b", availability=unavailable)])
    assert registry.all_tools()[0].availability == unavailable


# --- R21 / I02 replay determinism -----------------------------------------


def test_r21_i02_shuffled_input_replay_yields_equal_registry_state():
    candidates = _candidate_set()
    baseline = CapabilityRegistry(candidates)
    assert baseline.all_tools()

    for seed in range(12):
        shuffled = list(candidates)
        random.Random(seed).shuffle(shuffled)
        registry = CapabilityRegistry(shuffled)

        assert registry.all_tools() == baseline.all_tools()
        assert registry.source_status() == baseline.source_status()
        assert registry.unmapped_capabilities() == baseline.unmapped_capabilities()
        assert registry.issues() == baseline.issues()
        for capability in CAPABILITY_VOCABULARY:
            assert registry.tools_by_capability(capability) == baseline.tools_by_capability(
                capability
            )
        for descriptor in baseline.all_tools():
            assert registry.capabilities_of(descriptor.tool_id) == baseline.capabilities_of(
                descriptor.tool_id
            )


# --- R22 / I09 no ranking or selection ------------------------------------


RANKING_TOKENS = ("rank", "score", "best", "choose", "select", "prefer", "recommend")

FORBIDDEN_SELECTION_NAMES = (
    "best_tool",
    "rank_tools",
    "select_tool",
    "preferred_tool",
    "recommend_tool",
    "choose_tool",
    "score_tool",
)


def _collect_public_names(body, names, *, recurse_classes):
    """Collect public names from module-level and class-level statements only.

    Local variables and nested implementation detail are not public surface, so
    they are deliberately excluded — the contract is about the *public* registry
    API, not about every identifier in the file.
    """

    for node in body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if not node.name.startswith("_"):
                names.add(node.name)
            if recurse_classes and isinstance(node, ast.ClassDef):
                _collect_public_names(node.body, names, recurse_classes=False)
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                if isinstance(target, ast.Name) and not target.id.startswith("_"):
                    names.add(target.id)


def _public_names_in_registry_sources():
    names = set()
    for py_file in sorted(REGISTRY_SOURCE_ROOT.rglob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        _collect_public_names(tree.body, names, recurse_classes=True)
    return names


def test_r22_i09_registry_exposes_no_ranking_or_selection_authority():
    import toolbridge.registry as registry_package

    public_names = _public_names_in_registry_sources()
    assert public_names, "registry sources were not scanned"

    offenders = sorted(
        name
        for name in public_names
        if any(token in name.lower() for token in RANKING_TOKENS)
    )
    assert not offenders, f"ranking/selection surface found: {offenders}"

    exported_offenders = sorted(
        name
        for name in registry_package.__all__
        if any(token in name.lower() for token in RANKING_TOKENS)
    )
    assert not exported_offenders, f"ranking/selection export found: {exported_offenders}"

    registry = CapabilityRegistry(_candidate_set())
    for name in FORBIDDEN_SELECTION_NAMES:
        assert not hasattr(registry, name), f"registry must not expose {name}"

    # Ordering is serialization order, not preference order: the capability
    # query result is exactly tool_id-sorted.
    ids = [descriptor.tool_id for descriptor in registry.tools_by_capability("fs.read")]
    assert ids == sorted(ids)


# --- R23 root public API --------------------------------------------------


def test_r23_root_public_api_is_unchanged():
    assert set(toolbridge.__all__) == {
        "__version__",
        "PACKAGE_VERSION",
        "DESCRIPTOR_SCHEMA_VERSION",
        "SNAPSHOT_SCHEMA_VERSION",
        "NORMALIZATION_VERSION",
    }
    for name in ("CapabilityRegistry", "CAPABILITY_VOCABULARY", "SourceStatus"):
        assert name not in dir(toolbridge)


# --- R24 / R25 structural boundaries --------------------------------------


FORBIDDEN_IMPORT_ROOTS = {
    "veritas",
    "veritas_agent",
    "veritasbench",
    "veritas_memory_graph",
    "skillforge",
    "retrieval_policy",
    "subprocess",
    "socket",
    "sqlite3",
    "requests",
    "httpx",
    "urllib",
    "urllib3",
    "mcp",
    "jsonschema",
    "asyncio",
}


def _iter_import_modules(tree):
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield alias.name
        elif isinstance(node, ast.ImportFrom):
            if node.level == 0 and node.module:
                yield node.module


#: Modules owned by later milestones. M3 must not import them — but their
#: existence is expected and legitimate once M4/M5 are implemented.
M4_M5_IMPORT_PREFIXES = (
    "toolbridge.probes",
    "toolbridge.sources",
    "toolbridge.snapshot",
    "toolbridge.cli",
)

#: Public registry API names that would signal M4/M5 behaviour inside M3.
M4_M5_PUBLIC_NAME_TOKENS = (
    "probe",
    "discover",
    "handshake",
    "scan",
    "snapshot",
    "export_snapshot",
)

M4_M5_FORBIDDEN_ATTRIBUTES = (
    "probe",
    "discover",
    "handshake",
    "scan",
    "snapshot",
    "export_snapshot",
)


def test_r24_m3_scoped_hygiene_scan():
    files = sorted(REGISTRY_SOURCE_ROOT.rglob("*.py"))

    assert REGISTRY_SOURCE_ROOT == SRC_ROOT / "registry"
    assert files, "M3 registry sources are missing"
    assert REGISTRY_SOURCE_ROOT / "__init__.py" in files
    assert {path.relative_to(SRC_ROOT).parts[0] for path in files} == {"registry"}

    for py_file in files:
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        modules = list(_iter_import_modules(tree))

        roots = {module.split(".")[0] for module in modules}
        offenders = roots & FORBIDDEN_IMPORT_ROOTS
        assert not offenders, f"{py_file.name}: forbidden imports {sorted(offenders)}"

        # M3 must not re-run M2 normalization: no normalization import at all.
        assert not any(
            module == "toolbridge.normalization"
            or module.startswith("toolbridge.normalization.")
            for module in modules
        ), f"{py_file.name}: M3 must not import the normalization layer"

        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute):
                assert node.attr != "environ", f"{py_file.name}: os.environ access"
            if isinstance(node, ast.Call):
                func = node.func
                if isinstance(func, ast.Name):
                    assert func.id != "getenv", f"{py_file.name}: getenv call"
                elif isinstance(func, ast.Attribute):
                    assert func.attr != "getenv", f"{py_file.name}: getenv call"


def test_r25_registry_does_not_implement_or_import_m4_m5_functionality():
    """M3-scoped boundary: the registry owns indexing, not probing or export.

    Frozen later milestones legitimately add `probes/`, `sources/`, `snapshot/`,
    and `cli.py`. This test therefore asserts only what M3 itself must never do —
    it must not import or re-expose M4/M5 functionality — rather than asserting
    those modules can never exist anywhere.
    """

    files = sorted(REGISTRY_SOURCE_ROOT.rglob("*.py"))
    assert files, "M3 registry sources are missing"
    assert {path.relative_to(SRC_ROOT).parts[0] for path in files} == {"registry"}

    for py_file in files:
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for module in _iter_import_modules(tree):
            assert not any(
                module == prefix or module.startswith(prefix + ".")
                for prefix in M4_M5_IMPORT_PREFIXES
            ), f"{py_file.name}: registry must not import {module}"

    public_names = _public_names_in_registry_sources()
    assert public_names, "registry sources were not scanned"

    offenders = sorted(
        name
        for name in public_names
        if any(token in name.lower() for token in M4_M5_PUBLIC_NAME_TOKENS)
    )
    assert not offenders, f"M4/M5-semantic public registry API found: {offenders}"

    import toolbridge.registry as registry_package

    exported_offenders = sorted(
        name
        for name in registry_package.__all__
        if any(token in name.lower() for token in M4_M5_PUBLIC_NAME_TOKENS)
    )
    assert not exported_offenders, f"M4/M5-semantic export found: {exported_offenders}"

    # The registry must not carry probe/discovery/export behaviour at all.
    registry = CapabilityRegistry()
    for name in M4_M5_FORBIDDEN_ATTRIBUTES:
        assert not hasattr(registry, name), f"registry must not expose {name}"
