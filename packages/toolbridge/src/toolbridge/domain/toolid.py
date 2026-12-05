"""Deterministic ToolBridge identity construction."""

from .errors import DomainError, ErrorCode


_SOURCE_TYPE_TOKENS = frozenset({"mcp", "cli", "native", "provider"})
_SAFE_BYTES = frozenset(
    b for b in range(ord("a"), ord("z") + 1)
) | frozenset(b for b in range(ord("0"), ord("9") + 1)) | frozenset(
    {ord("."), ord("_"), ord("-")}
)

# A nominal alias for callers that want to annotate an already validated ID.
ToolId = str


def canonical_source_type(source_type: object) -> str:
    """Return the one lower-case source token allowed in a ToolId."""

    value = getattr(source_type, "value", source_type)
    if not isinstance(value, str):
        raise DomainError(ErrorCode.NAME_INVALID, "source_type must be a string")
    token = value.lower()
    if token not in _SOURCE_TYPE_TOKENS:
        raise DomainError(
            ErrorCode.NAME_INVALID,
            f"unsupported source_type {value!r}",
        )
    return token


def encode_identity_component(value: str) -> str:
    """Percent-encode one identity component without changing its text.

    Only lower ASCII letters, digits, dot, underscore, and hyphen remain raw.
    Every other UTF-8 byte becomes an uppercase ``%XX`` escape.  In
    particular, this function does not trim, case-fold, or Unicode-normalize.
    """

    if not isinstance(value, str):
        raise DomainError(ErrorCode.NAME_INVALID, "identity component must be a string")
    if value == "":
        raise DomainError(ErrorCode.NAME_INVALID, "identity component must not be empty")

    encoded: list[str] = []
    for byte in value.encode("utf-8"):
        if byte in _SAFE_BYTES:
            encoded.append(chr(byte))
        else:
            encoded.append(f"%{byte:02X}")
    return "".join(encoded)


def build_tool_id(
    source_type: object,
    source_id: str,
    canonical_name: str,
) -> ToolId:
    """Build ``tb:{source_type}:{source_id}:{canonical_name}`` deterministically."""

    token = canonical_source_type(source_type)
    encoded_source_id = encode_identity_component(source_id)
    encoded_name = encode_identity_component(canonical_name)
    return f"tb:{token}:{encoded_source_id}:{encoded_name}"


# Small compatibility aliases for callers that use the contract terminology.
make_tool_id = build_tool_id
percent_encode_identity = encode_identity_component
