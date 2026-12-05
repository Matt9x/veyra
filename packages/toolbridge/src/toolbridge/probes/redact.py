"""Defence-in-depth secret redaction (TB-M4-003).

Frozen pattern set (SECURITY §2). Redaction is *not* the primary control — the
primary control is that environment and secret values never enter the evidence
model at all. This scanner is the belt to that braces: every captured byte that
could ever leave the private runner boundary is scanned first.

A match is replaced with ``[REDACTED:<pattern-class>]`` and the record is marked
``redacted``. Nothing is retained in an unredacted second copy.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from enum import Enum

from pydantic import field_validator

from toolbridge.domain.models import FrozenDomainModel

REDACTION_PLACEHOLDER_PREFIX = "[REDACTED:"


class SecretPattern(str, Enum):
    """The frozen pattern classes (SECURITY §2) plus the M4 env-value class."""

    OPENAI_KEY = "openai_key"
    GITHUB_TOKEN = "github_token"
    AWS_ACCESS_KEY_ID = "aws_access_key_id"
    BEARER_TOKEN = "bearer_token"
    PRIVATE_KEY = "private_key"
    CREDENTIAL_ASSIGNMENT = "credential_assignment"
    URL_CREDENTIALS = "url_credentials"
    #: An exact value ToolBridge forwarded to the child (e.g. an allowlisted
    #: environment value). Redacted by exact match, never by pattern.
    ENVIRONMENT_VALUE = "environment_value"


#: Ordered: the multi-line PEM block runs first so key bodies are removed before
#: the narrower single-token patterns inspect the remainder.
SECRET_PATTERNS: tuple[tuple[SecretPattern, re.Pattern[str]], ...] = (
    (
        SecretPattern.PRIVATE_KEY,
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?"
            r"-----END [A-Z0-9 ]*PRIVATE KEY-----",
            re.IGNORECASE,
        ),
    ),
    (
        SecretPattern.GITHUB_TOKEN,
        re.compile(r"\b(?:ghp_|github_pat_)[A-Za-z0-9_]{16,}"),
    ),
    (
        SecretPattern.OPENAI_KEY,
        re.compile(r"\bsk-[A-Za-z0-9_\-]{16,}", re.IGNORECASE),
    ),
    (
        SecretPattern.AWS_ACCESS_KEY_ID,
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    ),
    (
        SecretPattern.BEARER_TOKEN,
        re.compile(r"\bBearer\s+[A-Za-z0-9\-._~+/]{8,}=*", re.IGNORECASE),
    ),
    (
        SecretPattern.URL_CREDENTIALS,
        re.compile(r"\b[a-zA-Z][a-zA-Z0-9+.\-]*://[^/\s:@]+:[^/\s@]+@"),
    ),
    (
        SecretPattern.CREDENTIAL_ASSIGNMENT,
        re.compile(r"\b(?:password|passwd|token)\s*[=:]\s*\S+", re.IGNORECASE),
    ),
)


class RedactionResult(FrozenDomainModel):
    """The sanitized text plus the evidence flags describing what was removed."""

    text: str
    redacted: bool = False
    pattern_classes: tuple[str, ...] = ()

    @field_validator("pattern_classes", mode="before")
    @classmethod
    def _canonical_classes(cls, value: object) -> tuple[str, ...]:
        if value is None:
            return ()
        if isinstance(value, str):
            raise TypeError("pattern_classes must be a collection")
        return tuple(sorted(set(value)))


def redact_text(
    text: str,
    *,
    sensitive_values: Iterable[str] = (),
) -> RedactionResult:
    """Return a redacted copy of ``text`` and the pattern classes that matched.

    ``sensitive_values`` are exact strings that must never survive — the
    environment values ToolBridge forwarded to the child. They are redacted by
    exact match *before* the regex pass, longest first so overlapping values are
    handled deterministically. The collection itself is never stored anywhere.
    """

    if not isinstance(text, str):
        raise TypeError("redact_text requires a string")

    sanitized = text
    classes: set[str] = set()

    placeholders = {
        SecretPattern.ENVIRONMENT_VALUE.value: (
            f"{REDACTION_PLACEHOLDER_PREFIX}{SecretPattern.ENVIRONMENT_VALUE.value}]"
        )
    }
    exact_values = sorted(
        {value for value in sensitive_values if isinstance(value, str) and value},
        key=lambda value: (-len(value), value),
    )
    for value in exact_values:
        if value in sanitized:
            sanitized = sanitized.replace(
                value, placeholders[SecretPattern.ENVIRONMENT_VALUE.value]
            )
            classes.add(SecretPattern.ENVIRONMENT_VALUE.value)

    for pattern, regex in SECRET_PATTERNS:
        sanitized, count = regex.subn(
            f"{REDACTION_PLACEHOLDER_PREFIX}{pattern.value}]", sanitized
        )
        if count:
            classes.add(pattern.value)

    return RedactionResult(
        text=sanitized,
        redacted=bool(classes),
        pattern_classes=tuple(sorted(classes)),
    )


def detect_secret_classes(
    text: str,
    *,
    sensitive_values: Iterable[str] = (),
) -> tuple[str, ...]:
    """Return the pattern classes present in ``text`` without rewriting it.

    Used by tests and by the guard decision; never to retain the secret itself.
    """

    if not isinstance(text, str):
        raise TypeError("detect_secret_classes requires a string")

    found: set[str] = set()
    for value in sensitive_values:
        if isinstance(value, str) and value and value in text:
            found.add(SecretPattern.ENVIRONMENT_VALUE.value)
    for pattern, regex in SECRET_PATTERNS:
        if regex.search(text):
            found.add(pattern.value)
    return tuple(sorted(found))


__all__ = [
    "REDACTION_PLACEHOLDER_PREFIX",
    "SECRET_PATTERNS",
    "RedactionResult",
    "SecretPattern",
    "detect_secret_classes",
    "redact_text",
]
