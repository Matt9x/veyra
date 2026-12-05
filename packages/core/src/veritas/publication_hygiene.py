"""The one definition of "this machine appears in a file".

Why this lives in the product and not only in its test
-----------------------------------------------------
The closure round that produced this module ran three scans over the same repository and
got three different answers -- 22 tracked files, then 61, then 116 -- because each scan
carried its own copy of the pattern and each copy had a different blind spot. An
uppercase-only drive letter missed the lowercase ``c:/Users/<name>`` forms that most of
this corpus actually contains. The guard then disagreed with the cleaner, which is the
point at which a private-path check stops being a check.

So there is one pattern here, anchored on the account directory rather than on a drive
letter: ``/mnt/c/Users/<name>`` and ``file:///C:/Users/<name>`` disclose exactly the same
account name as ``C:\\Users\\<name>``, and a drive-anchored regex cannot see the first
two. Anything that scans for disclosure -- the test, the redaction tooling, a future
gate -- imports it from here.

Owner strings, 2026-10-04 (long-range plan OS2-A)
-------------------------------------------------
The closure round anchored on paths, so it could not see the machine-qualified identity
form ``MACHINE\\<account>`` (e.g. an incident record describing filesystem ownership).
That form discloses the same account as the path form does. It is now the second
pattern here: ``disclosure_count`` counts both, ``redact`` replaces a home path with
``<HOME>`` and a machine-qualified identity with ``<OWNER>``.

Scope, deliberately narrower than a bare account token: only the machine-qualified form
is treated as disclosure. The bare token appears legitimately in governance prose that
*talks about* the rule (closure records counting occurrences, audit scripts defining
their own scan patterns) -- the same prose-versus-marker distinction the test suite
already enforces for ``<HOME>``. Banning the bare token would put those records under a
provenance regime built for redacted derivatives, which is how guards get disabled.
"""

from __future__ import annotations

import pathlib
import re

#: Separator runs allowed inside a path. One to four, because a JSON string value that
#: records a Windows path carries doubled backslashes, and a doubled-escaped transcript
#: carries four.
SEP = r"[\\/]{1,4}"


def account_segments(home: pathlib.Path | None = None) -> tuple[str, str]:
    """``(accounts_directory, account_name)`` -- ``("Users", "alice")`` or ``("home", "ali")``."""
    target = home or pathlib.Path.home()
    parts = pathlib.PurePath(target).parts
    if len(parts) < 3:
        raise ValueError(f"not a user home directory: {target}")
    return parts[1].strip("/\\"), parts[-1]


def home_pattern(home: pathlib.Path | None = None) -> re.Pattern[str]:
    """A case-insensitive pattern for any spelling of ``home``.

    The lookbehind stops a path that merely ends where an account directory begins, and
    the lookahead stops ``<name>0`` or ``<name>-build`` -- a sibling account is not this
    one, and flagging it would get this guard turned off.
    """
    accounts, name = account_segments(home)
    return re.compile(
        r"(?<![\w.])" + re.escape(accounts) + SEP + re.escape(name) + r"(?![\w.\-])",
        re.IGNORECASE,
    )


def owner_string_pattern(home: pathlib.Path | None = None) -> re.Pattern[str]:
    """A case-insensitive pattern for ``MACHINE\\<account>`` identity strings.

    The machine segment must not be the accounts directory itself -- ``Users\\<name>``
    is the home-path pattern's jurisdiction, and counting it twice would make the two
    guards disagree about a file they both saw. The machine segment needs at least three
    characters so a drive-adjacent fragment cannot impersonate one.
    """
    accounts, name = account_segments(home)
    excluded_machines = "|".join(
        re.escape(m) + SEP for m in sorted({accounts, accounts.lower(), accounts.upper()})
    )
    return re.compile(
        r"(?<![\w.\\-])"
        r"(?:(?!" + excluded_machines + r")[A-Za-z][A-Za-z0-9\-]{2,})"
        + SEP + re.escape(name) + r"(?![\w.\-])",
        re.IGNORECASE,
    )


PLACEHOLDER = "<HOME>"
OWNER_PLACEHOLDER = "<OWNER>"
BINARY_SNIFF = 8000


def disclosure_count(text: str, home: pathlib.Path | None = None) -> int:
    return len(home_pattern(home).findall(text)) + len(owner_string_pattern(home).findall(text))


def redact(text: str, home: pathlib.Path | None = None) -> tuple[str, int]:
    """Replace every occurrence. Returns the new text and how many were replaced.

    A home path becomes ``<HOME>``; a machine-qualified identity becomes ``<OWNER>``.
    The two patterns are disjoint by construction (``Users\\<name>`` belongs to the
    home pattern only), so an occurrence is replaced exactly once.
    """
    text, home_n = home_pattern(home).subn(PLACEHOLDER, text)
    text, owner_n = owner_string_pattern(home).subn(OWNER_PLACEHOLDER, text)
    return text, home_n + owner_n


def is_binary(raw: bytes) -> bool:
    """A NUL in the opening bytes. An extension is a claim about a file, not evidence."""
    return b"\x00" in raw[:BINARY_SNIFF]


def scan_texts(texts, home: pathlib.Path | None = None) -> dict[str, int]:
    """{path: occurrences} for the given {path: text} mapping."""
    home_p = home_pattern(home)
    owner_p = owner_string_pattern(home)
    return {
        rel: len(home_p.findall(text)) + len(owner_p.findall(text))
        for rel, text in texts.items()
        if home_p.search(text) or owner_p.search(text)
    }
