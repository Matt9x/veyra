"""One command parser for verification commands, with explicit Windows semantics.

The previous implementation used POSIX ``shlex.split``, which treats a backslash as
an escape character. On a Windows-first product that silently corrupted the user's
own paths:

    python C:\\Users\\me\\repo\\tests\\test_x.py -q
      -> ['python', 'C:Usersmerepoteststest_x.py', '-q']      # WRONG

This module is the single source of truth for CLI, TUI and TaskSpec construction.
It has no Textual dependency.

Semantics:
- an unquoted backslash path is preserved verbatim
- a quoted path keeps its inner spaces and loses its outer quotes
- ordinary ``python -m pytest tests/ -q`` is unchanged
- the ``C1,C2::cmd`` criterion binding is separated BEFORE argv parsing
"""

from __future__ import annotations

import shlex

CRITERION_SEPARATOR = "::"


def split_command(command: str) -> list[str]:
    """Split one command string into argv, preserving Windows paths.

    ``shlex`` in non-POSIX mode keeps the surrounding quotes and does not treat
    backslashes as escapes; the quotes are then stripped explicitly. This is
    deliberately not ``posix=False`` alone -- that would leave the quote
    characters inside the argv item.
    """
    text = str(command or "").strip()
    if not text:
        return []
    lexer = shlex.shlex(text, posix=False)
    lexer.whitespace_split = True
    lexer.commenters = ""
    try:
        tokens = list(lexer)
    except ValueError:
        # unbalanced quotes: fall back to whitespace so the user still sees a
        # command rather than a crash, and the spec lint judges it
        return text.split()
    return [_strip_outer_quotes(token) for token in tokens]


def _strip_outer_quotes(token: str) -> str:
    if len(token) >= 2 and token[0] == token[-1] and token[0] in ("'", '"'):
        return token[1:-1]
    return token


def split_verification_entry(entry: str) -> tuple[list[str], list[str]]:
    """``(criterion_ids, argv)`` for one verification line.

    ``::`` is a criterion separator ONLY when it forms an explicit mapping prefix
    at the START of the line. Deciding on the mere presence of ``::`` destroyed
    ordinary pytest invocations:

        python -m pytest tests/test_x.py::TestX::test_y -q
          -> declared ['python -m pytest tests/test_x.py']      # WRONG
          -> argv     ['TestX::test_y', '-q']

    The rule: locate the first ``::`` and treat it as a mapping only when the
    prefix before it is non-empty, contains no whitespace, and is a
    comma-separated list of non-empty criterion ids. Otherwise the whole line is
    the command and the node id is preserved intact.
    """
    text = str(entry or "").strip()
    if not text:
        return [], []
    declared = _mapping_prefix(text)
    if declared is None:
        return [], split_command(text)
    _, separator, command = text.partition(CRITERION_SEPARATOR)
    return declared, split_command(command)


def _mapping_prefix(text: str) -> list[str] | None:
    """The criterion ids when ``text`` starts with an explicit mapping, else None."""
    head, separator, _ = text.partition(CRITERION_SEPARATOR)
    if not separator or not head:
        return None
    if any(character.isspace() for character in head):
        # the "::" is inside the command (a pytest node id, most likely)
        return None
    ids = [item.strip() for item in head.split(",")]
    if any(not item for item in ids):
        return None
    return ids
