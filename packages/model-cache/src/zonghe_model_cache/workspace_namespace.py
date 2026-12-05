"""Workspace namespace derivation -- frozen **R2 LEXICAL** path identity.

Frozen ruling (`contracts/WORKSPACE-NAMESPACE-v1.md`, R2):

    WORKSPACE_NAMESPACE_IDENTITY = LEXICAL_ABSOLUTE_PATH_IDENTITY

It is NOT filesystem object identity, NOT resolved-target identity, and NOT Unicode-normalized path
identity.

Frozen algorithm, implemented here exactly and once:

1. take the operator-selected workspace path;
2. convert to an absolute **lexical** path;
3. lexically collapse `.` and `..` -- **without** resolving symlink/junction/reparse targets;
4. uppercase **only** the drive-letter prefix;
5. normalize separators to `/`;
6. strip trailing separators, except for the filesystem-root representation;
7. **no Unicode normalization** of any kind (no NFC/NFD/NFKC/NFKD);
8. preserve all remaining code points exactly;
9. encode strict UTF-8;
10. `workspace_namespace = "ws-" + sha256(identity_bytes).hexdigest()[:32]`.

**Why R1 was rejected.** The R1 algorithm used `Path.resolve()` (which follows links) and applied
UTF-8 **NFC**. Both are deliberate normalization steps, and both mapped *distinct* logical workspace
paths onto one namespace, contradicting `CROSS_WORKSPACE_CACHE = OFF`. Measured on this host: the
separate directories `caf\u00e9` and `cafe\u0301` produced the identical R1 namespace. That algorithm
is REJECTED_BY_OWNER_REVIEW; its text is preserved in `outputs/MC0-F-R2-HISTORY.md`.

**Which primitives are used, and why (measured, not assumed from the name):**

* `ntpath.abspath` -- absolutizes and lexically collapses `.`/`..`. Measured on this host to perform
  **no** target resolution, **no** Unicode normalization, and **no** case folding of existing path
  components. It is the lexical primitive the R2 ruling calls for.
* `Path.resolve()` -- **FORBIDDEN**. Its semantic purpose includes resolving link/reparse targets.
* `ntpath.normcase` -- **FORBIDDEN**. Measured to lowercase the *entire* path on Windows, which would
  fold non-drive component case.
* `unicodedata.normalize` -- **FORBIDDEN**. Step 7 forbids all Unicode normalization.

The module deliberately imports neither `pathlib.Path` nor `unicodedata` for the identity path, and a
structural control test asserts that these forbidden APIs never appear in it.

**This is LEXICAL path identity, not object identity.** Two paths that reach the same directory
through different spellings or through a link are *different* identities here. That is intentional V1
over-isolation: a false MISS is acceptable, a cross-workspace false HIT is not.
"""

from __future__ import annotations

import hashlib
import ntpath
import os
import posixpath
import re as _re

from .errors import InvalidWorkspaceNamespaceInput

__all__ = [
    "NAMESPACE_PATTERN",
    "NAMESPACE_HEX_CHARS",
    "canonical_workspace_path",
    "canonical_workspace_identity_bytes",
    "workspace_namespace",
    "is_valid_namespace",
    "FORBIDDEN_IDENTITY_APIS",
]

#: R1-E, unchanged by R2: 128 bits = 16 bytes = 32 lowercase hex characters. Never 16 hex chars.
NAMESPACE_HEX_CHARS = 32
NAMESPACE_PREFIX = "ws-"

#: The single frozen pattern, shared by every binding MC0 artifact.
NAMESPACE_PATTERN = _re.compile(r"^ws-[0-9a-f]{32}$")

#: APIs that MUST NOT appear in this module. Asserted by `tests/structural/`.
#: Each would introduce a normalization step the R2 ruling forbids.
FORBIDDEN_IDENTITY_APIS = (
    "resolve",           # follows symlink/junction/reparse targets
    "realpath",          # ditto
    "GetFinalPathNameByHandle",  # Windows target resolution
    "normcase",          # folds the whole path on Windows, not just the drive letter
    "normalize",         # Unicode normalization (NFC/NFD/NFKC/NFKD)
    "casefold",          # Unicode case folding
    "lower",             # component case folding (drive letter is handled explicitly instead)
    "upper",             # ditto -- drive letter is uppercased by index, not by str.upper()
)

#: True when the host is Windows. The lexical module is `ntpath` there and `posixpath` elsewhere;
#: the drive-letter rule applies only where a drive letter can exist.
_IS_WINDOWS = os.name == "nt"


def _lexical_abspath(raw: str) -> str:
    """Absolute + lexically collapsed path, with NO target resolution and NO Unicode normalization.

    `ntpath.abspath` / `posixpath.abspath` call `normpath` internally, which collapses `.` and `..`
    **textually** (dot-dot is resolved by dropping the preceding component). Neither consults the
    filesystem for links, so a symlink spelling stays exactly as the operator wrote it.

    This is measured behaviour on this host, not an assumption from the function name: see the
    primitive table recorded in `contracts/WORKSPACE-NAMESPACE-v1.md`.
    """
    if _IS_WINDOWS:
        # `ntpath.abspath` also handles a drive-relative path (`C:foo`) and UNC prefixes.
        return ntpath.abspath(raw)
    return posixpath.abspath(raw)


def _strip_trailing_separators(text: str) -> str:
    """Drop trailing separators, but never reduce a filesystem root to nothing.

    `C:/` -> `C:/` (root kept as-is, per step 6's exception); `C:/a/b/` -> `C:/a/b`. The drive-root
    form is recognized so the root representation survives. Separator trimming happens on the
    `/`-normalized string, so only `/` needs handling here.
    """
    if not text.endswith("/"):
        return text
    # Preserve a bare filesystem root: "/", "C:/", "//server/share/" keeps its meaning.
    if text == "/":
        return text
    if len(text) == 3 and text[1] == ":" and text[2] == "/":
        return text  # drive root, e.g. "C:/"
    stripped = text.rstrip("/")
    # A UNC-ish "//host/share/" must not collapse to "//host". Keep at least the root form.
    if not stripped:
        return "/"
    return stripped


def canonical_workspace_path(root: str | os.PathLike[str]) -> str:
    """The canonical **lexical** absolute workspace path as a `/`-separated string.

    Steps 1-6 of the frozen R2 algorithm. Deliberately NOT done here: target resolution, Unicode
    normalization, filesystem access of any kind, or case folding beyond the drive letter.
    """
    if root is None:
        raise InvalidWorkspaceNamespaceInput(
            "workspace root must be a non-empty path", field_path="workspace_root"
        )
    try:
        raw = os.fspath(root)
    except TypeError as exc:
        raise InvalidWorkspaceNamespaceInput(
            f"workspace root must be a path, got {type(root).__name__}",
            field_path="workspace_root",
        ) from exc

    if not isinstance(raw, str):
        try:
            raw = os.fsdecode(raw)
        except (UnicodeDecodeError, TypeError) as exc:
            raise InvalidWorkspaceNamespaceInput(
                "workspace root could not be decoded to a string path",
                field_path="workspace_root",
            ) from exc
    if not raw.strip():
        raise InvalidWorkspaceNamespaceInput(
            "workspace root must be a non-empty path", field_path="workspace_root"
        )

    try:
        # Steps 2-3: absolute + lexical `.`/`..` collapse. No target resolution (R2 §No-target-resolution).
        text = _lexical_abspath(raw)
    except (OSError, ValueError) as exc:  # pragma: no cover - hostile inputs only
        raise InvalidWorkspaceNamespaceInput(
            f"workspace root could not be made absolute: {type(exc).__name__}",
            field_path="workspace_root",
        ) from exc

    # Step 4: uppercase ONLY the drive-letter prefix. Indexed assignment, never str.upper(), so no
    # other component can be case-folded.
    if len(text) >= 2 and text[1] == ":" and text[0].isalpha():
        text = text[0].upper() + text[1:]

    # Step 5: normalize separators to `/`.
    text = text.replace("\\", "/")

    # Step 6: strip trailing separators, preserving the root form.
    return _strip_trailing_separators(text)


def canonical_workspace_identity_bytes(root: str | os.PathLike[str]) -> bytes:
    """The exact byte string the frozen contract hashes.

    Step 9: strict UTF-8, with **no** Unicode normalization (step 7-8). This is the R2 repair: R1
    applied NFC here, which merged distinct directory names such as `caf\u00e9` and `cafe\u0301`.
    Distinct code points now stay distinct bytes.
    """
    canonical = canonical_workspace_path(root)
    try:
        return canonical.encode("utf-8")
    except UnicodeEncodeError as exc:
        # A lone surrogate cannot be a real filesystem path on this host, and cannot be UTF-8
        # encoded. Typed refusal rather than a bare UnicodeEncodeError.
        raise InvalidWorkspaceNamespaceInput(
            "workspace path contains a lone surrogate and has no UTF-8 representation",
            field_path="workspace_root",
        ) from exc


def workspace_namespace(root: str | os.PathLike[str]) -> str:
    """Derive the frozen `ws-<32 lowercase hex>` namespace for a workspace root."""
    digest = hashlib.sha256(canonical_workspace_identity_bytes(root)).hexdigest()
    namespace = NAMESPACE_PREFIX + digest[:NAMESPACE_HEX_CHARS]
    if not NAMESPACE_PATTERN.match(namespace):  # pragma: no cover - defensive, construction is total
        raise InvalidWorkspaceNamespaceInput(
            "derived namespace does not match ^ws-[0-9a-f]{32}$", field_path="workspace_namespace"
        )
    return namespace


def is_valid_namespace(value: object) -> bool:
    """True iff `value` is a well-formed V1 namespace id. Shape check only."""
    return isinstance(value, str) and NAMESPACE_PATTERN.match(value) is not None
