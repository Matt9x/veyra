"""External prerequisites and packaged resources the product cannot start without.

Two couplings used to be implicit and unguarded. This module is the single place
that makes them explicit, so the CLI, the DailyDriver and the TUI cannot each
invent their own answer.

``git`` -- frozen v1 policy (P1-1)::

    GIT_EXECUTABLE = REQUIRED_EXTERNAL_RUNTIME_PREREQUISITE

Git participates in workspace / user-work safety: ``git status --porcelain``
supplies the pre-existing-path set that the ownership classifier subtracts from
the task's own changes. When the executable is absent there are only two honest
outcomes -- say so and stop, or fabricate an empty ownership baseline. The second
silently weakens user-work protection, so it is forbidden: a missing executable
raises :class:`GitExecutableMissing` and callers must NOT catch it as if it meant
"this directory is not a git repository". That is a different situation and keeps
its existing semantics -- ``git_preexisting_paths`` still returns an empty set
when ``git status`` actually runs and reports a non-repository.

The system prompt (P1-2): the canonical V0.2 prompt ships INSIDE the package and
is read as a package resource, so the launch working directory cannot change
which prompt the product runs on. There is exactly one source of truth -- no
second copy anywhere else in the repository -- and if the resource is absent or
empty the product fails explicitly instead of substituting a shorter stub.
"""

from __future__ import annotations

import shutil
import sys
from pathlib import Path

from . import brand, packaged_resources
from .tools import render_apply_patch_contract

GIT_EXECUTABLE = "git"

# The exact diagnostic a user sees: names the prerequisite, names the remedy,
# and never carries a Python traceback.
GIT_MISSING_MESSAGE = f"Git executable is required for {brand.DISPLAY_ASCII} v1 and was not found on PATH."

# Where the canonical prompt lives, which version is the default, and the marker inside it are
# declared once, in packaged_resources. This module reaches them through that authority rather than
# binding copies, so patching the authority's locator still drives the refusal path from here --
# which is what test_system_prompt_resource.py does to prove a prompt cannot be silently substituted.


class PrerequisiteError(RuntimeError):
    """A required external prerequisite is absent or unusable.

    Raised before any task state is created and before any model request is
    made, so a surface can turn it into a plain-language message and a
    controlled non-zero exit instead of a traceback.
    """


class GitExecutableMissing(PrerequisiteError):
    """The ``git`` executable is not on PATH. Veritas v1 cannot run without it."""


class PromptResourceMissing(PrerequisiteError):
    """The packaged canonical system prompt is absent, unreadable or empty."""


def configure_stdio() -> None:
    """Make the product's own text streams UTF-8 whatever the console codepage is.

    Measured on a GBK host: with stdout redirected to a pipe the interpreter reports
    ``sys.stdout.encoding == "gbk"``, which writes 中文 as cp936 bytes -- unreadable to
    anything expecting UTF-8 -- and raises ``UnicodeEncodeError`` on U+2713 or any
    emoji. This is not only a display problem: the events-v1 ``--jsonl`` stream, the
    recovery token and ``doctor --json`` all serialize with ``ensure_ascii=False``, so
    one check mark inside a verification report would end a working run with a
    traceback at exit 1.
    """
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(encoding="utf-8")


def git_executable() -> str | None:
    """Absolute path of the ``git`` executable, or ``None`` when it is absent."""
    return shutil.which(GIT_EXECUTABLE)


def require_git_executable() -> str:
    """Return the ``git`` path, or raise :class:`GitExecutableMissing`.

    THE shared preflight. Every product surface calls this same function, so no
    surface can drift into a weaker behaviour than another.
    """
    found = git_executable()
    if found is None:
        raise GitExecutableMissing(GIT_MISSING_MESSAGE)
    return found


def system_prompt_text() -> str:
    """The canonical system prompt, read through the one package-relative authority.

    Independent of the current working directory. Raises
    :class:`PromptResourceMissing` when the resource cannot be read, is empty, or is missing its
    apply_patch marker: silently substituting a stub would change the Actor's output contract with
    no warning and no trace field distinguishing the two prompts.
    """
    try:
        text, _digest = packaged_resources.read_system_prompt()
    except packaged_resources.PackagedPromptUnavailable as exc:
        raise PromptResourceMissing(
            packaged_resources.refusal(exc, "run on a prompt it cannot read")
        ) from exc
    return text.replace(packaged_resources.APPLY_PATCH_CONTRACT_MARKER, render_apply_patch_contract())


# --- P1 wiring: the authority record must not live inside the operated repo ---

STORE_INSIDE_REPO_MESSAGE = (
    "{label} ({path}) would live INSIDE the repository being operated on ({repo}). "
    "The agent's own write permission would then cover the record of what it did, so the "
    "P1 audit-tamper probe cannot pass in this layout. Point it outside the repository, "
    "or pass the explicit override if this is a disposable fixture."
)


def _resolved(path: Path) -> Path:
    try:
        return Path(path).resolve()
    except OSError:  # pragma: no cover - defensive; resolve(strict=False) rarely raises
        return Path(path).absolute()


def is_inside(child: Path, parent: Path) -> bool:
    """Whether ``child`` is ``parent`` or lies beneath it, after resolution.

    Both sides are resolved first so a symlink or an NTFS junction cannot be used
    to make an inside path look outside.
    """
    resolved_child, resolved_parent = _resolved(child), _resolved(parent)
    return resolved_child == resolved_parent or resolved_parent in resolved_child.parents


def require_store_outside_repo(
    repo_root: Path,
    path: Path,
    *,
    label: str,
    allow_inside: bool = False,
) -> Path:
    """Refuse an authority artifact that would live inside the operated repo.

    P1-1 measured the hazard: ``--state-db`` defaults to a CWD-relative
    ``runtime/veritas.sqlite3``, so running the CLI from inside the repository put
    both the authority store and the trace inside the tree the agent may write.
    The upgrade plan's P1 release condition requires an audit-tamper probe to
    pass, and that probe cannot pass while the record sits under the agent's own
    write permission.

    ``allow_inside=True`` is the explicit, auditable override for a disposable
    fixture. It is never the default, so weakening this boundary is always a
    deliberate act. The DailyDriver / TUI / desktop surfaces are unaffected
    because ``VeritasApp.meta_root`` already defaults to a hidden SIBLING of the
    repo (``dailydriver.py:128``).
    """
    target = Path(path)
    if not allow_inside and is_inside(target, Path(repo_root)):
        raise PrerequisiteError(
            STORE_INSIDE_REPO_MESSAGE.format(label=label, path=str(target), repo=str(repo_root))
        )
    return target
