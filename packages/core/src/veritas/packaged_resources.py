"""The one authority for reading a file that ships inside this package (P6-C preparation, C-PREP-1).

Why this module exists
----------------------
The packaged prompts live in one directory, ``src/veritas/resources``, and were read through *two*
authorities: ``prerequisites.system_prompt_text()`` resolved the path package-relatively
(``files(__package__)``) while ``runner.load_prompt_resource()`` resolved the same file through a
typed package name (``files("veritas")``). Both happen to land on the same bytes today, which is
why this was debt rather than a defect: under any shim, facade or directory move the literal-name
side keeps resolving -- a compatibility layer is exactly what makes a stale locator silent -- and a
run would go on recording the prompt identity of a file that is no longer the shipped one. The
owner's ruling of 2026-09-23 authorizes *preparation* only: consolidate the reading, prove the
bytes do not move, and change nothing about where the package lives.

What lives here
---------------
* where prompt resources are, and which versions exist -- declared once;
* the read itself, with the discipline both callers already had: refuse rather than substitute a
  stub, refuse an empty prompt, require exactly one apply_patch marker, and hash what was actually
  read;
* one refusal sentence per failure, phrased around the refusing surface's own promise.

What does not live here: rendering the apply_patch contract. Callers get the bytes and the digest,
keep the marker intact, and render for their own consumer -- which is what makes the recorded
``prompt_hash`` a hash of the shipped file rather than of a locally-expanded text.
"""

from __future__ import annotations

import hashlib
import importlib.resources

from . import brand

#: The prompt versions this package ships. Adding a version means adding the resource, not a locator.
PROMPT_VERSIONS = ("v0.2", "v0.3")

#: The frozen default. Every product surface that does not opt into a version lands here.
PROMPT_VERSION_DEFAULT = "v0.2"

#: Where packaged prompts live inside the package. The only spelling of this directory in ``src``.
PROMPT_RESOURCE_DIRECTORY = "resources"

#: The marker every shipped prompt carries exactly once, replaced by the contract text at build time.
APPLY_PATCH_CONTRACT_MARKER = "{{VERITAS_APPLY_PATCH_CONTRACT}}"

#: Locator of the canonical default prompt. Patchable by name -- that is how the refusal path is
#: tested without deleting a shipped file from a working tree.
SYSTEM_PROMPT_RESOURCE = (PROMPT_RESOURCE_DIRECTORY, f"system-{PROMPT_VERSION_DEFAULT}.md")


def resource_for(version: str) -> tuple[str, str]:
    """Locator of the packaged prompt for ``version``."""
    return (PROMPT_RESOURCE_DIRECTORY, f"system-{version}.md")


class PackagedPromptUnavailable(RuntimeError):
    """A packaged prompt could not be used as the shipped bytes.

    Carries what was asked for (``resource``) and which check refused (``kind``: ``unreadable``,
    ``empty`` or ``marker``), so each surface turns it into its own user-facing sentence without
    re-deciding anything.
    """

    def __init__(self, kind: str, resource: str, detail: str = "") -> None:
        super().__init__(f"{kind}: {resource} {detail}".strip())
        self.kind = kind
        self.resource = resource
        self.detail = detail


def _read_text(resource: tuple[str, ...]) -> str:
    """The bytes of one package-relative resource, as text. The only such read in ``src``."""
    handle = importlib.resources.files(__package__).joinpath(*resource)
    return handle.read_text(encoding="utf-8")


def read(resource: tuple[str, ...]) -> tuple[str, str]:
    """Read a package-relative resource and return ``(text, sha256)``.

    The hash is taken over the text as read, with universal newlines applied by
    ``read_text`` -- the same bytes-for-bytes discipline the run record's ``prompt_hash`` depends
    on, so a checkout that materializes different line endings records the same identity.
    """
    path = "/".join(resource)
    try:
        text = _read_text(resource)
    except (OSError, ModuleNotFoundError) as exc:
        raise PackagedPromptUnavailable(
            "unreadable", path, f"{type(exc).__name__}: {exc}"
        ) from exc
    if not text.strip():
        raise PackagedPromptUnavailable("empty", path)
    if text.count(APPLY_PATCH_CONTRACT_MARKER) != 1:
        raise PackagedPromptUnavailable(
            "marker", path, f"found {text.count(APPLY_PATCH_CONTRACT_MARKER)}"
        )
    return text, hashlib.sha256(text.encode("utf-8")).hexdigest()


def read_prompt(version: str) -> tuple[str, str]:
    """The packaged prompt for ``version``. An absent version reads as unavailable, not as a guess."""
    return read(resource_for(version))


def read_system_prompt() -> tuple[str, str]:
    """The canonical default prompt, resolved through the module-level locator."""
    return read(SYSTEM_PROMPT_RESOURCE)


def refusal(exc: PackagedPromptUnavailable, promise: str) -> str:
    """The diagnostic for an unavailable prompt, closing with the refusing surface's own promise.

    ``prerequisites`` passes "run on a prompt it cannot read"; ``runner`` passes
    "record a prompt identity it cannot read". The facts -- which file, which check, what the
    package said -- are stated here once, so the two surfaces cannot disagree about what happened.
    """
    if exc.kind == "unreadable":
        return (
            f"Packaged system prompt {exc.resource} could not be read from the installed package "
            f"({exc.detail}). {brand.DISPLAY_ASCII} will not {promise}."
        )
    if exc.kind == "empty":
        return f"Packaged system prompt {exc.resource} is empty; refusing to {promise}."
    return (
        f"Packaged system prompt {exc.resource} must contain exactly one "
        f"{APPLY_PATCH_CONTRACT_MARKER} marker ({exc.detail}); refusing to {promise}."
    )
