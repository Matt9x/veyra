"""The one authority behind what a parser prints as its program name (P6-B, ruling B2 = P-a).

Why a module exists for one string
----------------------------------
``prog=`` was four hand-typed literals -- ``veritas``, ``veritas-tui``, ``veritas-daily``,
``veritas-desktop`` -- in four files. That is the shape this repository has now retired three
times (P5-H's visible names, A3's exemption list, A1's desktop path): a *copy* of a fact where a
*derivation* would do, so the copy can stay green while the fact moves. The owner's ruling of
2026-09-23 makes ``prog`` display identity, requires every parser to read it from here, and
forbids a product parser from naming a command literal itself.

What it answers
---------------
``prog_for(__name__)``: for the module building the parser, which command identity should usage
text show?

* invoked through a real console launcher -- normalise the path, drop ``.exe``, and if that name is
  one of the identities the packaging metadata declares, keep it: ``zonghe.exe`` prints
  ``usage: zonghe`` and ``veritas.exe`` prints ``usage: veritas``.
* invoked any other way (``python -m veritas.cli``, a direct ``main()`` call, a test harness with a
  temporary path) -- never print ``python``, ``cli.py`` or a path. Fall back to this surface's
  canonical Zonghe name.

Nothing here repeats a command name. The approved set is read from the installed distribution's own
console scripts and from the checkout's ``[project.scripts]``, and the canonical side is built from
the display brand plus the role the invoking module already carries -- which is also why an alias and
its legacy twin cannot drift into two implementations: both names resolve through the same entry
point (ruling B1).
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

from . import brand

#: The product's own Python package, read off this module rather than typed: ``veritas``.
PACKAGE = __name__.rsplit(".", 1)[0]

#: Canonical Zonghe command word. Derived from the display brand, never typed a second time here.
CANONICAL_COMMAND = brand.PRODUCT_LATIN.lower()


def role_of(module: str) -> str:
    """The job a surface does, read off its own module path: ``veritas.daily_cli`` -> ``daily``.

    ``veritas.cli`` is the bare command, whose role is empty and whose canonical name is therefore
    just the brand word. Deriving it from the module is what keeps this file free of command
    literals: renaming a surface's module moves the display name with it, loudly, instead of
    leaving a string behind.
    """
    leaf = module.rsplit(".", 1)[-1]
    if leaf == "cli":
        return ""
    return leaf[:-4] if leaf.endswith("_cli") else leaf


#: Surface **roles** whose canonical Zonghe name no longer belongs to this distribution.
#:
#: One entry, for one reason: the owner's DI0 ruling of 2026-09-26 moved the product-facing
#: Desktop to the Runtime distribution, which now publishes ``zonghe-desktop`` against its own
#: surface. Core keeps ``veritas-desktop`` for its legacy, Core-only desktop, and a surface must
#: not print a command word it does not ship: ``usage: zonghe-desktop`` on the legacy desktop
#: would send a reader to a different distribution's product. So the display name for a
#: transferred role is the compatibility spelling, derived the same way (`PACKAGE-role`), which is
#: why this is a set of role words and not of command strings -- no command literal appears here.
#:
#: Adding a second role to this set is a branding migration and is unauthorized; the pairing rule
#: stays intact for every surface that remains, and ``tests/test_p6b_command_identity.py`` holds
#: this set exact so an entry cannot appear quietly.
TRANSFERRED_ROLES = frozenset({role_of(PACKAGE + '.desktop')})


def _is_public_role(role: str) -> bool:
    """Is a derived role safe to show a user?

    An underscore marks everything internal in this package -- ``__main__``, ``_shim``, a test's own
    module. Refusing those turns a missed derivation into the bare brand word rather than a leaked
    artifact, which is the direction ruling B2 asks for: an unrecognised invocation shows the
    canonical name, never the mechanics underneath it.
    """
    return bool(role) and all(part.isalnum() for part in role.split("-"))


def canonical_name(module: str) -> str:
    role = role_of(module)
    if not _is_public_role(role):
        return CANONICAL_COMMAND
    if role in TRANSFERRED_ROLES:
        return f"{PACKAGE}-{role}"
    return f"{CANONICAL_COMMAND}-{role}"


def product_module_for(path: str) -> str | None:
    """``<...>/veritas/cli.py`` -> ``veritas.cli``; anything outside the package -> ``None``.

    The reverse of an import: a file on disk is turned back into the dotted name the packaging
    metadata uses, so a surface run as a script carries the same identity as the same surface run as
    an entry point.
    """
    try:
        target = Path(path).resolve()
        parts = list(target.relative_to(Path(__file__).resolve().parent).parts)
    except (ValueError, OSError):
        return None
    if not parts:
        return None
    stem = parts[-1][: -len(".py")] if parts[-1].endswith(".py") else parts[-1]
    if stem == "__init__":
        parts.pop()
    else:
        parts[-1] = stem
    return ".".join([PACKAGE, *parts]) if parts else PACKAGE


def _as_module(module: str) -> str:
    """The surface a name argument refers to, recovering it when the caller ran as a script.

    A parser built under ``python -m veritas.cli`` passes ``"__main__"``, which names no surface.
    A caller already inside the package is left untouched, so the honest path stays the fast one.
    """
    if module == PACKAGE or module.startswith(PACKAGE + "."):
        return module
    entry = sys.modules.get("__main__")
    return product_module_for(str(getattr(entry, "__file__", "") or "")) or module


def _is_product_target(target: str) -> bool:
    module = (target or "").partition(":")[0].strip()
    return module == PACKAGE or module.startswith(PACKAGE + ".")


def _scripts_from_metadata() -> dict[str, str]:
    try:
        import importlib.metadata

        return {
            entry.name: (entry.value or "")
            for entry in importlib.metadata.entry_points(group="console_scripts")
        }
    except Exception:
        return {}


def _scripts_from_manifest() -> dict[str, str]:
    """``[project.scripts]`` of the checkout this module lives in, when there is one.

    An editable install keeps working from source without rebuilding its metadata, and running
    from a clone means there is no installed distribution at all. Without this second authority
    both cases would declare zero approved identities, so a Zonghe launcher would fall back to the
    compatibility name -- in the one place the alias is actually being developed and tested.
    """
    try:
        import tomllib

        manifest = Path(__file__).resolve().parents[2] / "pyproject.toml"
        scripts = tomllib.loads(manifest.read_text(encoding="utf-8"))["project"]["scripts"]
        return dict(scripts) if isinstance(scripts, dict) else {}
    except Exception:
        return {}


def declared_scripts() -> dict[str, str]:
    """``{command name: "module:attr"}`` for every product command either authority declares.

    Both packaging authorities are read because they answer at different moments: metadata knows
    what is actually installed, the manifest knows what the source tree intends. A name in one and
    not the other is a stale install or an unrebuilt checkout, and either way a user can plausibly
    type it, so the display layer accepts it. Nothing outside the product package qualifies, which
    is what keeps an unrelated ``console_scripts`` entry from becoming a product identity.
    """
    merged = _scripts_from_metadata()
    merged.update(_scripts_from_manifest())
    return {name: target for name, target in merged.items() if _is_product_target(target)}


def declared_identities() -> dict[str, str]:
    """``{invocable command name: canonical name of the surface it serves}``."""
    return {
        name: canonical_name((target or "").partition(":")[0].strip())
        for name, target in declared_scripts().items()
    }


def resolve(module: str, argv0: str | None = None) -> str:
    """The program name to display for ``module``, given how this process was launched."""
    invoked = os.path.basename(str(sys.argv[0] if argv0 is None else argv0)).strip()
    if invoked.lower().endswith(".exe"):
        invoked = invoked[: -len(".exe")]
    if invoked in declared_identities():
        return invoked
    return canonical_name(_as_module(module))


def prog_for(module: str) -> str:
    """The one call a product parser makes.

    Display identity only: nothing in here may reach a parser schema, a default, a permission
    interpretation, a config path, a state root, or Core behaviour. Those stay one code path for
    every alias, which is the property ruling B1 asks the equivalence controls to prove.
    """
    return resolve(module)
