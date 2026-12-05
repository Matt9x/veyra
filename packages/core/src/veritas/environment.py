"""The environment contract: one place that says what this machine actually is.

Why this module exists (WP-56)
------------------------------
Three separate problems showed up while looking for the environment's real boundaries:

* **A personal absolute path was the product's default.** ``PI_PKG`` was hard-coded to
  one user's home directory in three benchmark drivers, with the same shape of fallback
  for the ``node`` binary. On any other machine those scripts fail with a
  ``FileNotFoundError`` about a path that means nothing to the reader -- and the path had
  already gone stale on the machine it named, which is how a frozen runtime claim stops
  being re-measurable without anyone noticing. A verification harness whose own runner
  cannot be located on the user's machine is not reproducible, whatever its verdicts say.
* **Two functions named ``veritas_home()`` disagreed about side effects.** Same path,
  but :func:`veritas.provider_registry.veritas_home` created the directory while
  ``desktop/prefs`` did not -- deliberately, because the desktop contract says opening a
  workspace must not create a meta root. A "getter" that writes to the filesystem is a
  hazard the moment a third caller assumes it is pure, so the two semantics are now
  stated as one function with one explicit flag.
* **No diagnostic surface existed.** A user facing "the desktop suite is green here and
  red there" had nothing to paste. The 2026-09-19 audit needed an ambient
  ``PYTHONDONTWRITEBYTECODE`` difference to explain it; that variable was invisible to
  every report.

:func:`fingerprint` answers the question in one structured object, and every gate report
that claims a verdict carries it. Credentials are reported as **presence**, never as
values: a diagnostic that pastes a key into a bug report has traded one failure for a
worse one.

This module changes no authority. It resolves paths and reports facts; it cannot
authorize, verify, or reach ``DONE``.
"""

from __future__ import annotations

import importlib.metadata
import importlib.util
import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path

from . import brand

VERITAS_HOME_ENV = "VERITAS_HOME"
PI_PKG_ENV = "PI_PKG"
NODE_BIN_ENV = "VERITAS_NODE_BIN"
QT_PYTHON_ENV = "VERITAS_QT_PYTHON"

#: The one spelling of the user-level product-home directory. P6-D/E-H H1: three modules
#: used to construct ``Path.home() / ".veritas"`` independently, so a change to this name
#: had three places to be missed in. The owner ruling (E1) keeps the historical name for
#: this major; the point of the constant is that there is now exactly one place to change.
USER_HOME_DIRECTORY = ".veritas"

#: The suffix that names a project's meta root, ``.<repo-name><suffix>``. H2: the formula
#: itself now lives in :func:`meta_root_for`, this is the one literal it is built from.
META_ROOT_SUFFIX = ".veritas"

#: H3: the CLI's default authority store, spelled once. ``veritas run``'s ``--state-db``
#: default and the ``doctor``/``stores`` diagnostic both read this, so the report cannot
#: claim a location the flag does not use. Relative to the working directory, on purpose:
#: ``prerequisites.require_store_outside_repo`` is what keeps it out of the operated repo.
DEFAULT_STATE_DB_PATH = Path("runtime") / "veritas.sqlite3"
DEFAULT_STATE_DB_DISPLAY = DEFAULT_STATE_DB_PATH.as_posix()

#: The Pi packages the runtime integration imports. Pinned by ADR-0038's posture:
#: an upgrade is a decision with a compatibility window, not an accident of whatever
#: happens to be installed globally.
PI_PACKAGE = "@earendil-works/pi-coding-agent"
PI_SUPPORTED_VERSION_RANGE = "0.85.x"


class EnvironmentError_(RuntimeError):
    """A prerequisite is missing or ambiguous, with the fix in the message.

    Named with a trailing underscore so it can never be confused with the builtin
    ``OSError`` a caller might be catching on the way past it.
    """


def user_home_default() -> Path:
    """The product home with no environment override applied -- the pure default.

    Split out of :func:`veritas_home` because the credential-config contract
    (``VERITAS_CONFIG_HOME``, see U7's ruling) needs the same *default* directory while
    keeping its own override variable. Sharing the default is not the same as sharing the
    setting: two contracts, one spelling of where they land when nothing is set.
    """
    return Path.home() / USER_HOME_DIRECTORY


def veritas_home(create: bool = False) -> Path:
    """Where user-level product state lives.

    ``create=True`` exists because two callers genuinely want different things and were
    expressing it by having two functions with the same name: the provider registry
    writes ``providers.json`` and needs the directory, the desktop only wants to know
    where preferences *would* live, and the desktop contract forbids opening a workspace
    from materialising a meta root. Saying it in the signature is the fix.

    This is the ONLY product-home resolver (H1). ``tui/config.py`` used to re-derive it
    and ``provider_registry``/``desktop/prefs`` used to declare an unused copy of the env
    name; all of them delegate here now, so the resolved path for identical inputs cannot
    differ between surfaces.
    """
    override = os.environ.get(VERITAS_HOME_ENV)
    base = Path(override) if override else user_home_default()
    if create:
        base.mkdir(parents=True, exist_ok=True)
    return base


def meta_root_for(repo: Path | str) -> Path:
    """The per-project meta root for ``repo``: a hidden sibling named after its directory.

    H2's single formula. ``VeritasApp``, the memory-graph adapter and the TUI's direct
    task lookup each used to build ``f".{name}.veritas"`` themselves; three copies meant
    three places for the rule to drift. The rule is deliberately unchanged, including
    the consequence the owner closed as U6: renaming the checkout directory is an
    explicit relocation event, and nothing here searches for an older root.
    """
    root = Path(repo)
    return root.parent / f".{root.name}{META_ROOT_SUFFIX}"


def _home_label() -> str:
    """The doctor row label for the product home: the **product** name, not the path's name.

    H6. It used to read ``veritas home``, which told a reader the product was called
    Veritas. The path printed beside it stays ``~/.veritas`` -- that is the technical
    identity E1 keeps for this major -- so only the label is derived, from the display
    authority. Padded to the column every other fingerprint line already uses.
    """
    return f"{brand.DISPLAY_ASCII} home".ljust(18)


def pi_package_presence(
    env: dict[str, str] | None = None,
) -> tuple[Path | None, str | None]:
    """Return ``(path, problem)`` without raising -- for callers that must *report*.

    ``resolve_pi_package`` is for code that is about to use the runtime and therefore
    has to fail closed. A health check and a test's skip reason are the opposite case:
    they must describe an absent runtime and keep going. Both read this one function so
    the diagnosis a user sees cannot drift from the reason a test skipped.
    """
    source = os.environ if env is None else env
    configured = source.get(PI_PKG_ENV)
    if not configured:
        return None, (
            f"{PI_PKG_ENV} is not set, so the Pi runtime cannot be located. "
            f"Point it at an installed {PI_PACKAGE} package directory, e.g. "
            f"{PI_PKG_ENV}=<npm root>/node_modules/{PI_PACKAGE}. "
            f"Supported versions: {PI_SUPPORTED_VERSION_RANGE} (ADR-0038)."
        )
    path = Path(configured)
    if not (path / "dist" / "index.js").is_file():
        return path, (
            f"{PI_PKG_ENV}={path.as_posix()} does not look like the {PI_PACKAGE} package: "
            f"{(path / 'dist' / 'index.js').as_posix()} is missing. "
            "Check the path, or reinstall the package."
        )
    return path, None


def resolve_pi_package(env: dict[str, str] | None = None) -> Path:
    """Locate the Pi package, or say exactly what to set.

    There is deliberately no fallback to a machine-specific path. A default that works
    on one laptop and produces a ``FileNotFoundError`` naming someone else's home
    directory on another is worse than no default, because the message points at the
    wrong thing to fix.
    """
    path, problem = pi_package_presence(env)
    if problem is not None:
        raise EnvironmentError_(problem)
    return path  # type: ignore[return-value]


def resolve_node(env: dict[str, str] | None = None) -> str:
    """The Node interpreter the Pi driver runs under, found the normal way."""
    source = os.environ if env is None else env
    configured = source.get(NODE_BIN_ENV)
    if configured:
        if Path(configured).is_file():
            return configured
        raise EnvironmentError_(f"{NODE_BIN_ENV}={configured} is not a file.")
    found = shutil.which("node")
    if found:
        return found
    raise EnvironmentError_(
        "no `node` on PATH, and the Pi runtime is a Node package. Install Node "
        "(the runtime integration is tested on 22.x) or set "
        f"{NODE_BIN_ENV} to the interpreter."
    )


def gui_python(env: dict[str, str] | None = None) -> tuple[Path | None, str | None]:
    """Which interpreter can actually construct a window -- asked, never assumed.

    Two interpreters certify different halves of this product (the desktop gate needs
    PySide6, the frozen canonical suite must not have it). Until WP-56 the second
    interpreter was *found* by a level test that tried a hard-coded ``D:/venvs/...``
    path, which is one machine's layout wearing the costume of a general rule.

    Order: :data:`QT_PYTHON_ENV`, then the running interpreter, then nothing. It
    returns ``(None, reason)`` rather than guessing, because a Qt check that silently
    falls back to an interpreter without Qt reports a coverage it never measured.
    """
    source = os.environ if env is None else env
    candidates: list[Path] = []
    configured = source.get(QT_PYTHON_ENV)
    if configured:
        candidate = Path(configured)
        if not candidate.is_file():
            return None, f"{QT_PYTHON_ENV}={candidate.as_posix()} is not a file."
        candidates.append(candidate)
    candidates.append(Path(sys.executable))
    for candidate in candidates:
        probe = subprocess.run(
            [str(candidate), "-c", "import PySide6"],
            capture_output=True,
            timeout=120,
            shell=False,
        )
        if probe.returncode == 0:
            return candidate, None
    if configured:
        return None, (
            f"neither {QT_PYTHON_ENV}={Path(configured).as_posix()} nor "
            f"{Path(sys.executable).as_posix()} imports PySide6."
        )
    return None, (
        f"{Path(sys.executable).as_posix()} does not import PySide6 and "
        f"{QT_PYTHON_ENV} is unset, so no interpreter is declared as the GUI one. "
        f"Set {QT_PYTHON_ENV} to the interpreter that has PySide6."
    )


def git_available() -> bool:
    try:
        completed = subprocess.run(
            ["git", "--version"], capture_output=True, text=True, timeout=10, shell=False
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return completed.returncode == 0


def store_policy() -> dict:
    """Where each surface keeps its authority store, and why they differ.

    Recorded rather than merged: the two locations are both deliberate. ``veritas run``
    takes an explicit ``--state-db`` (default CWD-relative, refused inside the operated
    repo by ``prerequisites.require_store_outside_repo``), while every
    ``VeritasApp``-driven surface -- daily, TUI, desktop -- writes under the app's
    ``meta_root``, which is a hidden sibling of the repo. Collapsing them would be a
    persistence migration with no defect to justify it.

    What changed in P6-D/E-H is *how this is spelled*: the default DB path and the meta-root
    name come from :data:`DEFAULT_STATE_DB_DISPLAY` and :data:`META_ROOT_SUFFIX` instead of
    being re-typed, so this report cannot drift from what the CLI actually defaults to
    (H3), and the credential-config contract is listed as its own surface with its own
    override variable because ``VERITAS_CONFIG_HOME`` is **not** an alias of
    ``VERITAS_HOME`` -- different settings that happen to share a default directory (U7).
    """
    from .credentials import CONFIG_HOME_ENV, config_path  # lazy: credentials reads this module

    return {
        "veritas_run": {
            "flag": "--state-db",
            "default": f"{DEFAULT_STATE_DB_DISPLAY} (CWD-relative)",
            "guard": "refused inside the operated repo unless --allow-store-inside-repo",
        },
        "veritas_daily_tui_desktop": {
            "location": "<meta_root>/<task_id>/state.sqlite3",
            "meta_root_default": "hidden sibling of the repo, not inside it",
            "meta_root_formula": f".<repo-name>{META_ROOT_SUFFIX}",
        },
        "user_level": {"home": str(veritas_home()), "env_override": VERITAS_HOME_ENV},
        "credential_config": {
            "location": str(config_path()),
            "env_override": CONFIG_HOME_ENV,
            "relation_to_home": "distinct setting; only the default directory is shared",
        },
    }


def pin_bytecode_policy() -> None:
    """Decide, once, that a measurement run writes no ``.pyc`` next to the tree.

    ``PYTHONDONTWRITEBYTECODE`` is inherited from whichever shell happened to start the
    run. Left to that, one commit is green on a shell that sets it and red on one that
    does not, because ``__pycache__`` appearing inside the operated repository changes
    what the ownership baseline sees. Setting both halves -- the running interpreter and
    the environment children inherit -- makes the condition a property of the product
    instead of a property of someone's profile.

    This is a measurement-hygiene setting, not a verdict: it cannot make a failing gate
    pass, it makes two runs of the same commit comparable.
    """
    sys.dont_write_bytecode = True
    os.environ["PYTHONDONTWRITEBYTECODE"] = "1"


def credential_presence(env: dict[str, str] | None = None) -> dict[str, bool]:
    """Which credential slots are populated. Values are never returned.

    The names are reported, not the secrets: a fingerprint is meant to be pasted into a
    bug report, and a diagnostic that leaks a key turns a reproducibility problem into a
    compromise.

    H5: the roster used to be typed out here, and it had drifted from what the product can
    authenticate with -- it named ``VERITAS_API_KEY``, ``AZURE_OPENAI_API_KEY`` and
    ``ANTHROPIC_API_KEY``, none of which any provider profile reads. A user who set one
    because ``doctor`` asked got a report line and no credential. The list is now derived
    from :func:`veritas.provider.credential_env_names`, so a name can only be advertised if
    a supported profile consumes it.
    """
    from .provider import credential_env_names  # lazy: the provider layer owns the profiles

    source = os.environ if env is None else env
    return {name: bool(source.get(name)) for name in credential_env_names()}


def fingerprint(*, run_git_probe: bool = True) -> dict:
    """Everything a measurement must state to be comparable elsewhere.

    Each field exists because its absence caused a real misreading:
    ``pyside6`` because a green suite once meant the GUI never ran;
    ``dont_write_bytecode`` because the same commit was green on one shell and red on
    another; ``pi_package`` because the runtime under test was identified by whoever
    last edited a script.
    """
    try:
        pyside6_version = importlib.metadata.version("PySide6")
    except importlib.metadata.PackageNotFoundError:
        pyside6_version = None

    pi_configured = os.environ.get(PI_PKG_ENV)
    payload = {
        "schema": "veritas.environment/1",
        "platform": platform.system().lower(),
        "os_release": platform.release(),
        "python_executable": sys.executable,
        "python_version": platform.python_version(),
        "pyside6_available": importlib.util.find_spec("PySide6") is not None,
        "pyside6_version": pyside6_version,
        "dont_write_bytecode": bool(sys.dont_write_bytecode),
        "pythondontwritebytecode": os.environ.get("PYTHONDONTWRITEBYTECODE"),
        "pythonioencoding": os.environ.get("PYTHONIOENCODING"),
        "stdout_encoding": getattr(sys.stdout, "encoding", None),
        "cwd": str(Path.cwd()),
        "veritas_home": str(veritas_home()),
        "pi_package_configured": pi_configured,
        "pi_package_env": PI_PKG_ENV if pi_configured else "UNSET",
        "node_bin": os.environ.get(NODE_BIN_ENV) or shutil.which("node"),
        "git_available": git_available() if run_git_probe else None,
        "credentials_present": credential_presence(),
        "stores": store_policy(),
    }
    return payload


def certifiability() -> dict:
    """Split this machine's environment into claims it backs and claims it must refuse.

    One function feeds both surfaces that answer "can you prove that here?": the CLI's
    ``veritas doctor`` and the desktop's 本机 pane. They used to be able to disagree,
    which is how a machine ends up reported as ready in one window and not in another.

    Note the asymmetry with ``doctor``'s exit code: a missing Pi runtime is a *refused
    claim* here and a *fatal prerequisite* there, because the CLI is often run to learn
    about a machine that cannot run tasks, while ``doctor`` is asked to certify a
    runtime. Same facts, two questions -- so the lists are shared and the verdict is not.
    """
    payload = fingerprint()
    pi_path, pi_problem = pi_package_presence()
    qt_path, qt_problem = gui_python()
    payload["pi_package_resolved"] = str(pi_path) if pi_path else None
    payload["qt_python_resolved"] = str(qt_path) if qt_path else None

    can: list[str] = []
    cannot: list[str] = []

    if payload["git_available"]:
        can.append("git 可运行：文件所有权基线能在本机建立")
    else:
        cannot.append("git 不可运行：任何「谁改了哪些文件」的主张本机都不能证")

    if pi_problem:
        cannot.append(f"Pi 运行时：{pi_problem}")
    else:
        can.append(f"Pi 运行时可定位：{pi_path}")

    if qt_path:
        can.append(f"桌面半侧可由该解释器认证：{qt_path}")
    else:
        cannot.append(f"桌面半侧：{qt_problem}")

    encoding = (payload["stdout_encoding"] or "").lower()
    if encoding in ("utf-8", "utf8"):
        can.append(f"标准输出是 {payload['stdout_encoding']}：机器可读报告可直接落盘或管道")
    else:
        cannot.append(
            f"标准输出编码是 {payload['stdout_encoding'] or '未知'}：把 JSON 直接打到 stdout 的写法"
            "会在中文/非 ASCII 处被截断（`proto_capture` 已自带 UTF-8 通道）"
        )

    if payload["dont_write_bytecode"]:
        can.append("字节码策略已钉住：测量不在被测量的树里留下 __pycache__")
    else:
        cannot.append(
            "字节码策略未钉住：本次运行可能在树里写入 __pycache__，"
            "而经 run_tests / desktop_gate / wave_gate 进入时此条不会出现"
        )

    if any(payload["credentials_present"].values()):
        can.append("凭据以「存在/不存在」呈现，值永不进入本面板")

    return {
        "text": render_fingerprint(payload),
        "can_certify": can,
        "cannot_certify": cannot,
        "fingerprint": payload,
    }


def render_fingerprint(payload: dict) -> str:
    """Human-readable, one fact per line, safe to paste."""
    lines = [
        f"platform          : {payload['platform']} {payload['os_release']}",
        f"python            : {payload['python_version']} ({payload['python_executable']})",
        f"PySide6           : {payload['pyside6_version'] or 'ABSENT'}",
        "gui interpreter   : "
        + (
            payload["qt_python_resolved"]
            if payload.get("qt_python_resolved")
            else "UNDECLARED -- Qt-dependent checks skip visibly"
        ),
        f"bytecode          : dont_write={payload['dont_write_bytecode']} "
        f"env={payload['pythondontwritebytecode'] or '<unset>'}",
        f"io encoding       : stdout={payload['stdout_encoding']} env={payload['pythonioencoding'] or '<unset>'}",
        f"cwd               : {payload['cwd']}",
        f"{_home_label()}: {payload['veritas_home']}",
        f"pi package        : {payload['pi_package_configured'] or payload['pi_package_env']}",
        f"node              : {payload['node_bin'] or 'NOT FOUND'}",
        f"git               : {'available' if payload['git_available'] else 'NOT FOUND'}",
        "credentials       : "
        + ", ".join(f"{k}={'set' if v else 'unset'}" for k, v in payload["credentials_present"].items()),
        "stores            :",
    ]
    for surface, rule in payload["stores"].items():
        detail = rule.get("location") or rule.get("default") or rule.get("home") or ""
        lines.append(f"  {surface:<28}: {detail}")
    return "\n".join(lines)
