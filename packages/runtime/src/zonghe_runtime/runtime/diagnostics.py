"""RH0 §15/§16/§19 — build identity, startup diagnostics, and a redacted support bundle.

**Why this module exists.** RH0 §15 requires that the owner be able to know exactly which
build is under test; §16 requires that startup failures be actionable rather than a
traceback, a hang, or a blank window; §19 requires one easy way to collect evidence when
something goes wrong. All three are the same missing thing: a small, honest surface that
reports what the Runtime is connected to and what went wrong when it is not.

**What it is NOT.** It is not a telemetry platform (§19 explicitly forbids building one),
it is not a new authority surface, and it decides nothing. Every field it reports is read
from an existing component or from git; it mints no identity of its own.

**The redaction rule is structural, not a filter.** §15 and §19 forbid API keys, provider
tokens, credentials, secrets, full environment dumps, and unrelated personal files. Rather
than collecting broadly and then scrubbing — which fails the first time somebody adds a
field — this module builds its report from an **allow-list**. It never reads `os.environ`
wholesale; it reads the handful of named variables that carry build identity. A secret
cannot leak through a field that was never populated, which is the only redaction property
that survives future edits.

**Diagnosability without a coding agent (§RH0 0.5).** Every failure carries a
human-readable `summary`, an `action` the user can take, and a `technical` detail meant for
a log rather than a dialog. The three are separate fields because they have three different
audiences.
"""

from __future__ import annotations

import json
import os
import platform
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

#: The only environment variables this module will ever read. Deliberately tiny and
#: deliberately named: anything not on this list cannot appear in a report, so a secret
#: added to the environment tomorrow is invisible here by construction rather than by a
#: scrubber someone has to remember to update.
ALLOWED_ENV_KEYS: tuple[str, ...] = (
    "ZONGHE_RUN_HOME",
    "VERITAS_RUN_HOME",
)

#: Product identity (§21). The user-facing brand is 综核 Zonghe; `veritas` remains the
#: technical Python namespace and is not renamed.
PRODUCT_NAME = "综核 Zonghe"
PRODUCT_SLUG = "zonghe"


# ======================================================================================
# Build identity
# ======================================================================================


def _git(path: Path | None, *args: str) -> str:
    """One git query, or a named reason there is none. Never raises."""
    if path is None or not Path(path).is_dir():
        return ""
    try:
        proc = subprocess.run(
            ["git", *args], cwd=str(path), stdin=subprocess.DEVNULL, capture_output=True,
            text=True, encoding="utf-8", errors="replace", timeout=20,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    if proc.returncode != 0:
        return ""
    return (proc.stdout or "").strip()


@dataclass(frozen=True)
class BuildIdentity:
    """What build is this? Facts only; no field here is authority."""

    core_head: str = ""
    core_branch: str = ""
    runtime_head: str = ""
    runtime_branch: str = ""
    runtime_version: str = ""
    protocol: str = ""
    schema_digest: str = ""
    python: str = ""
    platform: str = ""
    core_client: str = ""
    core_connected: bool = False

    def as_dict(self) -> dict[str, object]:
        return {
            "core_head": self.core_head,
            "core_branch": self.core_branch,
            "runtime_head": self.runtime_head,
            "runtime_branch": self.runtime_branch,
            "runtime_version": self.runtime_version,
            "protocol": self.protocol,
            "schema_digest": self.schema_digest,
            "python": self.python,
            "platform": self.platform,
            "core_client": self.core_client,
            "core_connected": self.core_connected,
        }

    def lines(self) -> list[str]:
        """A compact, human-readable rendering for an About/Diagnostics panel."""
        def short(sha: str) -> str:
            return sha[:12] if sha else "unavailable"

        return [
            f"Product:        {PRODUCT_NAME}",
            f"Runtime build:  {short(self.runtime_head)}"
            + (f" ({self.runtime_branch})" if self.runtime_branch else ""),
            f"Core build:     {short(self.core_head)}"
            + (f" ({self.core_branch})" if self.core_branch else ""),
            f"Protocol:       {self.protocol or 'unavailable'}",
            f"Schema digest:  {self.schema_digest or 'unavailable'}",
            f"Core client:    {self.core_client or 'not configured'}",
            f"Core peer:      {'connected' if self.core_connected else 'not connected'}",
            f"Interpreter:    {self.python}",
            f"Platform:       {self.platform}",
        ]


def build_identity(
    *,
    core_root: Path | None = None,
    runtime_root: Path | None = None,
    client: object | None = None,
) -> BuildIdentity:
    """Assemble the build identity from what is actually present.

    `client` is the live `RealCoreClient` when one exists, and it is the ONLY source of
    the connection state: the identity does not probe, spawn, or guess. A build with no
    client reports `core_client: "not configured"`, which is the honest answer and the one
    that matters most during a startup failure.
    """
    protocol = ""
    digest = ""
    client_name = ""
    connected = False

    if client is not None:
        client_name = type(client).__name__
        try:
            from ..abi.schema_pin import PINNED_PROTOCOL_VERSION, PINNED_SCHEMA_DIGEST
            protocol = PINNED_PROTOCOL_VERSION
            digest = PINNED_SCHEMA_DIGEST
        except Exception:  # noqa: BLE001 — identity must never raise
            pass
        try:
            proc = getattr(client, "_proc", None)
            connected = proc is not None and proc.poll() is None
        except Exception:  # noqa: BLE001
            connected = False

    if not protocol:
        try:
            from ..abi.schema_pin import PINNED_PROTOCOL_VERSION, PINNED_SCHEMA_DIGEST
            protocol = PINNED_PROTOCOL_VERSION
            digest = PINNED_SCHEMA_DIGEST
        except Exception:  # noqa: BLE001
            pass

    version = ""
    try:
        from .. import __version__ as _v
        version = _v
    except Exception:  # noqa: BLE001
        pass

    return BuildIdentity(
        core_head=_git(core_root, "rev-parse", "HEAD"),
        core_branch=_git(core_root, "rev-parse", "--abbrev-ref", "HEAD"),
        runtime_head=_git(runtime_root, "rev-parse", "HEAD"),
        runtime_branch=_git(runtime_root, "rev-parse", "--abbrev-ref", "HEAD"),
        runtime_version=version,
        protocol=protocol,
        schema_digest=digest,
        python=platform.python_version(),
        platform=f"{platform.system()} {platform.release()}",
        core_client=client_name,
        core_connected=connected,
    )


# ======================================================================================
# Startup failures — actionable, never a traceback
# ======================================================================================


@dataclass(frozen=True)
class StartupFailure:
    """One startup failure, in the three registers its three audiences need.

    `summary` is what a user reads. `action` is what they can DO. `technical` is what goes
    into a log so the failure is diagnosable without a coding agent attached (§0.5).
    """

    code: str
    summary: str
    action: str
    technical: str = ""
    detail: dict[str, object] = field(default_factory=dict)

    def as_dict(self) -> dict[str, object]:
        return {
            "code": self.code,
            "summary": self.summary,
            "action": self.action,
            "technical": self.technical,
            "detail": self.detail,
        }

    def message(self) -> str:
        """The single human-readable block. No traceback, no bare exception name."""
        parts = [self.summary, "", f"What to do: {self.action}"]
        if self.technical:
            parts += ["", f"Technical detail: {self.technical}"]
        return "\n".join(parts)


def _resolved_state_paths(meta_root: Path | None) -> dict[str, object]:
    """The resolved state root and DB directory, for a failure report. Never raises.

    **HF1.** §7 requires the diagnostics to expose the resolved Runtime state root and DB path, so
    a failure is diagnosable without a coding agent attached. Before HF1 the bundle carried only the
    workspace, and the single most common startup failure was precisely a *state root* problem —
    which meant the report did not contain the one path that was wrong.

    Read defensively: this runs while composing a failure report, so a broken environment must
    degrade to empty strings rather than replacing one failure with another.
    """
    detail: dict[str, object] = {
        "state_root": "",
        "state_root_source": "",
        "db_dir": "",
    }
    try:
        from .durability import RUN_HOME_ENV, run_home, run_db_path
    except Exception:  # noqa: BLE001
        return detail

    try:
        root = run_home()
        detail["state_root"] = str(root)
        detail["state_root_source"] = (
            f"${RUN_HOME_ENV}" if os.environ.get(RUN_HOME_ENV) else "default"
        )
        detail["state_root_exists"] = root.is_dir()
    except Exception:  # noqa: BLE001
        return detail

    # The run id is unknown at startup-failure time, so only the *directory* the store would live
    # in is reported. It is the part that was wrong in the owner's failure, and naming a per-run
    # path this build cannot know would be an invented value.
    if meta_root is not None:
        try:
            detail["db_dir"] = str(Path(meta_root) / "…")
        except Exception:  # noqa: BLE001
            pass
    try:
        detail["db_dir"] = str(run_db_path("…").parent)
    except Exception:  # noqa: BLE001
        pass
    return detail


def classify_startup_error(exc: BaseException, *, core_root: Path | None = None,
                           meta_root: Path | None = None) -> StartupFailure:
    """Turn a startup exception into an actionable failure.

    The mapping is by exception TYPE from the Runtime's own typed failure hierarchy,
    never by string matching: `SchemaPinMismatch`, `CoreUnavailable` and the validation
    errors are distinct types precisely so a caller can respond differently, and a
    message-matching classifier would quietly stop working the day a message changed.

    **HF1 — the underlying cause is unwrapped.** The composition root raises
    `SessionRefused(..., cause=exc)`, and the state-root and sqlite failures that used to reach
    here as a bare `OperationalError` now arrive wrapped. Classifying the wrapper would fall
    through to the generic arm and lose the specific, actionable message, so the typed cause is
    used when one is present.
    """
    cause = getattr(exc, "cause", None)
    if isinstance(cause, BaseException):
        exc = cause
    name = type(exc).__name__
    if name == "CoreV05Refused":
        from .real_core_client_v05 import PROFILE_STARTUP_FIELDS

        code = getattr(exc, "code", None)
        if code in PROFILE_STARTUP_FIELDS:
            detail = {"configuration": "permission_profile"}
            field = PROFILE_STARTUP_FIELDS[code]
            if field is not None:
                detail["field"] = field
            return StartupFailure(
                code=code,
                summary="The explicitly configured permission profile was refused before the run started.",
                action="Check the trusted permission_profile configuration against a known-good copy.",
                detail=detail,
            )
    text = str(exc)

    if name == "StateRootRefused":
        # §4/§5: the state directory is not configured or not writable. This is the failure the
        # owner actually hit, and it must never again be rendered as a raw SQLite errno.
        return StartupFailure(
            code="RUNTIME_STATE_DIR_UNUSABLE",
            summary=(
                "The Runtime state directory is not configured or not writable, so Zonghe "
                "could not open its durable run store. No work was begun and nothing was changed."
            ),
            action=(
                "Set ZONGHE_RUN_HOME to a directory you can write that is outside both "
                "repositories and outside the selected workspace, then start again. If you did not "
                "set it, Zonghe is using its default under your local application data folder — "
                "check that this path exists and is writable, or point ZONGHE_RUN_HOME somewhere "
                "else. The exact directory is named below."
            ),
            technical=text[:600],
            detail={
                "meta_root": str(meta_root) if meta_root else "",
                "core_root": str(core_root) if core_root else "",
                **_resolved_state_paths(meta_root),
            },
        )

    if name == "SchemaPinMismatch":
        return StartupFailure(
            code="SCHEMA_PIN_MISMATCH",
            summary=(
                "This build's pinned contract does not match the Core it was pointed at. "
                "The two are incompatible, so nothing was started."
            ),
            action=(
                "Check that the Core repository and the Runtime are from the same "
                "release. Reinstalling both from the same version fixes this; running "
                "against a mismatched checkout cannot."
            ),
            technical=text[:600],
            detail={"core_root": str(core_root) if core_root else ""},
        )

    if name == "CoreUnavailable":
        return StartupFailure(
            code="CORE_UNAVAILABLE",
            summary=(
                "The Core engine could not be started. Zonghe needs it to decide "
                "anything, so the session did not begin."
            ),
            action=(
                "Confirm the Core checkout exists and Python can run it. The exact path "
                "is in the technical detail below."
            ),
            technical=text[:600],
            detail={
                "core_root": str(core_root) if core_root else "",
                "core_root_exists": bool(core_root and Path(core_root).is_dir()),
                "python": sys.executable,
            },
        )

    if name in ("ValidationError", "ValidationErrorV2"):
        return StartupFailure(
            code="INVALID_CONFIGURATION",
            summary="A configuration file could not be read. The session did not begin.",
            action=(
                "Check the workspace specification or operator permission profile named "
                "below against a known-good copy."
            ),
            technical=text[:600],
            detail={"meta_root": str(meta_root) if meta_root else ""},
        )

    if name in ("PermissionError", "OSError"):
        return StartupFailure(
            code="WORKSPACE_NOT_WRITABLE",
            summary=(
                "The workspace could not be opened for writing, so no work could be "
                "started there."
            ),
            action=(
                "Choose a different workspace folder that this user can write to, and "
                "make sure it is not inside a protected location."
            ),
            technical=f"{name}: {text}"[:600],
            detail={"meta_root": str(meta_root) if meta_root else ""},
        )

    return StartupFailure(
        code="STARTUP_FAILED",
        summary="Zonghe could not start. No work was begun and nothing was changed.",
        action=(
            "Export diagnostics from the Help menu and share the bundle; the technical "
            "detail below identifies the failing component."
        ),
        technical=f"{name}: {text}"[:600],
    )


# ======================================================================================
# Support bundle (§19) — allow-listed, never a broad collection
# ======================================================================================


def _read_env_allowlist() -> dict[str, str]:
    """Only the named, non-secret variables. This is the whole environment surface."""
    return {key: os.environ[key] for key in ALLOWED_ENV_KEYS if key in os.environ}


def _tail_lines(path: Path, limit: int = 200) -> list[str]:
    if not path.is_file():
        return []
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    return text.splitlines()[-limit:]


def build_support_bundle(
    *,
    identity: BuildIdentity,
    failure: StartupFailure | None = None,
    meta_root: Path | None = None,
    run_id: str = "",
    authority_revision: str = "",
    phase: str = "",
    runtime_log: Path | None = None,
) -> dict[str, object]:
    """The §19 bundle: enough to diagnose, and nothing that could leak.

    Every field is either an allow-listed environment value, a build identity read from
    git or the pin, a correlation identifier the Runtime already uses, or a bounded tail of
    a Runtime log the user chose to locate. There is no environment dump, no credential
    read, and no filesystem walk.
    """
    bundle: dict[str, object] = {
        "bundle_schema": "zonghe.support_bundle/v1",
        "product": PRODUCT_NAME,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "build": identity.as_dict(),
        "environment_allowlisted": _read_env_allowlist(),
        "selection": {
            "workspace": str(meta_root) if meta_root else "",
            "run_id": run_id,
            "phase": phase,
            "authority_revision": authority_revision,
        },
        # §7 of HF1: the resolved state root and the directory the run store lives in. Paths only —
        # no environment dump, no credentials, and nothing read from outside the allow-list above.
        "state": _resolved_state_paths(meta_root),
    }
    if failure is not None:
        bundle["failure"] = failure.as_dict()
    if runtime_log is not None:
        bundle["runtime_log_path"] = str(runtime_log)
        bundle["runtime_log_tail"] = _tail_lines(runtime_log)

    # The bundle asserts its own redaction, so a future edit that added a broad field is
    # caught by a control rather than by an incident.
    bundle["redaction"] = {
        "policy": "allow-list",
        "allowed_env_keys": list(ALLOWED_ENV_KEYS),
        "excludes": [
            "API keys", "provider tokens", "credentials", "secrets",
            "full environment dump", "unrelated personal files",
        ],
    }
    return bundle


def write_support_bundle(bundle: dict[str, object], destination: Path) -> Path:
    """Write the bundle as UTF-8 JSON, creating parents. Returns the path written."""
    destination = Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(
        json.dumps(bundle, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return destination
