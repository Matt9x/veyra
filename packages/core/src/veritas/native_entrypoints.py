"""Explicit compatibility routing into the existing Native desktop service.

No provider, Actor, daemon or authority is constructed here. Unsupported legacy
execution arguments cannot choose the old production loop when Native is absent.
"""
from __future__ import annotations

import argparse
import sys

NATIVE_COMMANDS = frozenset({"start", "status", "answer", "approve", "pause", "cancel", "resume", "fork", "artifact", "message", "timeline", "providers", "capabilities", "select", "confirm-draft", "verify", "review", "settings"})


def _refuse(code="CONTRACT_UNSUPPORTED"):
    print(code, file=sys.stderr)
    return 2


def _native_main(args):
    try:
        from zonghe_runtime.runtime.native_cli import main
    except ImportError:
        return _refuse("NATIVE_RUNTIME_UNAVAILABLE")
    return main(args)


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        raise ValueError("CONTRACT_UNSUPPORTED")


def dispatch_desktop_argv(argv) -> int | None:
    """Route desktop argv the legacy parser rejected to the native service.

    UPG7 contract: with the Runtime unavailable this refuses
    ``NATIVE_RUNTIME_UNAVAILABLE`` (exit 2) -- it never falls back into a legacy
    actor. ``--help`` never reaches here: the legacy parser handles it before
    any prerequisite is consulted (frozen T6 ordering).
    """
    args = list(argv) if argv is not None else sys.argv[1:]
    if not args:
        return None
    return dispatch_native(args, surface="desktop")


def dispatch_native(argv=None, *, surface="cli") -> int | None:
    args = list(argv) if argv is not None else sys.argv[1:]
    if args in (["--help"], ["-h"]):
        # G05.1: the compatibility banner goes to stderr so the legacy surface's
        # own `usage:` line stays the first stdout line (P6-B pins that ordering).
        print("Native shared-service commands: start/status/answer/approve/pause/cancel/resume/fork/select/artifact/message/timeline/providers/capabilities/settings.\n"
              "Use --state-root DIR before the command; no unavailable-host fallback into a legacy Actor.\n"
              "Legacy doctor/demo and historical read-only queries remain explicit compatibility paths.",
              file=sys.stderr)
        return None
    if surface == "cli" and args and args[0] in {"doctor", "demo"}:
        # demo already creates its own TemporaryDirectory+ScriptedProvider;
        # doctor and legacy help remain explicitly read-only compatibility.
        return None
    if surface == "desktop":
        return _refuse("DESKTOP_SURFACE_EXCLUDED")
    if surface == "tui" and not args:
        print("LEGACY_TUI_SHARED_SERVICE_STATUS", file=sys.stderr)
        return _native_main(["status"])
    if surface == "daily" and args and args[0] == "run":
        parser = _Parser(add_help=False)
        parser.add_argument("command")
        parser.add_argument("--repo", required=True)
        parser.add_argument("--request", required=True)
        try:
            parsed = parser.parse_args(args)
        except ValueError:
            return _refuse()
        return _native_main(["start", "--workspace", parsed.repo, parsed.request])
    if surface == "daily" and args and args[0] in {"diff", "history", "search", "title", "status"} and "--repo" in args:
        if "--set" in args or "--allow-commands" in args:
            return _refuse()
        return None  # legacy historical queries, not an execution route
    # Global Native options are parsed by its one existing client parser.
    command = next((a for a in args if a in NATIVE_COMMANDS), None)
    if command is not None:
        return _native_main(args)
    return _refuse()
