"""Restricted JSON-lines host API. Stdout contains protocol frames only."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import BinaryIO

from .contracts import MAX_FRAME_BYTES, error_reply
from .service import DesktopService, ServiceError, default_state_root, state_root_overlaps_workspace


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def _reject_constant(_):
    raise ValueError("nonfinite value")


def serve(source: BinaryIO, destination: BinaryIO, service: DesktopService) -> int:
    while not service.shutdown_requested:
        raw = source.readline(MAX_FRAME_BYTES + 1)
        if not raw:
            return 0
        if len(raw) > MAX_FRAME_BYTES:
            # Close the channel instead of consuming an unbounded hostile frame.
            reply = error_reply(None, "MESSAGE_TOO_LARGE")
            destination.write(json.dumps(reply).encode() + b"\n")
            destination.flush()
            return 2
        try:
            request = json.loads(raw.decode("utf-8", errors="strict"), object_pairs_hook=_unique_object, parse_constant=_reject_constant)
        except (ValueError, UnicodeError, RecursionError):
            reply = error_reply(None, "MALFORMED_FRAME")
        else:
            reply = service.handle(request)
        encoded = json.dumps(reply, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode("utf-8")
        if len(encoded) > MAX_FRAME_BYTES:
            encoded = json.dumps(error_reply(reply.get("requestId"), "RESPONSE_TOO_LARGE")).encode()
        destination.write(encoded + b"\n")
        destination.flush()
    return 0


def create_service(state_root: Path, config_path: Path | None = None, *, settings_store=None) -> DesktopService:
    """Keep settings recovery available when Native task composition cannot start."""
    from .native_config import load_native_backend
    from .native_settings import NativeSettingsStore
    # facade.default_core_root() is the documented resolver (ZONGHE_CORE_ROOT
    # override, then the sibling checkout). A packaged layout has no sibling
    # checkout under resources/, so the override must be honoured here too.
    from .facade import default_core_root, default_runtime_root
    runtime_root = default_runtime_root()
    store = settings_store or NativeSettingsStore(config_path or Path(state_root)/"native-config.json",
        state_root, default_core_root(), runtime_root)
    def guard_workspace_layout(candidate):
        if candidate is not None and any(
                state_root_overlaps_workspace(state_root, workspace) for workspace in candidate.workspace_allowlist):
            raise ServiceError("STATE_ROOT_OVERLAPS_WORKSPACE")

    host, revision = store.startup_snapshot(validate_layout=guard_workspace_layout)
    backend = None
    if host is not None:
        try:
            # The revision and backend use this exact captured validated content;
            # never reopen the mutable file between measurement and composition.
            backend = load_native_backend(None, state_root=state_root, config_snapshot=host)
        except Exception:
            store.startup_error = "SETTINGS_BACKEND_UNAVAILABLE"
        else:
            store.effective_revision = revision
            store.effective_autonomy_mode = host.autonomy_mode
    try:
        return DesktopService(state_root=state_root, backend=backend, settings_store=store)
    except BaseException:
        if backend is not None:
            backend.close()
        raise


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Zonghe restricted desktop host")
    parser.add_argument("--state-root", type=Path, default=None)
    parser.add_argument("--runtime-config", type=Path, default=None,
                        help="Trusted host configuration; not a renderer parameter.")
    args = parser.parse_args(argv)
    try:
        state_root = args.state_root or default_state_root()
        with create_service(state_root, args.runtime_config) as service:
            from .local_channel import LocalChannelServer
            with LocalChannelServer(service):
                return serve(sys.stdin.buffer, sys.stdout.buffer, service)
    except ServiceError as exc:
        sys.stderr.write(exc.code + "\n")
        return 3
    except (OSError, ValueError):
        sys.stderr.write("HOST_STARTUP_FAILED\n")
        return 4


if __name__ == "__main__":
    raise SystemExit(main())
