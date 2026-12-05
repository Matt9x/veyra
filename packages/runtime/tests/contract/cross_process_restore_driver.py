"""G04 S-a/R-a cross-process restore driver.

Run in a FRESH OS process by `test_restore_works_from_a_different_process`: the only
carried-over state is the state root, the config, the task id and the anchor name. Proves
the anchor (and its preimages) are durable across a real process boundary and that the
CURRENT-policy re-verification runs in the restoring process too.

Usage:
  python -I cross_process_restore_driver.py --state S --config C --task T --anchor A --marker M
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

RT = Path(os.environ.get("ZONGHE_RUNTIME_ROOT") or Path(__file__).resolve().parents[2])
sys.path.insert(0, str(RT / "src"))

from zonghe_runtime.desktop.native_config import load_native_backend  # noqa: E402
from zonghe_runtime.desktop.service import DesktopService  # noqa: E402
from zonghe_runtime.runtime import conversation_checkpoint as cc  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--state", required=True)
    ap.add_argument("--config", required=True)
    ap.add_argument("--task", required=True)
    ap.add_argument("--anchor", required=True)
    ap.add_argument("--marker", required=True)
    args = ap.parse_args()

    marker = {"ok": False}
    try:
        os.environ[cc.REWIND_DISABLE_SWITCH] = "1"
        state = Path(args.state)
        svc = DesktopService(state_root=state, backend=load_native_backend(Path(args.config), state))
        try:
            snap = svc.handle(dict(requestId="sel", method="workbench.snapshot", payload={}))["result"]
            svc.handle(dict(requestId="sel2", method="workbench.select",
                            payload=dict(sessionId=(snap.get("header") or {}).get("taskId") or args.task)))
            end = time.monotonic() + 60
            while time.monotonic() < end:
                snap = svc.handle(dict(requestId="s2", method="workbench.snapshot", payload={}))["result"]
                if (snap.get("header") or {}).get("runId"):
                    break
                time.sleep(0.05)
            reply = svc.handle(dict(requestId="restore", method="workbench.rewind",
                                    payload=dict(action="restore", anchorName=args.anchor)))
            if reply.get("ok") is True:
                marker.update(ok=True, result=reply.get("result"))
            else:
                marker.update(ok=False, error=(reply.get("error") or {}).get("code"))
        finally:
            svc.close()
    except Exception as exc:  # noqa: BLE001 - the marker must carry the failure, never hang
        marker.update(ok=False, error=f"{type(exc).__name__}: {exc}")
    Path(args.marker).write_text(json.dumps(marker, ensure_ascii=False, indent=1), encoding="utf-8")
    return 0 if marker["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
