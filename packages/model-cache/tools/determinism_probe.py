"""Fresh-process determinism driver.

Run as a subprocess in a fresh interpreter, this prints one representative vector identity as
JSON. The test harness runs it at least 10 times with different `PYTHONHASHSEED` values and
requires byte-identical output every time -- proving the identity is not dependent on process
state, dict iteration randomness, or hash randomization.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from zonghe_model_cache import (  # noqa: E402
    build_key_material,
    derive_identity,
    workspace_namespace,
)


def representative_request() -> dict:
    """A tool-bearing request with non-ASCII content: exercises every ordering rule at once."""
    return {
        "cache_contract_epoch": 1,
        "workspace_namespace": workspace_namespace(str(REPO_ROOT)),
        "provider_id": "sensenova",
        "model_id": "deepseek-flash",
        "messages": [
            {"role": "system", "content": "SYSTEM \u4e2d\u6587 line"},
            {"role": "user", "content": "USER caf\u00e9\r\nsecond"},
        ],
        "stream": True,
        "tools": [
            {
                "type": "function",
                "function": {
                    "name": "alpha",
                    "description": "Synthetic alpha.",
                    "parameters": {
                        "type": "object",
                        "properties": {"z": {"type": "string"}, "a": {"type": "integer"}},
                        "required": ["z"],
                    },
                },
            }
        ],
        "tool_choice": "auto",
    }


def main() -> int:
    identity = derive_identity(representative_request())
    key = build_key_material(identity)
    print(
        json.dumps(
            {
                "canonical_bytes": identity.canonical_text,
                "request_digest": identity.request_digest,
                "key": key.as_dict(),
                "hash_seed": os.environ.get("PYTHONHASHSEED", "unset"),
                "python": sys.version.split()[0],
            },
            sort_keys=True,
            ensure_ascii=False,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
