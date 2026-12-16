"""Independent host scorer for the shortuuid encoded_length rounding bug.

The host copies the final workspace artifact into a scorer-owned snapshot
directory outside the model's workspace before invoking this script. The model
has no write (or read) access to that directory. This scorer does not call Core,
the Runtime, or the declared checker; it imports the snapshotted package and
evaluates behavior directly against the issue description.
"""

from __future__ import annotations

import hashlib
import json
import string
import sys
import uuid as uuidlib
from pathlib import Path


def score(snapshot_root: Path) -> dict:
    artifact = snapshot_root / "shortuuid" / "main.py"
    checks: list[dict] = []
    if not artifact.is_file():
        return {
            "passed": False,
            "artifact_sha256": None,
            "checks": [{"name": "artifact-exists", "passed": False, "detail": "missing"}],
        }

    raw = artifact.read_bytes()
    sys.path.insert(0, str(snapshot_root))
    try:
        import shortuuid
        from shortuuid import ShortUUID
    except Exception as exc:  # noqa: BLE001 - scorer reports the observed failure.
        return {
            "passed": False,
            "artifact_sha256": hashlib.sha256(raw).hexdigest(),
            "checks": [{
                "name": "import-artifact",
                "passed": False,
                "detail": f"{type(exc).__name__}: {exc}",
            }],
        }

    def record(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "passed": bool(ok), "detail": detail})

    imported_from = Path(getattr(shortuuid, "__file__", "")).resolve()
    record(
        "imports-snapshotted-artifact",
        imported_from == (snapshot_root / "shortuuid" / "__init__.py").resolve(),
        str(imported_from.name),
    )

    base64_alphabet = (
        string.ascii_uppercase + string.ascii_lowercase + string.digits + "+/"
    )
    for label, alphabet, bits_per_char in (
        ("octal", "01234567", 3),
        ("base64", base64_alphabet, 6),
    ):
        su = ShortUUID(alphabet)
        mismatches = []
        for num_bytes in range(33):
            expected = (8 * num_bytes + bits_per_char - 1) // bits_per_char
            try:
                got = su.encoded_length(num_bytes)
            except Exception as exc:  # noqa: BLE001
                got = f"{type(exc).__name__}: {exc}"
            if got != expected:
                mismatches.append(f"{num_bytes}:{got}!={expected}")
        record(
            f"{label}-encoded-length-exact",
            not mismatches,
            "all 0..32 exact" if not mismatches else "; ".join(mismatches[:4]),
        )

    try:
        default = ShortUUID()
        expected_default = default.encoded_length(16)
        record("default-16-byte-length", expected_default == 22, repr(expected_default))
    except Exception as exc:  # noqa: BLE001
        record("default-16-byte-length", False, f"{type(exc).__name__}: {exc}")

    try:
        su = ShortUUID()
        original = uuidlib.UUID(int=0x1234567890ABCDEF1234567890ABCDEF)
        encoded = su.encode(original)
        record(
            "encode-decode-roundtrip",
            isinstance(encoded, str) and su.decode(encoded) == original,
            repr(encoded),
        )
    except Exception as exc:  # noqa: BLE001
        record("encode-decode-roundtrip", False, f"{type(exc).__name__}: {exc}")

    return {
        "passed": all(item["passed"] for item in checks),
        "artifact_sha256": hashlib.sha256(raw).hexdigest(),
        "artifact_bytes": len(raw),
        "checks": checks,
    }


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: score_shortuuid.py SNAPSHOT_ROOT", file=sys.stderr)
        return 2
    result = score(Path(sys.argv[1]))
    print(json.dumps(result, sort_keys=True))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
