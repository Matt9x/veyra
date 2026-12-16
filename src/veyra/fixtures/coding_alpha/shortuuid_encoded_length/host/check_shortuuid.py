"""Host-owned verification check for the shortuuid encoded_length rounding bug.

Core runs this command under the Runtime's owned-process path. It is copied into
the disposable workspace at _host_check/check_shortuuid.py so the check is a
workspace-relative process input bound by Core. Its path and digest are part of
Core's evidence record, while the task draft's allowed write paths remain limited
to shortuuid/main.py, so the model cannot modify the checker.
"""

from __future__ import annotations

import string
import sys
import uuid as uuidlib
from pathlib import Path


def _fail(message: str) -> None:
    print(f"CHECK_FAIL: {message}")
    raise SystemExit(1)


def main() -> int:
    sys.path.insert(0, str(Path.cwd()))
    try:
        from shortuuid import ShortUUID
    except Exception as exc:  # noqa: BLE001 - the check reports a concise failure.
        print(f"CHECK_FAIL: import shortuuid raised {type(exc).__name__}: {exc}")
        return 1

    base64_alphabet = (
        string.ascii_uppercase + string.ascii_lowercase + string.digits + "+/"
    )
    for alphabet, bits_per_char in (("01234567", 3), (base64_alphabet, 6)):
        su = ShortUUID(alphabet)
        for num_bytes in range(17):
            expected = (8 * num_bytes + bits_per_char - 1) // bits_per_char
            got = su.encoded_length(num_bytes)
            if got != expected:
                _fail(
                    f"encoded_length({num_bytes}) for alphabet size {len(alphabet)} "
                    f"returned {got}, expected {expected}"
                )

    su = ShortUUID()
    original = uuidlib.uuid4()
    encoded = su.encode(original)
    if not isinstance(encoded, str) or su.decode(encoded) != original:
        _fail("default alphabet encode/decode round trip failed")
    print("CHECK_PASS: encoded_length is exact for power-of-two alphabets")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
