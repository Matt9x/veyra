#!/usr/bin/env python
"""The bundled hook. A REAL process, invoked the way a third-party hook is invoked.

The UPG5 report said no real hook process was ever triggered. This is one. `HookRunner`
runs it with `subprocess.run`, so what crosses the boundary is a real exit code, real stdout
and real stderr -- exactly the things an in-memory callback cannot get wrong.

The contract is deliberately narrow: ONE JSON object on stdout with an `outcome` from the
same closed vocabulary the Runtime uses. Anything else is unreadable, and an unreadable
answer becomes ASK -- the fail-closed direction section 6.3 requires.

Exit code is part of the answer. A hook that exits non-zero has not allowed anything, and
HookRunner reports it as a failure rather than reading a partial answer as consent.
"""

from __future__ import annotations

import argparse
import json
import sys


#: What this hook decides at each point. A registry keyed by point, so adding a point is
#: adding a row rather than editing a branch.
DECISIONS = {
    "pre_tool": "allow",
    "post_tool": "no_opinion",
    "turn": "allow",
    "stop": "no_opinion",
    "session": "allow",
}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="the bundled Zonghe test hook")
    parser.add_argument("--hook", required=True, help="the hook id being invoked")
    parser.add_argument("--point", required=True, help="the hook point being invoked")
    parser.add_argument("--resource")
    parser.add_argument("--advisory", action="store_true")
    args = parser.parse_args(argv)
    point = str(args.point)
    if args.advisory:
        if point not in ("session", "post_tool"):
            return 3
        print('{"code":"REVIEW_RECOMMENDED"}', flush=True)
        return 0
    if point not in DECISIONS:
        # An unknown point is not an allowance. It is a refusal to answer, on stderr.
        sys.stderr.write("unknown hook point " + repr(point) + "\n")
        return 3
    outcome = DECISIONS[point]
    sys.stdout.write(
        json.dumps(
            {
                "outcome": outcome,
                "hook": args.hook,
                "point": point,
                "reason": "the bundled test hook decided " + outcome,
            },
            sort_keys=True,
        )
        + "\n"
    )
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
