"""``python -m toolbridge`` entry point (TB-M5-004).

Thin on purpose: the composition root lives in :mod:`toolbridge.cli`, so this
module contains no logic, no authority, and no argument handling of its own.
"""

import sys

from toolbridge.cli import main

if __name__ == "__main__":
    sys.exit(main())
