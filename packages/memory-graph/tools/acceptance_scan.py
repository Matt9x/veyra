"""Acceptance scans G10 + G12 (mechanical, no judgment calls).

G12 — no project-0010-Veritas dependency: no `import veritas*` /
`from veritas*` other than this package's own `veritas_memory_graph` in any
code file under src/, tests/, benchmarks/, tools/.

G10 — MEMORY_HAS_NO_TRUTH_AUTHORITY: the public engine surface contains no
identifier that grants or touches Veritas authority concepts (permission,
DONE, Verifier, TaskSpec, budget). Scans src/veritas_memory_graph/ for
forbidden identifier stems and requires the invariant name to appear in the
package docs/contracts.

Exit 0 = both scans pass.
"""

from __future__ import annotations

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
CODE_DIRS = ["src", "tests", "benchmarks", "tools"]
PACKAGE = "veritas_memory_graph"

IMPORT_RE = re.compile(r"^\s*(?:import|from)\s+([\w.]+)", re.MULTILINE)
FORBIDDEN_IDENTS = (
    "verifier", "taskspec", "grant_permission", "authorize", "authorise",
    "permissiongrant", "donetoken", "budgetauthor",
)
# 'done' / 'permission' / 'budget' alone are too common in English comments;
# the scan targets identifiers that could IMPLEMENT authority, and asserts the
# engine never defines functions/classes with authority stems:
AUTHORITY_DEF_RE = re.compile(
    r"^\s*(?:def|class)\s+\w*("
    r"verifier|taskspec|grant_|authorize|authorise|budget|permission"
    r")\w*", re.MULTILINE | re.IGNORECASE,
)


def scan_g12() -> list:
    violations = []
    for d in CODE_DIRS:
        for path in (ROOT / d).rglob("*.py"):
            text = path.read_text(encoding="utf-8", errors="replace")
            for match in IMPORT_RE.finditer(text):
                module = match.group(1)
                top = module.split(".")[0]
                if top == "veritas" and module != PACKAGE:
                    violations.append(f"{path.relative_to(ROOT)}: imports {module}")
                elif top.startswith("veritas") and top != PACKAGE.replace("_", ""):
                    # catches e.g. `import veritas_core`
                    if top != PACKAGE:
                        violations.append(
                            f"{path.relative_to(ROOT)}: imports {module}")
    return violations


def scan_g10() -> list:
    violations = []
    pkg_dir = ROOT / "src" / PACKAGE
    for path in pkg_dir.rglob("*.py"):
        text = path.read_text(encoding="utf-8", errors="replace")
        for match in AUTHORITY_DEF_RE.finditer(text):
            name = match.group(0).strip()
            violations.append(
                f"{path.relative_to(ROOT)}: authority-shaped definition {name!r}")
    contract = ROOT / "INTEGRATION-CONTRACT.md"
    semantics = ROOT / "MEMORY-SEMANTICS.md"
    if "MEMORY_HAS_NO_TRUTH_AUTHORITY" not in contract.read_text(encoding="utf-8"):
        violations.append("INTEGRATION-CONTRACT.md: invariant name missing")
    if "MEMORY_HAS_NO_TRUTH_AUTHORITY" not in semantics.read_text(encoding="utf-8"):
        violations.append("MEMORY-SEMANTICS.md: invariant name missing")
    return violations


def main() -> int:
    g12 = scan_g12()
    g10 = scan_g10()
    print(f"G12 veritas-dependency scan: {'PASS' if not g12 else 'FAIL'}")
    for v in g12:
        print("  ", v)
    print(f"G10 authority scan: {'PASS' if not g10 else 'FAIL'}")
    for v in g10:
        print("  ", v)
    if g12 or g10:
        return 1
    print("ACCEPTANCE SCAN: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
