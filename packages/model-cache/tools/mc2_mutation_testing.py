"""MC2 mutation testing: prove the MC2 qualification actually detects breakage.

Each mutation plants a known defect into an isolated **copy** of the source and runs the FULL suite.
The real tree is never modified, and every copy is deleted afterwards.

The MC2 authorization names ten required mutations (M1-M10). Each is represented here and must turn
the suite RED. A mutation the suite already tolerated would prove nothing, so any undetected mutation
is reported as a failure of this harness.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]

STORE = "src/zonghe_model_cache/store.py"
ENTRY = "src/zonghe_model_cache/store_entry.py"

#: (label, relative source path, anchor, replacement). Anchors must exist verbatim.
MUTATIONS: tuple[tuple[str, str, str, str], ...] = (
    # M1 -- lookup skips response_digest verification.
    (
        "M1 lookup skips response semantic digest verification",
        STORE,
        'if response_digest(entry_document["semantic"]) != entry_document["response_digest"]:',
        "if False:",
    ),
    # M2 -- corruption collapsed into MISS (two variants: missing entry, bad digest).
    (
        "M2 corruption collapses into MISS (missing entry)",
        STORE,
        '                if entry_row is None:\n                    return LookupResult(\n                        outcome=LookupOutcome.CORRUPT_REFUSAL,',
        '                if entry_row is None:\n                    return LookupResult(\n                        outcome=LookupOutcome.MISS,',
    ),
    (
        "M2b corruption collapses into MISS (bad entry digest)",
        STORE,
        '                if entry_digest_of_bytes(stored_bytes) != row["entry_digest"]:\n                    return LookupResult(\n                        outcome=LookupOutcome.CORRUPT_REFUSAL,',
        '                if entry_digest_of_bytes(stored_bytes) != row["entry_digest"]:\n                    return LookupResult(\n                        outcome=LookupOutcome.MISS,',
    ),
    # M3 -- same-key/different-entry overwrites the winner.
    (
        "M3 conflicting capture overwrites the existing winner",
        STORE,
        '                        "this exact request key already maps to a different durable entry; the first "',
        '                        "OVERWRITE ATTEMPT: "',
    ),
    # M4 -- manual invalidation ignored at lookup.
    (
        "M4 manual invalidation is ignored at lookup",
        STORE,
        '                if row["invalidated"]:',
        "                if False:",
    ),
    # M5 -- TOOL_CALL becomes durable-cacheable.
    (
        "M5 TOOL_CALL becomes durable-cacheable",
        ENTRY,
        'CACHEABLE_KINDS = ("PROPOSE_FINISH", "REQUEST_INPUT")',
        'CACHEABLE_KINDS = ("PROPOSE_FINISH", "REQUEST_INPUT", "TOOL_CALL")',
    ),
    # M6 -- workspace binding dropped from the key material.
    (
        "M6 key material omits the workspace namespace binding",
        STORE,
        '        "workspace_namespace": request["workspace_namespace"],',
        '        "workspace_namespace": "ws-" + "0" * 32,',
    ),
    # M7 -- entry_digest domain prefix dropped.
    (
        "M7 entry_digest domain prefix dropped",
        ENTRY,
        'ENTRY_DIGEST_DOMAIN = "zonghe.cache-entry/v1"',
        'ENTRY_DIGEST_DOMAIN = ""',
    ),
    # M8 -- CAS insert skipped unless a row already exists (entry never created for a new key).
    (
        "M8 CAS entry is not inserted on a fresh capture",
        STORE,
        "                if existing is None:",
        "                if existing is None and False:",
    ),
    # M9 -- store format version ignored.
    (
        "M9 store format version is not enforced",
        STORE,
        '        if int(recorded) != STORE_FORMAT_VERSION:',
        "        if False:",
    ),
    # --- R1-Q1 / R1-Q2 mutations (MC2-R1 section 3 and section 8) ---------------------
    # R1-M1: the missing-entry guard is removed, so a mapping without its entry falls through.
    (
        "R1-M1 missing-entry guard removed (dangling mapping fall-through)",
        STORE,
        '                if entry_row is None:' + chr(10) + '                    return LookupResult(' + chr(10) + '                        outcome=LookupOutcome.CORRUPT_REFUSAL,' + chr(10) + '                        detail="mapping references an entry that does not exist",' + chr(10) + '                    )',
        '                if entry_row is None:' + chr(10) + '                    entry_row = (b"{}",)',
    ),
    # R1-M2: capture loses its single transaction, so a mapping can appear without its entry.
    (
        "R1-M2 capture loses its single transaction (autocommit each statement)",
        STORE,
        '                connection.execute("BEGIN IMMEDIATE")',
        '                pass  # transaction removed: autocommit',
    ),
    # R1-M3: the open path takes a write lock again, blocking readers during an open transaction.
    (
        "R1-M3 store open path takes a write lock again (R1 availability regression)",
        STORE,
        '        if existed and self._schema_present() and self._format_is_readable():',
        '        if False:',
    ),
    # R1-M4: a missing mapping reports HIT instead of MISS.
    (
        "R1-M4 a missing mapping reports HIT instead of MISS",
        STORE,
        '                if row is None:' + chr(10) + '                    return LookupResult(outcome=LookupOutcome.MISS)',
        '                if row is None:' + chr(10) + '                    return LookupResult(outcome=LookupOutcome.HIT)',
    ),
    # R1-M5: the location check stops resolving, so a link alias escapes containment.
    (
        "R1-M5 store location check stops resolving (alias escape)",
        "src/zonghe_model_cache/store_location.py",
        '        return path.resolve()',
        '        return path',
    ),
    # R1-M6: a relative store path is silently anchored instead of refused.
    (
        "R1-M6 relative store path silently anchored instead of refused",
        "src/zonghe_model_cache/store_location.py",
        '    if not path.is_absolute():',
        '    if False:',
    ),
    # M10 -- raw sqlite exception leaks instead of a typed store error.

    (
        "M10 raw sqlite exception leaks instead of a typed store error",
        STORE,
        '            return StoreCorruption(f"store is structurally unusable: {type(exc).__name__}")',
        "            raise exc",
    ),
)


def _run_suite(root: Path) -> tuple[int, str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(root / "src")
    env["PYTHONIOENCODING"] = "utf-8"
    completed = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-o", "addopts=", "--tb=no", str(root / "tests")],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        cwd=str(root),
        env=env,
    )
    lines = [line for line in completed.stdout.splitlines() if line.strip()]
    return completed.returncode, (lines[-1] if lines else "?")


def _copy_tree(destination: Path) -> None:
    for name in ("src", "tests", "outputs", "contracts"):
        shutil.copytree(REPO_ROOT / name, destination / name)


def main() -> int:
    results = []
    print("MC2 MUTATION TESTING (isolated copies; the real tree is never modified)")
    print()
    for label, relative, anchor, replacement in MUTATIONS:
        workdir = Path(tempfile.mkdtemp(prefix="mc2-mutation-"))
        try:
            _copy_tree(workdir)
            target = workdir / relative
            text = target.read_text(encoding="utf-8")
            if anchor not in text:
                results.append({"mutation": label, "status": "ANCHOR_MISSING"})
                print(f"  ANCHOR MISSING  {label}")
                continue
            target.write_text(text.replace(anchor, replacement, 1), encoding="utf-8")
            code, summary = _run_suite(workdir)
            detected = code != 0
            results.append({"mutation": label, "detected": detected, "summary": summary})
            print(f"  {'DETECTED  ' if detected else '*** MISSED ***'} {label}")
            print(f"      {summary}")
        finally:
            shutil.rmtree(workdir, ignore_errors=True)

    detected = sum(1 for r in results if r.get("detected"))
    missing = [r["mutation"] for r in results if r.get("status") == "ANCHOR_MISSING"]
    report = {
        "artifact": "MC2-MUTATION-TESTING",
        "phase": "MC2",
        "purpose": "Proves the MC2 qualification discriminates: every planted defect turns the suite RED.",
        "mutations_total": len(results),
        "mutations_detected": detected,
        "mutations_missed": len(results) - detected,
        "anchor_missing": missing,
        "real_source_tree_modified": False,
        "results": results,
    }
    out = REPO_ROOT / "outputs" / "MC2-MUTATION-TESTING.json"
    out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print()
    print(f"wrote {out}")
    print(f"  detected: {detected}/{len(results)}")
    if missing:
        print(f"  ANCHORS MISSING: {missing}")
    return 0 if detected == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
