"""MC3 mutation testing: prove the MC3 qualification actually discriminates.

For every required MC3 mutation (M1-M12) this harness runs the four-phase control structure the MC3
authorization demands:

    known-good  ->  plant mutation  ->  RED / changed behaviour  ->  restore  ->  GREEN again

Every phase runs against an **isolated copy** of the source tree under a temp directory. The real tree
(src/ and tests/) is never opened for writing; copies are removed afterwards.

An undetected mutation is reported honestly as `detected: false` with a precise explanation -- a
fabricated pass would be worse than useless.

Run with:  python tools/mc3_mutation_testing.py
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
OUTPUT = REPO_ROOT / "outputs" / "MC3-MUTATION-TESTING.json"

FLIGHT = "src/zonghe_model_cache/flight.py"
IDENTITY = "src/zonghe_model_cache/flight_identity.py"
T_COMPOSE_REL = "tests/test_mc3_mc2_composition.py"

#: Focused test subsets, chosen so each mutation is judged by the tests that actually observe it.
#: The full MC3 suite is ~3 minutes; running it for every mutation would blow the runtime budget, and a
#: mutation planted in flight.py cannot be observed by the structural fences at all.
T_CORE = ["tests/test_mc3_flight.py"]
T_RACES = ["tests/test_mc3_races.py"]
T_NEG = ["tests/test_mc3_negative_controls.py"]
T_COMPOSE = ["tests/test_mc3_mc2_composition.py"]
T_STRUCT = ["tests/structural/test_mc3_structural.py"]
T_FLIGHT_ALL = T_CORE + T_RACES + T_NEG          # core + races + negative controls
T_ALL_MC3 = T_FLIGHT_ALL + T_COMPOSE + T_STRUCT  # everything MC3


class Mutation:
    """One planted defect: a literal anchor in one source file plus its replacement."""

    def __init__(self, mid, target, tests, description, anchor, replacement, expectation, signal,
                 extra_tests=()):
        self.mid = mid
        self.target = target
        self.tests = list(tests)
        self.extra_tests = list(extra_tests)
        self.description = description
        self.anchor = anchor
        self.replacement = replacement
        self.expectation = expectation
        self.signal = signal


# ==========================================================================================
# M1 -- producer invoked once per waiter instead of once per Flight.
# The per-generation single-producer guard is the only thing making N waiters share one computation.
# ==========================================================================================
M1 = Mutation(
    "M1",
    FLIGHT,
    T_FLIGHT_ALL,
    "producer invoked once per waiter instead of once per Flight",
    "                if flight._producer_invoked:\n",
    "                if False:\n",
    "the per-generation producer guard is removed, so multiple waiters can each drive the producer; "
    "same-key callers no longer coalesce",
    "producer call count > 1 for N same-key waiters (expected exactly 1)",
)

# ==========================================================================================
# M2 -- FlightKey ignores the execution profile (cache-key material only).
# ==========================================================================================
M2 = Mutation(
    "M2",
    IDENTITY,
    T_CORE + T_NEG,
    "FlightKey uses only CacheKeyMaterial (execution profile ignored)",
    '    payload = key.cache_key_bytes + b"\\x00" + key.execution_profile_digest.encode("ascii")',
    "    payload = key.cache_key_bytes",
    "the execution-profile half is dropped from the flight key digest, so a differing credential / "
    "proxy / timeout / retry policy no longer separates two callers",
    "flight_key_digest equal for profile-differing keys; 2 producers collapse to 1",
)

# ==========================================================================================
# M3 -- one waiter cancellation cancels the producer.
# ==========================================================================================
M3 = Mutation(
    "M3",
    FLIGHT,
    T_RACES + T_NEG,
    "one waiter cancellation cancels the producer",
    "            remaining = len(flight._waiters) - 1\n",
    "            remaining = 0\n",
    "cancel() always believes every waiter has gone, so the cooperative-cancel request fires on any "
    "single cancellation",
    "the cooperative_cancel callback fires for a one-waiter cancellation; the surviving waiter loses "
    "the shared result",
)

# ==========================================================================================
# M4 -- first caller executes the producer directly (producer not coordinator-owned).
# ==========================================================================================
M4 = Mutation(
    "M4",
    FLIGHT,
    T_RACES + T_NEG,
    "first caller executes producer directly (producer not coordinator-owned)",
    "            worker = threading.Thread(\n"
    "                target=self._produce,\n"
    "                args=(flight, producer, cooperative_cancel),\n"
    "                name=f\"mc3-producer-{flight.generation}\",\n"
    "                daemon=True,\n"
    "            )\n"
    "            worker.start()\n",
    "            self._produce(flight, producer, cooperative_cancel)\n",
    "the producer runs on the first caller's own stack frame, so the work is caller-owned rather "
    "than coordinator-owned",
    "no coordinator-owned worker thread exists; the first caller is blocked inside the producer "
    "before any later waiter can register",
)

# ==========================================================================================
# M5 -- a FAILED flight remains forever in the registry (never retired).
# ==========================================================================================
M5 = Mutation(
    "M5",
    FLIGHT,
    T_CORE + T_NEG,
    "FAILED flight remains forever in the registry (never retired)",
    '                if flight.state not in ("SUCCEEDED", "FAILED"):\n'
    '                    return\n',
    '                if flight.state not in ("SUCCEEDED",):\n'
    '                    return\n',
    "retirement is skipped for terminal FAILED flights, so a failed flight is never removed from "
    "the registry",
    "active_flight_count() stays > 0 after a producer failure; the retry reuses the dead flight "
    "instead of starting generation 2",
)

# ==========================================================================================
# M6 -- old-generation unregister affects the new generation (ABA).
# ==========================================================================================
M6 = Mutation(
    "M6",
    FLIGHT,
    T_RACES + T_NEG,
    "old-generation unregister affects the new generation (ABA)",
    "            if self._flights.get(flight.key_digest) is flight:\n"
    "                del self._flights[flight.key_digest]\n",
    "            self._flights.pop(flight.key_digest, None)\n",
    "the identity guard is dropped, so retiring an old generation deletes whatever flight currently "
    "occupies the key -- including a newer generation",
    "a running generation-2 flight disappears from the registry mid-flight; a concurrent caller then "
    "creates generation 3 and a second producer runs",
)

# ==========================================================================================
# M7 -- same mutable result object returned to all waiters (no caller-local projection).
# ==========================================================================================
M7 = Mutation(
    "M7",
    FLIGHT,
    T_CORE + T_NEG + T_COMPOSE,
    "same mutable result object returned to all waiters (no caller-local projection)",
    "        projection = (project or _default_projection)(value)\n",
    "        projection = value if project is None else project(value)\n",
    "the default projection becomes the identity, so the shared producer object itself is handed to "
    "every waiter",
    "two waiters receive the identical object (id equality); mutating one caller value is visible "
    "to the other",
)

# ==========================================================================================
# M8 -- global registry lock held during producer execution.
# ==========================================================================================
M8 = Mutation(
    "M8",
    FLIGHT,
    T_RACES + T_NEG,
    "global registry lock held during producer execution",
    "        self._enter_producer(flight.key_digest)\n"
    "        flight.mark(\"producer_started\")\n",
    "        self._registry_lock.acquire()\n"
    "        self._enter_producer(flight.key_digest)\n"
    "        flight.mark(\"producer_started\")\n",
    "the registry lock is taken and never released for the whole producer run, so every other flight "
    "in the process is serialized behind one slow producer",
    "a second, different-key flight cannot register or progress while the first is held; run() "
    "deadlocks or times out",
)

# ==========================================================================================
# M9 -- producer failure strands waiters (waiters are not unblocked).
# ==========================================================================================
M9 = Mutation(
    "M9",
    FLIGHT,
    T_CORE + T_NEG,
    "producer failure strands waiters (waiters not unblocked)",
    "                self._publish(flight, value=None, failure=failure)\n"
    "                return\n",
    "                flight.state = \"FAILED\"\n"
    "                return\n",
    "a raised producer no longer publishes, so the failure is never fanned out and waiters are left "
    "blocked on their events",
    "every waiter on a failing flight hangs until its waiter-local timeout and raises WaiterTimeout "
    "instead of the shared ProducerFailed classification",
)

M9.extra_tests = [
    # A tiny focused probe: run a failing producer with a SHORT waiter timeout. If the failure is
    # published, the waiter sees ProducerFailed quickly; if it is stranded, it sees WaiterTimeout.
    ("probe_m9_stranded_waiters", """import sys, time
sys.path.insert(0, "src")
from zonghe_model_cache import SingleFlightCoordinator, flight_key_for

coordinator = SingleFlightCoordinator()
key = flight_key_for(b"m9-probe-key")

def boom(flight):
    raise ValueError("probe failure")

started = time.monotonic()
try:
    coordinator.run(key, boom, timeout=3)
except Exception as exc:
    elapsed = time.monotonic() - started
    print("M9-PROBE exception=" + type(exc).__name__ + " elapsed=%.3f" % elapsed)
    if type(exc).__name__ == "WaiterTimeout":
        print("M9-PROBE RESULT=STRANDED")
    elif type(exc).__name__ == "ProducerFailed":
        print("M9-PROBE RESULT=PUBLISHED")
    else:
        print("M9-PROBE RESULT=OTHER")
else:
    print("M9-PROBE RESULT=UNEXPECTED-SUCCESS")
"""),
]

# ==========================================================================================
# M10 -- MC2 HIT still creates a Flight.
# The composition harness is test-side code (the HIT short-circuit lives in tests/), so the mutation
# is planted there. It is still an isolated *copy* of the tree.
# ==========================================================================================
M10 = Mutation(
    "M10",
    T_COMPOSE_REL,
    [T_COMPOSE_REL],
    "MC2 HIT still creates a Flight",
    '        if lookup.outcome == LookupOutcome.HIT:\n'
    "            # A durable HIT bypasses flight creation entirely.\n"
    '            return {"source": "cache_hit", "semantic": lookup.entry["semantic"]}\n',
    "        if False:\n"
    '            return {"source": "cache_hit", "semantic": lookup.entry["semantic"]}\n',
    "the composition harness no longer short-circuits on a durable HIT, so an already-stored response "
    "enters single-flight and re-derives the result through a flight",
    "a second call for a stored request reports source=producer instead of cache_hit, and "
    "flights_created / producer_calls grow on a HIT",
)

# ==========================================================================================
# M11 -- MC2 corruption treated as MISS.
# ==========================================================================================
M11 = Mutation(
    "M11",
    T_COMPOSE_REL,
    [T_COMPOSE_REL],
    "MC2 corruption treated as MISS",
    "        if lookup.outcome == LookupOutcome.CORRUPT_REFUSAL:\n"
    "            # Corruption stays LOUD. Never silently reinterpreted as a miss and never a producer fallback.\n"
    '            raise AssertionError("corruption must never become a producer fallback: " + lookup.detail)\n',
    "        if False:\n"
    '            raise AssertionError("corruption must never become a producer fallback: " + lookup.detail)\n',
    "a CORRUPT_REFUSAL falls through to the MISS path and is silently answered by a producer, erasing "
    "the loud MC2 corruption semantics",
    "the corruption test no longer raises; a producer fallback runs for a corrupt store and "
    "producer_calls increments",
)

# ==========================================================================================
# M12 -- raw credential secret copied into FlightKey (secret-shaped refusal removed).
# ==========================================================================================
M12 = Mutation(
    "M12",
    IDENTITY,
    T_CORE + T_NEG,
    "raw credential secret copied into FlightKey",
    "            for marker in SECRET_SHAPED_MARKERS:\n"
    "                if marker in lowered:\n"
    "                    raise InvalidExecutionProfile(\n"
    "                        f\"execution profile field {name!r} looks like SECRET MATERIAL; a flight key must \"\n"
    "                        f\"carry a non-secret identity (resolver slot id, credential profile id, or handle \"\n"
    "                        f\"identity). Refusing rather than fingerprinting a secret.\",\n"
    "                        detail=f\"field={name}\",\n"
    "                    )\n",
    "            for marker in ():\n"
    "                if marker in lowered:\n"
    "                    raise InvalidExecutionProfile(\"unreachable\", detail=f\"field={name}\")\n",
    "the secret-shaped marker refusal is disabled, so a raw credential is accepted as a profile field "
    "and folded into the flight identity as a stable fingerprint",
    "ExecutionProfile(credential_identity=sk-...) constructs instead of raising "
    "InvalidExecutionProfile",
)


MUTATIONS = (M1, M2, M3, M4, M5, M6, M7, M8, M9, M10, M11, M12)


# ==========================================================================================
# isolated-copy plumbing
# ==========================================================================================

#: Trees copied into every isolated working copy. `contracts/` is required because the MC2 store resolves
#: its JSON schemas from the repository layout at import time; without it every MC2-touching test errors
#: before it can judge anything.
COPY_TREES = ("src", "tests", "contracts")


def _copy_tree(destination: Path) -> None:
    """Copy what the focused subsets need into an isolated working copy. The real tree is only read."""
    for name in COPY_TREES:
        source = REPO_ROOT / name
        if source.is_dir():
            shutil.copytree(source, destination / name)


#: Bounded per-phase pytest budget. The unmutated focused subsets finish in ~5s, so anything near this
#: ceiling is a HANG, not slowness. A mutation that deadlocks must still be recorded as a detected
#: behaviour change -- but it must not be allowed to consume the entire harness runtime.
PYTEST_TIMEOUT_SECONDS = 150
PROBE_TIMEOUT_SECONDS = 60


def _failing_ids(output: str) -> list[str]:
    """Test ids that pytest reported as failed or errored, from --tb=line/short style output."""
    ids = []
    for line in output.splitlines():
        stripped = line.strip()
        for prefix in ("FAILED ", "ERROR "):
            if stripped.startswith(prefix):
                ids.append(stripped[len(prefix):].split(" - ")[0].strip())
    return ids


def _is_collection_error(output: str) -> bool:
    """True when nothing was actually asserted: an import/collection error instead of a test failure.

    A mutation whose only effect is to break the import of the module under test tells us nothing about
    the qualification. Those must never be counted as a discriminating detection.
    """
    markers = (
        "ImportError while loading conftest",
        "ERROR: found no collectors",
        "errors during collection",
        "ModuleNotFoundError",
    )
    return any(marker in output for marker in markers)


def _run_pytest(root: Path, tests, extra_tests=()):
    """Run pytest against a copied tree.

    Returns (returncode, tail, full_output, timed_out). `timed_out` is True when the bounded budget
    expired -- which for this suite means the planted mutation deadlocked the process rather than failing
    an assertion.
    """
    argv = [sys.executable, "-m", "pytest", "-q", "--no-header", "-p", "no:cacheprovider",
            "-o", "addopts=", "--tb=line", *tests]
    env = dict(os.environ)
    env["PYTHONPATH"] = str(root / "src")
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONDONTWRITEBYTECODE"] = "1"

    outputs = []
    for name, source in extra_tests:
        script = root / "work" / (name + ".py")
        script.parent.mkdir(parents=True, exist_ok=True)
        script.write_text(source, encoding="utf-8")
        try:
            probe = subprocess.run([sys.executable, str(script)], capture_output=True, text=True,
                                   encoding="utf-8", errors="replace", cwd=str(root), env=env,
                                   timeout=PROBE_TIMEOUT_SECONDS)
            outputs.append("--- probe %s (rc=%s) ---\n%s%s" % (name, probe.returncode, probe.stdout,
                                                                probe.stderr))
        except subprocess.TimeoutExpired:
            outputs.append("--- probe %s TIMEOUT ---" % name)

    timed_out = False
    try:
        completed = subprocess.run(argv, capture_output=True, text=True, encoding="utf-8",
                                   errors="replace", cwd=str(root), env=env,
                                   timeout=PYTEST_TIMEOUT_SECONDS)
        raw = completed.stdout + completed.stderr
        rc = completed.returncode
    except subprocess.TimeoutExpired as exc:
        raw = str(exc.stdout or "") + str(exc.stderr or "") + (
            "\n<<PYTEST TIMEOUT after %ss: the mutated tree HUNG rather than failing>>"
            % PYTEST_TIMEOUT_SECONDS
        )
        rc = 124
        timed_out = True
    outputs.insert(0, raw)
    full = "\n".join(outputs)
    lines = [line for line in raw.splitlines() if line.strip()]
    tail = lines[-1] if lines else "?"
    return rc, tail, full, timed_out


def _patch(root: Path, relative: str, anchor: str, replacement: str) -> None:
    """Plant the mutation: replace the literal anchor once.

    The caller snapshots the pristine file first and restores from that snapshot, never from a second
    string substitution -- a replacement can be a strict SUBSTRING of its own anchor (M2:
    "payload = key.cache_key_bytes" is a prefix of the real line), and re-splicing by replace() would
    then corrupt the file while still looking like a successful restore.
    """
    target = root / relative
    text = target.read_text(encoding="utf-8")
    if anchor not in text:
        raise LookupError("anchor not found in %s: %r" % (relative, anchor[:90]))
    target.write_text(text.replace(anchor, replacement, 1), encoding="utf-8")


def _evaluate(mutation: Mutation) -> dict:
    """Run the four-phase control structure for one mutation on one isolated copy."""
    record = {
        "id": mutation.mid,
        "description": mutation.description,
        "target_file": mutation.target,
        "anchor": mutation.anchor,
        "patched": mutation.replacement,
        "expectation": mutation.expectation,
        "detection_signal": mutation.signal,
        "tests_run": mutation.tests,
        "harness_probes": [name for name, _ in mutation.extra_tests],
        "baseline_result": None,
        "mutated_result": None,
        "restored_result": None,
        "detected": False,
        "detection_evidence": None,
        "explanation": None,
        "detection_kind": None,
    }

    workdir = Path(tempfile.mkdtemp(prefix="mc3-" + mutation.mid.lower() + "-"))
    try:
        _copy_tree(workdir)

        # ---- phase 1: known-good -------------------------------------------------------
        rc, tail, out, hung = _run_pytest(workdir, mutation.tests, mutation.extra_tests)
        record["baseline_result"] = {"exit_code": rc, "summary": tail, "timed_out": hung}
        record["baseline_output_tail"] = "\n".join(out.splitlines()[-25:])
        if rc != 0:
            record["explanation"] = (
                "baseline control failed: the unmutated copy is not GREEN, so this mutation cannot be "
                "judged. " + tail
            )
            return record

        # ---- phase 2: plant ------------------------------------------------------------
        target_path = workdir / mutation.target
        pristine = target_path.read_text(encoding="utf-8")
        try:
            _patch(workdir, mutation.target, mutation.anchor, mutation.replacement)
            record["planted"] = True
        except LookupError as exc:
            record["planted"] = False
            record["explanation"] = "ANCHOR_MISSING: %s" % exc
            return record

        # ---- phase 3: RED / changed behaviour -------------------------------------------
        rc2, tail2, out2, hung2 = _run_pytest(workdir, mutation.tests, mutation.extra_tests)
        record["mutated_result"] = {"exit_code": rc2, "summary": tail2, "timed_out": hung2}
        record["mutated_output_tail"] = "\n".join(out2.splitlines()[-25:])

        # Detection requires the mutated tree to STOP being GREEN. A hang qualifies: the behaviour
        # changed catastrophically (the process never terminates). A collection/import error does NOT
        # qualify -- nothing was actually asserted, so the mutation was never exercised.
        failing_ids = _failing_ids(out2)
        collection_error = _is_collection_error(out2)
        record["failing_test_ids"] = failing_ids
        record["collection_error"] = collection_error

        if hung2:
            record["detected"] = True
            record["detection_kind"] = "HANG"
            record["detection_evidence"] = (
                "the mutated tree never terminated: pytest exceeded the %ss bound (unmutated focused "
            ) % PYTEST_TIMEOUT_SECONDS
            record["detection_evidence"] += (
                "suite finishes in ~5s). The defect deadlocks the process, which is a changed behaviour"
            )
            record["detection_evidence"] += " rather than a failed assertion."
        elif rc2 != 0 and collection_error and not failing_ids:
            record["detected"] = False
            record["detection_kind"] = "COLLECTION_ERROR"
            record["explanation"] = (
                "NOT A VALID DETECTION: the mutated tree failed with a collection/import error and no "
                "test assertion ran (" + tail2 + "). This says nothing about the qualification."
            )
        elif rc2 != 0:
            record["detected"] = True
            record["detection_kind"] = "TEST_FAILURE"
            record["detection_evidence"] = (
                "; ".join(failing_ids[:6]) if failing_ids
                else "focused suite returned non-zero: " + tail2
            )
        else:
            record["detected"] = False
            record["detection_kind"] = "GREEN"
            record["explanation"] = (
                "UNDETECTED: the planted defect left the focused suite GREEN (" + tail2 + "). "
                "The focused tests do not observe this behaviour; a probe may still show the mechanism, "
                "but the qualification does not discriminate it."
            )

        # ---- phase 4: restore ----------------------------------------------------------
        target_path.write_text(pristine, encoding="utf-8")
        restored_text = target_path.read_text(encoding="utf-8")
        record["restored"] = restored_text == pristine
        record["restore_is_byte_identical"] = restored_text == pristine
        if not record["restored"]:
            record["explanation"] = "RESTORE FAILED: the file did not return to its pristine bytes"
            record["detected"] = False
            return record

        rc3, tail3, out3, hung3 = _run_pytest(workdir, mutation.tests, mutation.extra_tests)
        record["restored_result"] = {"exit_code": rc3, "summary": tail3, "timed_out": hung3}
        if rc3 != 0:
            record["detected"] = False
            record["explanation"] = (
                "restore control failed: the source did not return to GREEN after restoration ("
                + tail3 + "). The mutation cannot be attributed."
            )
        return record
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def _conformance(record: dict) -> bool:
    """The four-phase structure must hold: PASS -> (mutated FAIL) -> PASS again."""
    baseline = record.get("baseline_result") or {}
    mutated = record.get("mutated_result") or {}
    restored = record.get("restored_result") or {}
    return (
        record.get("detected") is True
        and baseline.get("exit_code") == 0
        and mutated.get("exit_code") not in (0, None)
        and restored.get("exit_code") == 0
    )


def main() -> int:
    print("MC3 MUTATION TESTING (isolated copies; the real tree is never modified)")
    print("four-phase controls: known-good GREEN -> plant -> RED -> restore -> GREEN")
    print()
    results = []
    for mutation in MUTATIONS:
        print("[%s] %s" % (mutation.mid, mutation.description))
        record = _evaluate(mutation)
        record["four_phase_ok"] = _conformance(record)
        results.append(record)

        baseline = record.get("baseline_result") or {}
        mutated = record.get("mutated_result") or {}
        restored = record.get("restored_result") or {}
        kind = record.get("detection_kind") or "?"
        verdict = ("DETECTED [%s]" % kind) if record["detected"] else "*** UNDETECTED ***"
        print("    target=%s  tests=%d file(s)" % (record["target_file"], len(mutation.tests)))
        print("    baseline  rc=%s (%s)" % (baseline.get("exit_code"), baseline.get("summary")))
        print("    mutated   rc=%s (%s)" % (mutated.get("exit_code"), mutated.get("summary")))
        print("    restored  rc=%s (%s)" % (restored.get("exit_code"), restored.get("summary")))
        print("    -> %s" % verdict)
        if record.get("detection_evidence"):
            print("       evidence: %s" % record["detection_evidence"][:240])
        if record.get("explanation"):
            print("       note: %s" % record["explanation"][:300])
        print()

    detected = sum(1 for r in results if r["detected"])
    undetected = [r["id"] for r in results if not r["detected"]]
    non_conforming = [r["id"] for r in results if not r["four_phase_ok"]]
    by_kind = {}
    for r in results:
        by_kind[r.get("detection_kind") or "?"] = by_kind.get(r.get("detection_kind") or "?", 0) + 1

    report = {
        "artifact": "MC3-MUTATION-TESTING",
        "phase": "MC3",
        "purpose": (
            "Proves the MC3 qualification discriminates: each of the twelve required mutations is planted "
            "into an isolated COPY of the tree and the focused MC3 suite must turn RED, then GREEN again "
            "after restoration."
        ),
        "method": {
            "isolation": "shutil.copytree of src/, tests/ and contracts/ into a temp dir per mutation; the real tree is never written to",
            "four_phase": [
                "known-good: unmutated copy must be GREEN",
                "plant: literal anchor replaced in the copy",
                "mutate: focused MC3 tests must be RED / behaviour must change",
                "restore: anchor written back, focused subset must be GREEN again",
            ],
            "real_source_tree_modified": False,
            "runner": "python -m pytest -q --no-header -p no:cacheprovider -o addopts= --tb=line",
            "detection_rule": (
                "A mutation counts as DETECTED only if the mutated tree stops being GREEN: either an "
                "assertion failure (detection_kind=TEST_FAILURE) or a hang that blows the bounded "
                "per-phase budget (detection_kind=HANG). A collection/import error with no assertion run "
                "is explicitly NOT accepted as a detection.",
            ),
        },
        "test_subsets": {
            "T_CORE": T_CORE,
            "T_RACES": T_RACES,
            "T_NEG": T_NEG,
            "T_COMPOSE": T_COMPOSE,
            "T_STRUCT": T_STRUCT,
            "T_FLIGHT_ALL": T_FLIGHT_ALL,
            "T_ALL_MC3": T_ALL_MC3,
            "note": (
                "The full MC3 suite is not run for every mutation (runtime budget). Each mutation names "
                "the focused subset that observes it: flight.py mutations use core+races+negative "
                "controls, composition mutations use the composition file."
            ),
        },
        "summary": {
            "total": len(results),
            "detected": detected,
            "undetected": len(results) - detected,
            "undetected_ids": undetected,
            "four_phase_non_conforming": non_conforming,
            "detection_kinds": by_kind,
            "all_detected": detected == len(results),
            "undetected_analysis": {
                r["id"]: r.get("explanation") for r in results if not r["detected"]
            },
        },
        "results": results,
    }

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print("wrote %s" % OUTPUT)
    print("  detected: %d/%d  all_detected=%s" % (detected, len(results), detected == len(results)))
    if undetected:
        print("  UNDETECTED: %s" % undetected)
    if non_conforming:
        print("  FOUR-PHASE NON-CONFORMING: %s" % non_conforming)
    return 0 if detected == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
