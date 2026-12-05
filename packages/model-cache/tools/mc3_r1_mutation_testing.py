"""MC3-R1 mutation testing -- normative REACHABLE semantic mutation set.

## Why this file exists

MC3's first mutation set planted 12 mutations and detected 10. The two undetected ones (M1, M6) were
investigated and found to be **invalid mutation designs**, not test-coverage gaps: both edited redundant
defense-in-depth guards that no observable execution path can reach.

The MC3-R1 owner ruling is explicit:

  * retire M1 and M6 from the REQUIRED semantic set, PRESERVING their historical records and the prior
    10/12 evidence (they are never erased);
  * replace them with mutations that attack the ACTUAL invariant through a REACHABLE path;
  * do not force-detect inert mutations.

So this harness carries BOTH:

  * HISTORICAL_INVALID_TARGETS -- M1 and M6, recorded as INVALID_MUTATION_TARGET_REDUNDANT_GUARD with the
    reason each was unreachable, and the prior verdict they produced.
  * REQUIRED_MUTATIONS -- the normative set of 12 reachable semantic mutations, M1' and M6' replacing the
    retired pair.

## Discipline

Every mutation runs the required four-phase control on an ISOLATED COPY of the tree (the real tree is only
ever read):

    known-good GREEN  ->  plant  ->  RED / changed behaviour  ->  restore  ->  GREEN

A plant that deadlocks rather than failing an assertion is recorded with detection_kind=HANG, detected by a
bounded timeout -- never confused with a normal RED, and never allowed to burn the whole budget.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import pathlib

REPO = pathlib.Path(__file__).resolve().parents[1]
COPY = ("src", "tests", "contracts", "pyproject.toml")

#: Seconds per phase. Generous on purpose: M3's plant makes the cooperative-cancel tests wait out their
#: guard (~32s vs ~3s unmutated), and under concurrent load a tight cap produced a spurious "restore
#: failed" reading. A genuine deadlock still exceeds this by orders of magnitude.
PER_MUTATION_TIMEOUT = 420

#: Mutants that substitute a coordinator-owned worker with caller-stack execution make several race tests
#: wait out their deadlock guards, so the MUTATED phase can legitimately take many minutes. Give those a
#: larger budget. A baseline that times out is NEVER treated as detection -- it is reported as
#: BASELINE_TIMEOUT so a loaded machine cannot masquerade as a discriminating result.
SLOW_MUTANT_TIMEOUT = 1200
SLOW_MUTANT_IDS = ("M4",)

FLIGHT = "src/zonghe_model_cache/flight.py"
IDENT = "src/zonghe_model_cache/flight_identity.py"
COMPOSE = "tests/test_mc3_mc2_composition.py"

T_FLIGHT = ["tests/test_mc3_flight.py", "tests/test_mc3_races.py", "tests/test_mc3_negative_controls.py"]
T_PROFILE = ["tests/test_mc3_flight.py", "tests/test_mc3_negative_controls.py"]
T_COMPOSE = ["tests/test_mc3_mc2_composition.py"]


#: RETIRED from the required set, PRESERVED as history. These are not test gaps.
HISTORICAL_INVALID_TARGETS = [
    {
        "id": "M1",
        "description": "producer invoked once per waiter instead of once per Flight",
        "classification": "INVALID_MUTATION_TARGET_REDUNDANT_GUARD",
        "target_file": FLIGHT,
        "anchor": "                if flight._producer_invoked:\n",
        "patched": "                if False:\n",
        "prior_verdict": {"detected": False, "detection_kind": "GREEN",
                          "baseline": 0, "mutated": 0, "restored": 0},
        "why_invalid": (
            "Redundant defense-in-depth. Single-flight is already enforced at REGISTRATION: run() starts a "
            "producer worker only when _register() returns is_producer_starter=True, and _register() returns "
            "True on exactly one branch (no non-retired flight exists). _produce is therefore reachable only "
            "via that one started thread, so the removed inner guard can never be the thing that prevents a "
            "second producer. Empirically byte-identical behaviour: with the guard removed, a 4-waiter "
            "same-key barrier still yields exactly one producer invocation."
        ),
    },
    {
        "id": "M6",
        "description": "old-generation unregister affects the new generation (ABA)",
        "classification": "INVALID_MUTATION_TARGET_REDUNDANT_GUARD",
        "target_file": FLIGHT,
        "anchor": ("            if self._flights.get(flight.key_digest) is flight:\n"
                   "                del self._flights[flight.key_digest]\n"),
        "patched": "            self._flights.pop(flight.key_digest, None)\n",
        "prior_verdict": {"detected": False, "detection_kind": "GREEN",
                          "baseline": 0, "mutated": 0, "restored": 0},
        "why_invalid": (
            "The is-flight identity guard can never differ from an unconditional delete on any reachable "
            "path: a retiring flight always still owns its key slot, because a new flight is created only "
            "when the slot is absent or retired, and both run() and _produce() retire in their own finally "
            "blocks first. Instrumented across 6 sequential generations, the slot held the retiring flight "
            "in all 12 observed retirements. Replacing the guarded delete with an unconditional pop leaves "
            "behaviour byte-identical."
        ),
    },
]


#: The normative MC3-R1 set: 12 REACHABLE semantic mutations.
REQUIRED_MUTATIONS = [
    {
        "id": "M1'",
        "replaces": "M1",
        "description": "break the unique producer starter in the ACTUAL registration path",
        "target_file": FLIGHT,
        "variants": [
            ("            return flight, waiter, False\n",
             "            return flight, waiter, True   # M1' plant\n"),
            ("                if flight._producer_invoked:\n",
             "                if False:\n"),
        ],
        "tests": T_FLIGHT,
        "invariant": "same FlightKey + concurrent callers -> exactly one producer invocation",
        "expectation": "a second worker starts, so producer count exceeds 1 for same-key callers",
    },
    {
        "id": "M6'",
        "replaces": "M6",
        "description": "break GENERATION BINDING in a reachable registration path",
        "target_file": FLIGHT,
        "variants": [
            ("                generation = self._generations.get(key_digest, 0) + 1\n",
             "                generation = self._generations.get(key_digest, 0)   # M6' plant: reuse\n"),
        ],
        "tests": T_FLIGHT,
        "invariant": "a new flight for a key gets a NEW generation; a stale generation cannot be mistaken for it",
        "expectation": "generation identity stops advancing, so ABA/new-generation controls fail",
        "aba_note": (
            "This is the ACTUAL ABA property. The retired M6 mutated the redundant is-flight retire guard, "
            "which no path reaches. M6' instead attacks generation IDENTITY itself: with the counter no "
            "longer advancing, a later flight for the same key reuses the previous generation, so a stale "
            "generation-1 binding is indistinguishable from the current one."
        ),
    },
    {
        "id": "M2",
        "description": "FlightKey uses only CacheKeyMaterial (execution profile ignored)",
        "target_file": IDENT,
        "variants": [(
            "        execution_profile_digest=profile_digest(profile if profile is not None else DEFAULT_PROFILE),",
            "        execution_profile_digest=profile_digest(DEFAULT_PROFILE),",
        )],
        "tests": T_PROFILE,
        "invariant": "CacheKey != FlightKey",
        "expectation": "different operational profiles coalesce",
    },
    {
        "id": "M3",
        "description": "cooperative cancel reaches the producer while other waiters remain",
        "target_file": FLIGHT,
        "variants": [(
            "        if remaining == 0:\n            self._maybe_request_cooperative_cancel(flight)\n",
            "        self._maybe_request_cooperative_cancel(flight)\n",
        )],
        "tests": T_FLIGHT,
        "invariant": "one waiter cancelling must not disturb the shared flight",
        "expectation": "a cooperative cancel is signalled while a waiter is still attached",
    },
    {
        "id": "M4",
        "description": "first caller executes the producer directly (not coordinator-owned)",
        "target_file": FLIGHT,
        "variants": [(
            "            worker = threading.Thread(\n",
            "            producer(flight); return self._await(flight, waiter, timeout=timeout, project=project, phase_hook=phase_hook)\n            worker = threading.Thread(\n",
        )],
        "tests": T_FLIGHT,
        "invariant": "the producer is coordinator-owned, not first-caller-owned",
        "expectation": "cancellation of the first caller destroys shared work",
    },
    {
        "id": "M5",
        "description": "FAILED flight remains forever in the registry (never retired)",
        "target_file": FLIGHT,
        "variants": [(
            '                if flight.state not in ("SUCCEEDED", "FAILED"):\n                    return\n',
            '                if flight.state != "SUCCEEDED":\n                    return\n',
        )],
        "tests": T_FLIGHT,
        "invariant": "registry returns to zero on every path",
        "expectation": "a failed flight leaks in the registry",
    },
    {
        "id": "M7",
        "description": "same mutable result object returned to all waiters",
        "target_file": FLIGHT,
        "variants": [(
            "        projection = (project or _default_projection)(value)",
            "        projection = value",
        )],
        "tests": T_FLIGHT,
        "invariant": "every waiter gets a caller-local projection",
        "expectation": "one caller mutating its value changes another's",
    },
    {
        "id": "M8",
        "description": "global registry lock held during producer execution",
        "target_file": FLIGHT,
        "variants": [(
            "        self._enter_producer(flight.key_digest)\n",
            "        self._enter_producer(flight.key_digest)\n        self._registry_lock.acquire()\n",
        )],
        "tests": T_FLIGHT,
        "invariant": "the registry lock is never held across producer execution",
        "expectation": "deadlock: the non-reentrant lock is re-acquired by retirement",
    },
    {
        "id": "M9",
        "description": "producer failure strands waiters (waiters not unblocked)",
        "target_file": FLIGHT,
        "variants": [(
            "        for waiter in waiters:\n            waiter._event.set()\n",
            "        for waiter in waiters:\n            pass\n",
        )],
        "tests": T_FLIGHT,
        "invariant": "producer failure fans out to every waiter",
        "expectation": "waiters block forever instead of receiving a typed failure",
    },
    {
        "id": "M10",
        "description": "MC2 HIT still creates a Flight (composition)",
        "target_file": COMPOSE,
        "variants": [(
            '        if lookup.outcome == LookupOutcome.HIT:\n            # A durable HIT bypasses flight creation entirely.\n            return {"source": "cache_hit", "semantic": lookup.entry["semantic"]}\n',
            '        if lookup.outcome == LookupOutcome.HIT:\n            self.flights_created += 1\n            return {"source": "cache_hit", "semantic": lookup.entry["semantic"]}\n',
        )],
        "tests": T_COMPOSE,
        "invariant": "MC2 HIT bypasses flight creation",
        "expectation": "a HIT creates a flight",
    },
    {
        "id": "M11",
        "description": "MC2 corruption treated as MISS (composition)",
        "target_file": COMPOSE,
        "variants": [(
            '        if lookup.outcome == LookupOutcome.CORRUPT_REFUSAL:\n            # Corruption stays LOUD. Never silently reinterpreted as a miss and never a producer fallback.\n            raise AssertionError("corruption must never become a producer fallback: " + lookup.detail)\n',
            "        if lookup.outcome == LookupOutcome.CORRUPT_REFUSAL:\n            pass\n",
        )],
        "tests": T_COMPOSE,
        "invariant": "corruption is never a silent producer fallback",
        "expectation": "corruption is reinterpreted as a miss",
    },
    {
        "id": "M12",
        "description": "raw credential secret accepted into the credential dimension of a FlightKey",
        "target_file": IDENT,
        "variants": [(
            '            if name in ("credential_identity", "proxy_credential_identity"):',
            "            if False:   # M12 plant: the credential dimension no longer enforces opaque tokens",
        )],
        "tests": T_PROFILE,
        "invariant": "no raw credential material can enter identity material",
        "expectation": "a raw string is accepted in a credential dimension, so a secret reaches identity material",
        "reachability_note": (
            "MC3-R1 made the marker screen explicitly NON-load-bearing, so emptying SECRET_SHAPED_MARKERS is "
            "now an INERT edit and was correctly rejected as a mutation target (measured GREEN). The real "
            "secret boundary is the typed token check in ExecutionProfile.__post_init__. M12 attacks THAT: "
            "with the check removed, a raw string occupies a credential dimension and reaches identity "
            "material. Detected by the N28 secret controls. No marker screen is involved, which is exactly "
            "the point of R1-A."
        ),
        "aba_note": None,
    },
]


def _copy_tree() -> pathlib.Path:
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="mc3r1-mut-"))
    for name in COPY:
        src = REPO / name
        if src.is_dir():
            shutil.copytree(src, tmp / name)
        elif src.exists():
            shutil.copy2(src, tmp / name)
    return tmp


def _run(root: pathlib.Path, tests: list, timeout: int | None = None) -> dict:
    budget = timeout if timeout is not None else PER_MUTATION_TIMEOUT
    cmd = [sys.executable, "-m", "pytest", *tests, "-q", "--no-header",
           "-p", "no:cacheprovider", "-W", "ignore::pytest.PytestUnhandledThreadExceptionWarning"]
    try:
        proc = subprocess.run(cmd, cwd=str(root), capture_output=True, text=True, timeout=budget)
    except subprocess.TimeoutExpired:
        return {"exit_code": "TIMEOUT", "summary": "exceeded %ss (hang/deadlock)" % budget}
    failed = [l.split("::")[-1].split(" ")[0] for l in proc.stdout.splitlines() if l.startswith("FAILED")]
    collection_error = "error during collection" in proc.stdout or "ERROR collecting" in proc.stdout
    return {
        "exit_code": proc.returncode,
        "failed_tests": failed[:8],
        "collection_error": collection_error,
        "summary": (failed[0] if failed else
                    (proc.stdout.strip().splitlines()[-1][:160] if proc.stdout.strip() else "")),
    }


def _evaluate(mutation: dict) -> dict:
    root = _copy_tree()
    target = root / mutation["target_file"]
    try:
        original = target.read_text(encoding="utf-8")
        budget = SLOW_MUTANT_TIMEOUT if mutation["id"] in SLOW_MUTANT_IDS else PER_MUTATION_TIMEOUT
        baseline = _run(root, mutation["tests"])

        text = original
        missing = None
        for old, new in mutation["variants"]:
            if old not in text:
                missing = old[:70]
                break
            text = text.replace(old, new, 1)

        if missing is not None:
            return {
                "id": mutation["id"], "replaces": mutation.get("replaces"),
                "description": mutation["description"], "target_file": mutation["target_file"],
                "tests_run": mutation["tests"], "baseline_result": baseline,
                "detected": None, "note": "anchor not found: %r" % missing,
            }

        target.write_text(text, encoding="utf-8")
        mutated = _run(root, mutation["tests"], timeout=budget)

        # restore by rewriting the pristine text (robust even when a replacement is a prefix of its anchor)
        target.write_text(original, encoding="utf-8")
        restored = _run(root, mutation["tests"])

        baseline_ok = baseline["exit_code"] == 0
        mutated_red = mutated["exit_code"] != 0
        restored_ok = restored["exit_code"] == 0
        detected = baseline_ok and mutated_red and restored_ok

        if mutated["exit_code"] == "TIMEOUT":
            kind = "HANG"
        elif not baseline_ok:
            # The UNMUTATED tree did not come back green. That is a harness/environment problem, never a
            # detection -- a loaded machine must not be able to masquerade as a discriminating result.
            kind = "BASELINE_TIMEOUT" if baseline["exit_code"] == "TIMEOUT" else "BASELINE_RED"
        elif mutated_red:
            kind = "TEST_FAILURE"
        else:
            kind = "GREEN"

        return {
            "id": mutation["id"],
            "replaces": mutation.get("replaces"),
            "description": mutation["description"],
            "target_file": mutation["target_file"],
            "invariant": mutation["invariant"],
            "expectation": mutation["expectation"],
            "tests_run": mutation["tests"],
            "baseline_result": baseline,
            "mutated_result": mutated,
            "restored_result": restored,
            "detected": detected,
            "detection_kind": kind,
            "four_phase_ok": baseline_ok and restored_ok,
            "aba_note": mutation.get("aba_note"),
        }
    finally:
        shutil.rmtree(root, ignore_errors=True)


def main() -> int:
    results = []
    for mutation in REQUIRED_MUTATIONS:
        record = _evaluate(mutation)
        results.append(record)
        print("%5s: kind=%-12s detected=%-5s baseline=%s mutated=%s restored=%s" % (
            record["id"], record.get("detection_kind"), record.get("detected"),
            record["baseline_result"]["exit_code"],
            record["mutated_result"]["exit_code"] if "mutated_result" in record else "n/a",
            record["restored_result"]["exit_code"] if "restored_result" in record else "n/a",
        ), flush=True)

    detected = sum(1 for r in results if r.get("detected") is True)
    total = len(results)

    report = {
        "artifact": "MC3-R1-MUTATION-TESTING",
        "phase": "MC3-R1",
        "purpose": (
            "Normative REACHABLE semantic mutation set. The retired inert mutants M1/M6 are preserved as "
            "historical invalid mutation targets and replaced by M1'/M6', which attack the real invariants "
            "through reachable paths."
        ),
        "method": {
            "isolation": "copytree of src/, tests/, contracts/, pyproject.toml per mutation; the real tree is only read",
            "four_phase": ["known-good GREEN", "plant", "RED / changed behaviour", "restore", "GREEN"],
            "per_mutation_timeout_s": PER_MUTATION_TIMEOUT,
            "hang_policy": "a plant that deadlocks is detected via bounded timeout and recorded as HANG",
            "collection_errors_are_not_detection": True,
        },
        "historical_invalid_targets": HISTORICAL_INVALID_TARGETS,
        "summary": {
            "required_total": total,
            "required_detected": detected,
            "required_undetected": total - detected,
            "all_required_semantic_mutations_detected": detected == total,
            "retired_invalid_targets": [t["id"] for t in HISTORICAL_INVALID_TARGETS],
            "detection_kinds": {
                k: sum(1 for r in results if r.get("detection_kind") == k)
                for k in ("TEST_FAILURE", "HANG", "GREEN")
            },
        },
        "results": results,
        "provenance": {
            "harness_sha256": hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest(),
        },
    }
    out = REPO / "outputs" / "MC3-R1-MUTATION-TESTING.json"
    out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print()
    print("SUMMARY:", json.dumps(report["summary"]))
    print("wrote", out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
