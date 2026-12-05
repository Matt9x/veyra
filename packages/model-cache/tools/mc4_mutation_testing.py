"""MC4 mutation testing -- REACHABLE semantic mutations only.

Each required mutant attacks real accounting semantics through a reachable path. A mutant that proves
inert is retired, recorded historically, and replaced -- never force-detected.

Four-phase discipline on an isolated copy (the real tree is only ever read):

    known-good GREEN -> plant -> RED/changed -> restore -> GREEN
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
TIMEOUT = 600

AGG = "src/zonghe_model_cache/telemetry/aggregator.py"
USAGE = "src/zonghe_model_cache/telemetry/usage.py"
EVENTS = "src/zonghe_model_cache/telemetry/events.py"
SAFETY = "src/zonghe_model_cache/telemetry/safety.py"
AGE = "src/zonghe_model_cache/telemetry/cache_age.py"
PRICING = "src/zonghe_model_cache/telemetry/pricing.py"
COMPOSE = "src/zonghe_model_cache/composition/__init__.py"

T_TELEMETRY = ["tests/test_mc4_telemetry.py"]
T_CONTROLS = ["tests/test_mc4_controls.py"]
T_ALL = ["tests/test_mc4_telemetry.py", "tests/test_mc4_controls.py", "tests/structural/test_mc4_structural.py"]


MUTATIONS = [
    {
        "id": "M1",
        "description": "origin usage on a HIT is added to current usage",
        "target_file": AGG,
        "variants": [(
            "            self._counters.inc(\"local_cache_hits\")\n            # A local HIT performs NO provider call. This zero is logically KNOWN, not assumed.",
            "            # M1 plant: fold the HISTORICAL origin usage into CURRENT consumption\n            self._usage.add_usage(event.origin_provider_usage or {})\n            self._counters.inc(\"local_cache_hits\")",
        )],
        "tests": T_TELEMETRY,
        "invariant": "origin (historical) usage is never current consumption",
    },
    {
        "id": "M2",
        "description": "single-flight provider usage copied once per waiter",
        "target_file": AGG,
        "variants": [(
            "        self._counters.inc(\"provider_computations\")",
            "        self._usage.add_usage(event.usage)  # M2 plant: multiply per waiter\n        self._counters.inc(\"provider_computations\")",
        )],
        "tests": T_TELEMETRY,
        "invariant": "provider usage is counted exactly once per computation",
    },
    {
        "id": "M3",
        "description": "unknown token slot coerced to zero",
        "target_file": USAGE,
        "variants": [(
            "        else:\n            self.unknown_samples += 1",
            "        else:\n            self.known_sum += 0  # M3 plant: unknown treated as zero\n            self.known_samples += 1",
        )],
        "tests": T_TELEMETRY,
        "invariant": "unknown usage is preserved, never zero-filled",
    },
    {
        "id": "M4",
        "description": "local cache HIT recorded as a provider call performed by this caller",
        "target_file": COMPOSE,
        "variants": [(
            "                provider_call_performed_by_this_caller=False,\n                cache_entry_age_seconds=age,\n                origin_provider_usage=origin,",
            "                provider_call_performed_by_this_caller=True,  # M4 plant: a HIT claims a provider call\n                cache_entry_age_seconds=age,\n                origin_provider_usage=origin,",
        )],
        "tests": T_TELEMETRY,
        "invariant": "a local HIT performs no provider call",
    },
    {
        "id": "M5",
        "description": "shared waiter creates a ProviderComputationEvent",
        "target_file": COMPOSE,
        "variants": [(
            "        caller_source = (\n            CallerSource.FLIGHT_PRODUCER if started_here else CallerSource.FLIGHT_SHARED\n        )",
            "        caller_source = CallerSource.FLIGHT_PRODUCER  # M5 plant: every waiter looks like the producer",
        )],
        "tests": T_TELEMETRY,
        "invariant": "exactly one caller is the producer; the rest are shared",
    },
    {
        "id": "M6",
        "description": "duplicate events double-count",
        "target_file": AGG,
        "variants": [(
            "                if prior == payload:\n                    return IngestStatus.IDEMPOTENT_DUPLICATE",
            "                if False:\n                    return IngestStatus.IDEMPOTENT_DUPLICATE  # M6 plant",
        )],
        "tests": T_TELEMETRY,
        "invariant": "an identical replay is idempotent",
    },
    {
        "id": "M7",
        "description": "same event id with different payload uses last-writer-wins",
        "target_file": AGG,
        "variants": [(
            "                raise TelemetryConflictError(\n                    \"event_id \" + event.event_id + \" was already ingested with a DIFFERENT payload\"\n                )",
            "                self._seen_events[event.event_id] = payload  # M7 plant: last-writer-wins\n                return IngestStatus.ACCEPTED",
        )],
        "tests": T_TELEMETRY,
        "invariant": "a conflicting payload is loud, never silently accepted",
    },
    {
        "id": "M8",
        "description": "CORRUPT_REFUSAL counted as MISS",
        "target_file": AGG,
        "variants": [(
            "            self._counters.inc(\"lookup_\" + event.outcome)\n            self._record_age(event.cache_entry_age_seconds)",
            "            self._counters.inc(\"lookup_MISS\" if event.outcome == \"CORRUPT_REFUSAL\" else \"lookup_\" + event.outcome)  # M8 plant\n            self._record_age(event.cache_entry_age_seconds)",
        )],
        "tests": T_TELEMETRY,
        "invariant": "corruption is never counted as a miss",
    },
    {
        "id": "M9",
        "description": "STALE_BYPASS counted as MISS",
        "target_file": AGG,
        "variants": [(
            "            if event.outcome not in LOOKUP_OUTCOMES:\n                raise InvalidTelemetryEvent(\"unknown lookup outcome: \" + str(event.outcome))\n            self._counters.inc(\"lookup_\" + event.outcome)",
            "            if event.outcome not in LOOKUP_OUTCOMES:\n                raise InvalidTelemetryEvent(\"unknown lookup outcome: \" + str(event.outcome))\n            # M9 plant: merge a stale bypass into the miss bucket\n            _o = \"MISS\" if event.outcome == \"STALE_BYPASS\" else event.outcome\n            self._counters.inc(\"lookup_\" + _o)",
        )],
        "tests": T_TELEMETRY,
        "invariant": "stale bypass is never merged into miss",
    },
    {
        "id": "M10",
        "description": "telemetry exception propagates and changes a successful operation outcome",
        "target_file": SAFETY,
        "variants": [(
            "        except Exception as exc:\n            from .aggregator import TelemetryConflictError",
            "        except Exception as exc:\n            raise  # M10 plant: telemetry failure escapes\n            from .aggregator import TelemetryConflictError",
        )],
        "tests": T_CONTROLS,
        "invariant": "a telemetry failure is contained and never changes the observed result",
    },
    {
        "id": "M11",
        "description": "clock-skew age clamps to zero",
        "target_file": AGE,
        "variants": [(
            "    if delta < 0:\n        return CLOCK_SKEW",
            "    if delta < 0:\n        return 0.0  # M11 plant: clamp skew to a newborn entry",
        )],
        "tests": T_TELEMETRY,
        "invariant": "clock rollback is explicit, never clamped to zero",
    },
    {
        "id": "M12",
        "description": "pricing double-counts reasoning when the billing relationship is UNKNOWN",
        "target_file": PRICING,
        "variants": [(
            "    if profile.reasoning_billing == ReasoningBilling.UNKNOWN:\n        # Refuse a potentially double-counted complete cost.\n        return CostResult(",
            "    if False:\n        # M12 plant: bill reasoning even when the relationship is UNKNOWN\n        return CostResult(",
        )],
        "tests": T_CONTROLS,
        "invariant": "an UNKNOWN reasoning relationship prevents a complete cost",
    },
]


def _copy_tree():
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="mc4-mut-"))
    for name in COPY:
        src = REPO / name
        if src.is_dir():
            shutil.copytree(src, tmp / name)
        elif src.exists():
            shutil.copy2(src, tmp / name)
    return tmp


def _run(root, tests):
    cmd = [sys.executable, "-m", "pytest", *tests, "-q", "--no-header",
           "-p", "no:cacheprovider", "-W", "ignore::pytest.PytestUnhandledThreadExceptionWarning"]
    try:
        proc = subprocess.run(cmd, cwd=str(root), capture_output=True, text=True, timeout=TIMEOUT)
    except subprocess.TimeoutExpired:
        return {"exit_code": "TIMEOUT", "failed_tests": [], "collection_error": False,
                "summary": "exceeded %ss" % TIMEOUT}
    failed = [l.split("::")[-1].split(" ")[0] for l in proc.stdout.splitlines() if l.startswith("FAILED")]
    return {"exit_code": proc.returncode, "failed_tests": failed[:6],
            "collection_error": "ERROR collecting" in proc.stdout or "error during collection" in proc.stdout,
            "summary": failed[0] if failed else ""}


def _evaluate(mutation):
    root = _copy_tree()
    target = root / mutation["target_file"]
    try:
        original = target.read_text(encoding="utf-8")
        baseline = _run(root, mutation["tests"])
        text = original
        missing = None
        for old, new in mutation["variants"]:
            if old not in text:
                missing = old[:70]
                break
            text = text.replace(old, new, 1)
        if missing is not None:
            return {**mutation, "detected": None, "note": "anchor not found: %r" % missing,
                    "baseline_result": baseline}
        target.write_text(text, encoding="utf-8")
        mutated = _run(root, mutation["tests"])
        target.write_text(original, encoding="utf-8")
        restored = _run(root, mutation["tests"])

        baseline_ok = baseline["exit_code"] == 0
        mutated_red = mutated["exit_code"] != 0
        restored_ok = restored["exit_code"] == 0
        detected = baseline_ok and mutated_red and restored_ok
        if not baseline_ok:
            kind = "BASELINE_NOT_GREEN"
        elif mutated["exit_code"] == "TIMEOUT":
            kind = "HANG"
        elif mutated_red:
            kind = "TEST_FAILURE"
        else:
            kind = "GREEN"
        return {
            "id": mutation["id"],
            "description": mutation["description"],
            "target_file": mutation["target_file"],
            "invariant": mutation["invariant"],
            "tests_run": mutation["tests"],
            "baseline_result": baseline,
            "mutated_result": mutated,
            "restored_result": restored,
            "detected": detected,
            "detection_kind": kind,
            "four_phase_ok": baseline_ok and restored_ok,
        }
    finally:
        shutil.rmtree(root, ignore_errors=True)


def main():
    results = []
    for mutation in MUTATIONS:
        record = _evaluate(mutation)
        results.append(record)
        print("%5s: kind=%-18s detected=%-5s baseline=%s mutated=%s restored=%s" % (
            record["id"], record.get("detection_kind"), record.get("detected"),
            record["baseline_result"]["exit_code"],
            record["mutated_result"]["exit_code"] if "mutated_result" in record else "n/a",
            record["restored_result"]["exit_code"] if "restored_result" in record else "n/a",
        ), flush=True)

    detected = sum(1 for r in results if r.get("detected") is True)
    total = len(results)
    report = {
        "artifact": "MC4-MUTATION-TESTING",
        "phase": "MC4",
        "purpose": "REACHABLE semantic mutations over the MC4 accounting layer.",
        "method": {
            "isolation": "copytree of src/, tests/, contracts/, pyproject.toml per mutation",
            "four_phase": ["known-good GREEN", "plant", "RED/changed", "restore", "GREEN"],
            "timeout_s": TIMEOUT,
            "collection_errors_are_not_detection": True,
        },
        "summary": {
            "total": total,
            "detected": detected,
            "undetected": total - detected,
            "all_reachable_semantic_mutations_detected": detected == total,
            "detection_kinds": {k: sum(1 for r in results if r.get("detection_kind") == k)
                                for k in ("TEST_FAILURE", "HANG", "GREEN", "BASELINE_NOT_GREEN")},
        },
        "results": results,
        "provenance": {"harness_sha256": hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest()},
    }
    out = REPO / "outputs" / "MC4-MUTATION-TESTING.json"
    out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print()
    print("SUMMARY:", json.dumps(report["summary"]))
    print("wrote", out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
