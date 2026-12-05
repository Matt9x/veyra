"""MC3 mutation testing -- LEAD-OWNED INDEPENDENT VERIFICATION.

This harness exists so the phase does not depend on a single source of evidence. It is written
independently of tools/mc3_mutation_testing.py and follows the same required four-phase discipline:

    known-good (unmutated copy must be GREEN)
      -> plant one isolated mutation
      -> RED / changed behaviour  (must be discriminating)
      -> restore
      -> GREEN again

Every mutation runs against a COPY of the tree. The real tree is never written to.

A mutation whose plant causes a HANG rather than a clean pytest failure is recorded as detected with an
explicit 'hang/deadlock' signal, because a livelock is a catastrophic behaviour change -- but it must be
detected by a BOUNDED per-mutation timeout, never by burning the whole budget.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import pathlib

REPO = pathlib.Path(__file__).resolve().parents[1]
COPY = ("src", "tests", "contracts", "pyproject.toml")
# Seconds per phase. This must comfortably exceed the SLOWEST legitimately-RED mutant: M3's plant makes
# the cooperative-cancel tests wait out their guard, taking ~32s versus ~3s for the unmutated suite. Under
# concurrent load that blew a 150s budget and produced a spurious "restore failed" reading, so the cap is
# generous on purpose. A genuine deadlock (M4/M8/M9) still exceeds it by orders of magnitude.
PER_MUTATION_TIMEOUT = 420


def _copy_tree() -> pathlib.Path:
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="mc3-mut-"))
    for name in COPY:
        src = REPO / name
        if src.is_dir():
            shutil.copytree(src, tmp / name)
        elif src.exists():
            shutil.copy2(src, tmp / name)
    return tmp


def _run(root: pathlib.Path, tests: list[str], extra: list[str] | None = None) -> dict:
    cmd = [sys.executable, "-m", "pytest", *tests, "-q", "--no-header",
           "-p", "no:cacheprovider", "-W", "ignore::pytest.PytestUnhandledThreadExceptionWarning"]
    if extra:
        cmd += extra
    try:
        proc = subprocess.run(cmd, cwd=str(root), capture_output=True, text=True,
                              timeout=PER_MUTATION_TIMEOUT)
    except subprocess.TimeoutExpired:
        return {"exit_code": "TIMEOUT", "summary": f"exceeded {PER_MUTATION_TIMEOUT}s (hang/deadlock)"}
    failed = [l for l in proc.stdout.splitlines() if l.startswith("FAILED") or " failed" in l]
    return {
        "exit_code": proc.returncode,
        "summary": (failed[-1][:200] if failed else proc.stdout.strip().splitlines()[-1][:200] if proc.stdout.strip() else ""),
    }


def _patch(root: pathlib.Path, rel: str, old: str, new: str) -> bool:
    path = root / rel
    text = path.read_text(encoding="utf-8")
    if old not in text:
        return False
    path.write_text(text.replace(old, new, 1), encoding="utf-8")
    return True


FLIGHT = "src/zonghe_model_cache/flight.py"
IDENT = "src/zonghe_model_cache/flight_identity.py"
PROFILE_TESTS = ["tests/test_mc3_negative_controls.py"]
COORD_TESTS = ["tests/test_mc3_negative_controls.py", "tests/test_mc3_flight.py", "tests/test_mc3_races.py"]
COMPOSE_TESTS = ["tests/test_mc3_mc2_composition.py"]

MUTATIONS = [
    ("M1", "producer invoked once per waiter instead of once per Flight", FLIGHT,
     "                if flight._producer_invoked:\n",
     "                if False:\n", COORD_TESTS),
    ("M2", "FlightKey uses only CacheKeyMaterial (execution profile ignored)", IDENT,
     "        execution_profile_digest=profile_digest(profile if profile is not None else DEFAULT_PROFILE),",
     "        execution_profile_digest=profile_digest(DEFAULT_PROFILE),", PROFILE_TESTS),
    ("M3", "one waiter cancellation cancels/reaches the producer while others remain", FLIGHT,
     "        if remaining == 0:\n            self._maybe_request_cooperative_cancel(flight)\n",
     "        self._maybe_request_cooperative_cancel(flight)\n",
     COORD_TESTS),
    ("M4", "first caller executes producer directly (not coordinator-owned)", FLIGHT,
     "            worker = threading.Thread(\n",
     "            producer(flight); return self._await(flight, waiter, timeout=timeout, project=project, phase_hook=phase_hook)\n            worker = threading.Thread(\n",
     COORD_TESTS),
    ("M5", "FAILED flight remains forever in the registry (never retired)", FLIGHT,
     "                if flight.state not in (\"SUCCEEDED\", \"FAILED\"):\n                    return\n",
     "                if flight.state != \"SUCCEEDED\":\n                    return\n", COORD_TESTS),
    ("M6", "old-generation unregister affects the new generation (ABA)", FLIGHT,
     "            if self._flights.get(flight.key_digest) is flight:\n                del self._flights[flight.key_digest]\n",
     "            self._flights.pop(flight.key_digest, None)\n", COORD_TESTS),
    ("M7", "same mutable result object returned to all waiters", FLIGHT,
     "        projection = (project or _default_projection)(value)",
     "        projection = value", COORD_TESTS),
    ("M8", "global registry lock held during producer execution", FLIGHT,
     "        self._enter_producer(flight.key_digest)\n",
     "        self._enter_producer(flight.key_digest)\n        self._registry_lock.acquire()\n", COORD_TESTS),
    ("M9", "producer failure strands waiters (waiters not unblocked)", FLIGHT,
     "        for waiter in waiters:\n            waiter._event.set()\n",
     "        for waiter in waiters:\n            pass\n", COORD_TESTS),
    ("M10", "MC2 HIT still creates a Flight (composition)", "tests/test_mc3_mc2_composition.py",
     "        if lookup.outcome == LookupOutcome.HIT:\n            # A durable HIT bypasses flight creation entirely.\n            return {\"source\": \"cache_hit\", \"semantic\": lookup.entry[\"semantic\"]}\n",
     "        if lookup.outcome == LookupOutcome.HIT:\n            self.flights_created += 1\n            return {\"source\": \"cache_hit\", \"semantic\": lookup.entry[\"semantic\"]}\n",
     COMPOSE_TESTS),
    ("M11", "MC2 corruption treated as MISS (composition)", "tests/test_mc3_mc2_composition.py",
     "        if lookup.outcome == LookupOutcome.CORRUPT_REFUSAL:\n            # Corruption stays LOUD. Never silently reinterpreted as a miss and never a producer fallback.\n            raise AssertionError(\"corruption must never become a producer fallback: \" + lookup.detail)\n",
     "        if lookup.outcome == LookupOutcome.CORRUPT_REFUSAL:\n            pass\n",
     COMPOSE_TESTS),
    ("M12", "raw credential secret copied into FlightKey", IDENT,
     "SECRET_SHAPED_MARKERS = (\n    \"sk-\",\n    \"bearer \",\n    \"authorization:\",\n    \"api_key=\",\n    \"apikey=\",\n    \"token=\",\n    \"secret=\",\n    \"password=\",\n)\n",
     "SECRET_SHAPED_MARKERS = ()\n", PROFILE_TESTS),
]


def main() -> int:
    results = []
    for mid, desc, target, old, new, tests in MUTATIONS:
        root = _copy_tree()
        try:
            base = _run(root, tests)
            planted = _patch(root, target, old, new)
            if not planted:
                results.append({"id": mid, "description": desc, "detected": None,
                                "note": "ANCHOR NOT FOUND -- harness could not plant; not a verdict"})
                print(f"{mid}: ANCHOR NOT FOUND")
                continue
            mut = _run(root, tests)
            # restore
            _patch(root, target, new, old)
            rest = _run(root, tests)

            baseline_ok = base["exit_code"] == 0
            mutated_red = mut["exit_code"] != 0
            restored_ok = rest["exit_code"] == 0
            detected = baseline_ok and mutated_red and restored_ok
            if mut["exit_code"] == "TIMEOUT":
                signal = "HANG/DEADLOCK (bounded timeout)"
            else:
                signal = mut.get("summary", "")
            results.append({
                "id": mid, "description": desc, "target_file": target,
                "tests_run": tests, "baseline_result": base, "mutated_result": mut,
                "restored_result": rest, "detected": detected,
                "detection_signal": signal,
                "four_phase_ok": baseline_ok and restored_ok,
            })
            print(f"{mid}: baseline_rc={base['exit_code']} mutated_rc={mut['exit_code']} restored_rc={rest['exit_code']} detected={detected}")
        finally:
            shutil.rmtree(root, ignore_errors=True)

    total = len(results)
    detected = sum(1 for r in results if r.get("detected") is True)
    report = {
        "artifact": "MC3-MUTATION-TESTING",
        "phase": "MC3",
        "harness": "tools/mc3_lead_mutation_testing.py (LEAD-OWNED INDEPENDENT VERIFICATION)",
        "purpose": "Plant isolated-source mutations; require each to be detected by its own discriminating tests.",
        "method": {
            "isolation": "copytree of src/, tests/, contracts/, pyproject.toml per mutation; real tree never written",
            "four_phase": ["known-good GREEN", "plant", "RED/changed", "restore", "GREEN"],
            "per_mutation_timeout_s": PER_MUTATION_TIMEOUT,
            "hang_policy": "a plant that deadlocks is detected via bounded timeout and recorded with a HANG signal",
        },
        "summary": {"total": total, "detected": detected, "undetected": total - detected,
                    "all_detected": detected == total},
        "results": results,
    }
    out = REPO / "outputs" / "MC3-LEAD-MUTATION-TESTING.json"
    out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print("\nSUMMARY:", json.dumps(report["summary"]))
    print("wrote", out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
