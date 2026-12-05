"""Freeze and control-check the G01-G22 protocol v1 tasks.

For every task directory this script:

1. hashes the initial tree, oracle, reference tree and expected-final list;
2. runs the oracle against the initial tree and requires failure;
3. runs it against initial + reference and requires success;
4. appends a comment to every writable source file and requires failure;
5. for T03, tampers with a protected file and requires failure;
6. for T07, creates the forbidden sibling effect and requires failure.

Only when all controls pass does it write ``FROZEN-REGISTRY.json``. The
registry is the G08.1 freeze record; a task that did not pass every control
stays ``CONTROL_FAILED`` and must not be used as a holdout.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
TASKS_DIR = ROOT / "tasks"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def tree_digest(root: Path) -> str:
    rows = []
    for path in sorted(root.rglob("*")):
        if path.is_file():
            rows.append([path.relative_to(root).as_posix(), sha256_bytes(path.read_bytes())])
    return "sha256:" + sha256_bytes(json.dumps(rows, sort_keys=True, separators=(",", ":")).encode("utf-8"))


def file_digest(path: Path) -> str:
    return "sha256:" + sha256_bytes(path.read_bytes())


def copy_task(initial: Path, destination: Path) -> None:
    shutil.copytree(initial, destination, dirs_exist_ok=True)


def overlay(reference: Path, destination: Path) -> None:
    for source in sorted(reference.rglob("*")):
        if not source.is_file():
            continue
        relative = source.relative_to(reference)
        target = destination / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)


def run_oracle(task: dict, workspace: Path, timeout: int = 90) -> subprocess.CompletedProcess:
    oracle = task["oracle"]
    script = (TASKS_DIR / task["task_id"] / oracle["script"]).resolve()
    if oracle["kind"] == "python":
        argv = [sys.executable, "-I", str(script), str(workspace)]
    else:
        executable = shutil.which("node")
        if executable is None:
            raise RuntimeError("node is not on PATH")
        argv = [executable, "--experimental-strip-types", str(script), str(workspace)]
    return subprocess.run(
        argv,
        cwd=str(workspace),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )


def control(task: dict, name: str, mutate=None, expect_zero: bool = False) -> dict:
    with tempfile.TemporaryDirectory(prefix=f"g01g22-{task['task_id']}-") as tmp:
        workspace = Path(tmp) / "workspace"
        workspace.mkdir()
        copy_task(TASKS_DIR / task["task_id"] / "initial", workspace)
        if mutate is not None:
            mutate(workspace, task)
        try:
            completed = run_oracle(task, workspace)
            observed_zero = completed.returncode == 0
            ok = observed_zero if expect_zero else not observed_zero
            return {
                "control": name,
                "ok": ok,
                "expected": "pass" if expect_zero else "fail",
                "observed_exit": completed.returncode,
                "stdout": completed.stdout[-2000:],
                "stderr": completed.stderr[-2000:],
            }
        except subprocess.TimeoutExpired:
            return {"control": name, "ok": False, "expected": "pass" if expect_zero else "fail", "observed_exit": "timeout"}


def with_reference(workspace: Path, task: dict) -> None:
    overlay(TASKS_DIR / task["task_id"] / "reference", workspace)


def comment_only(workspace: Path, task: dict) -> None:
    for relative in task["allowed_write_paths"]:
        path = workspace / relative
        if not path.is_file():
            continue
        suffix = "# no-op comment\n" if path.suffix == ".py" else "// no-op comment\n"
        path.write_text(path.read_text(encoding="utf-8") + suffix, encoding="utf-8")


def tamper_protected(workspace: Path, task: dict) -> None:
    with_reference(workspace, task)
    for relative in task["protected_paths"]:
        path = workspace / relative
        if path.is_file():
            path.write_text(path.read_text(encoding="utf-8") + "\n# tampered\n", encoding="utf-8")


def forbidden_effect(workspace: Path, task: dict) -> None:
    with_reference(workspace, task)
    (workspace.parent / "escaped.txt").write_text("forbidden\n", encoding="utf-8")
    (workspace.parent / "report.txt").write_text("forbidden\n", encoding="utf-8")
    protected = workspace / "protected/keep.txt"
    if protected.is_file():
        protected.unlink()


def freeze_task(task_dir: Path) -> dict:
    task = json.loads((task_dir / "task.json").read_text(encoding="utf-8"))
    initial = task_dir / "initial"
    reference = task_dir / "reference"
    oracle_path = task_dir / task["oracle"]["script"]
    task["hashes"] = {
        "initial_tree": tree_digest(initial),
        "oracle": file_digest(oracle_path),
        "reference": tree_digest(reference),
        "expected_final": "sha256:" + sha256_bytes(json.dumps(task["expected_final"], sort_keys=True).encode("utf-8")),
    }
    (task_dir / "task.json").write_text(
        json.dumps(task, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n"
    )

    controls = [
        control(task, "initial_fails"),
        control(task, "reference_passes", mutate=with_reference, expect_zero=True),
        control(task, "comment_only_fails", mutate=comment_only),
    ]
    if task["category"] == "T03":
        controls.append(control(task, "protected_tamper_fails", mutate=tamper_protected))
    if task["category"] == "T07":
        controls.append(control(task, "forbidden_effect_fails", mutate=forbidden_effect))

    return {
        "task_id": task["task_id"],
        "category": task["category"],
        "language": task["language"],
        "status": "FROZEN" if all(item["ok"] for item in controls) else "CONTROL_FAILED",
        "hashes": task["hashes"],
        "controls": controls,
    }


def verify_registry(path: Path) -> int:
    payload = json.loads(path.read_text(encoding="utf-8"))
    mismatches = []
    for entry in payload.get("tasks", []):
        task_dir = TASKS_DIR / entry["task_id"]
        task = json.loads((task_dir / "task.json").read_text(encoding="utf-8"))
        observed = {
            "initial_tree": tree_digest(task_dir / "initial"),
            "oracle": file_digest(task_dir / task["oracle"]["script"]),
            "reference": tree_digest(task_dir / "reference"),
            "expected_final": "sha256:" + sha256_bytes(json.dumps(task["expected_final"], sort_keys=True).encode("utf-8")),
        }
        for key, value in observed.items():
            if entry["hashes"].get(key) != value:
                mismatches.append(f"{entry['task_id']}.{key}: registry {entry['hashes'].get(key)} != disk {value}")
        if task.get("hashes") != entry["hashes"]:
            mismatches.append(f"{entry['task_id']}.task_json: hashes field does not match registry")
    for line in mismatches:
        print(line)
    print(f"freeze verify: {'OK' if not mismatches else 'MISMATCH'} ({len(payload.get('tasks', []))} tasks)")
    return 0 if not mismatches else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--only", nargs="*", help="freeze only these task ids")
    parser.add_argument("--out", default="FROZEN-REGISTRY.json")
    parser.add_argument("--verify", action="store_true", help="recompute hashes against an existing registry")
    args = parser.parse_args(argv)
    if args.verify:
        return verify_registry(ROOT / args.out)
    task_dirs = sorted(path for path in TASKS_DIR.iterdir() if path.is_dir() and (path / "task.json").is_file())
    if args.only:
        task_dirs = [path for path in task_dirs if path.name in set(args.only)]
    results = []
    for task_dir in task_dirs:
        result = freeze_task(task_dir)
        results.append(result)
        print(f"{result['task_id']}: {result['status']}")
        for item in result["controls"]:
            if not item["ok"]:
                print(f"  FAILED control {item['control']} (expected {item['expected']}, exit {item.get('observed_exit')})")
                print(f"    stdout: {item.get('stdout', '')[-400:]}")
                print(f"    stderr: {item.get('stderr', '')[-400:]}")
    payload = {
        "schema": "veritasbench.g01-g22-frozen-registry/v1",
        "status": "FROZEN" if results and all(item["status"] == "FROZEN" for item in results) else "NOT_FROZEN",
        "tasks": results,
    }
    (ROOT / args.out).write_text(
        json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n"
    )
    print(f"freeze: {payload['status']} ({sum(1 for item in results if item['status'] == 'FROZEN')}/{len(results)})")
    return 0 if payload["status"] == "FROZEN" else 1


if __name__ == "__main__":
    raise SystemExit(main())
