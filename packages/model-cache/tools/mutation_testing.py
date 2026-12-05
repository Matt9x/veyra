"""Mutation testing: prove the MC1 suite actually detects real breakage.

A passing suite proves little on its own. This harness plants known defects into an isolated
**copy** of the source and requires the suite to go RED for each one. The real source tree is
never modified, and each copy is deleted afterwards.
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

#: Each mutation is (label, filename, anchor, replacement). The anchor must exist verbatim.
MUTATIONS: tuple[tuple[str, str, str, str], ...] = (
    (
        "namespace uses the superseded 16 hex chars instead of 32",
        "workspace_namespace.py",
        "digest[:NAMESPACE_HEX_CHARS]",
        "digest[:16]",
    ),
    (
        "canonical serializer stops sorting object keys",
        "canonical_json.py",
        "keys.sort()",
        "pass  # keys.sort()",
    ),
    (
        "digest domain prefix and separator dropped",
        "request_identity.py",
        "DIGEST_DOMAIN_BYTES + DOMAIN_SEPARATOR + canonical_request_bytes(candidate)",
        "canonical_request_bytes(candidate)",
    ),
    (
        "key material gains a sixth field",
        "request_identity.py",
        "request_digest=identity.request_digest,",
        'request_digest=identity.request_digest, extra_field="x",',
    ),
    (
        "stream dropped from the canonical request",
        "runtime_bridge.py",
        '"stream": body["stream"],',
        "\"stream\": False,",
    ),
    (
        "compatibility guard stops rejecting unexpected fields",
        "runtime_bridge.py",
        'for field in report["unexpected_fields"]:',
        "for field in []:",
    ),
    (
        "tool array order no longer preserved (sorted before serialization)",
        "runtime_bridge.py",
        'request["tools"] = [dict(t) for t in body["tools"]]',
        'request["tools"] = sorted((dict(t) for t in body["tools"]), key=lambda t: t["function"]["name"])',
    ),
    (
        "workspace namespace stops stripping trailing separators",
        "workspace_namespace.py",
        '    if not text.endswith("/"):',
        '    if False:',
    ),
    # The D2 mutation reported by adversarial review. Before MC1's entry-point tests existed this
    # left the whole suite GREEN, because every invalid-input test drove `validate_request` directly
    # and nothing pinned the validation call inside the deriving functions.
    (
        "derive_identity stops validating its input (the D2 defect)",
        "request_identity.py",
        "    document = validate_request(candidate)\n    payload = canonical_json_bytes(document)",
        "    document = dict(candidate)\n    payload = canonical_json_bytes(document)",
    ),
    (
        "request_digest stops validating its input",
        "request_identity.py",
        "        DIGEST_DOMAIN_BYTES + DOMAIN_SEPARATOR + canonical_request_bytes(candidate)",
        "        DIGEST_DOMAIN_BYTES + DOMAIN_SEPARATOR + canonical_json_bytes(candidate)",
    ),
    (
        "epoch check bypassed (accept a future epoch)",
        "request_identity.py",
        "            if epoch != contracts.EPOCH:",
        "            if False:",
    ),
    (
        "strict JSON-document guard bypassed (the D1 defect)",
        "request_identity.py",
        "    _json_document_guard(document)",
        "    pass  # _json_document_guard(document)",
    ),
    # --- R2 namespace mutations (MC1-R1 sections 20: M13/M14/M15) ---------------------
    # M13: reintroduce Unicode NFC normalization. This is the exact defect the owner
    # rejected MC1 candidate 1 for, so the suite MUST go red.
    (
        "M13 reintroduce NFC Unicode normalization (the rejected R1 defect)",
        "workspace_namespace.py",
        "    canonical = canonical_workspace_path(root)\n",
        "    canonical = canonical_workspace_path(root)\n    import unicodedata\n",
    ),
    (
        "M13b NFC applied inside identity-bytes construction",
        "workspace_namespace.py",
        "        return canonical.encode(\"utf-8\")",
        "        import unicodedata\n        return unicodedata.normalize(\"NFC\", canonical).encode(\"utf-8\")",
    ),
    # M14: reintroduce target resolution. Alias the lexical helper to Path.resolve so the
    # identity path resolves links again.
    (
        "M14 reintroduce target resolution (Path.resolve) in the identity path",
        "workspace_namespace.py",
        "        return ntpath.abspath(raw)",
        "        from pathlib import Path as _P\n        return str(_P(raw).resolve())",
    ),
    # M15: collapse non-drive component case. The contract permits folding ONLY the drive
    # letter, so folding everything must be detected.
    (
        "M15 collapse non-drive path-component case",
        "workspace_namespace.py",
        "        text = text[0].upper() + text[1:]",
        "        text = text.upper()",
    ),
)


def _run_suite(root: Path) -> tuple[int, str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(root / "src")
    completed = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-o", "addopts=", "--tb=no", str(root / "tests")],
        capture_output=True,
        text=True,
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
    print("MUTATION TESTING: does the MC1 suite detect real breakage?")
    print("(isolated copies; the real source tree is never modified)")
    print()

    for label, filename, anchor, replacement in MUTATIONS:
        workdir = Path(tempfile.mkdtemp(prefix="mc1-mutation-"))
        try:
            _copy_tree(workdir)
            target = workdir / "src" / "zonghe_model_cache" / filename
            text = target.read_text(encoding="utf-8")
            if anchor not in text:
                results.append({"mutation": label, "status": "ANCHOR_MISSING"})
                print(f"  ANCHOR MISSING: {label}")
                continue
            target.write_text(text.replace(anchor, replacement, 1), encoding="utf-8")
            code, summary = _run_suite(workdir)
            detected = code != 0
            results.append(
                {
                    "mutation": label,
                    "file": filename,
                    "detected": detected,
                    "summary": summary,
                }
            )
            print(f"  {'DETECTED  ' if detected else '*** MISSED ***'} {label}")
            print(f"      {summary}")
        finally:
            shutil.rmtree(workdir, ignore_errors=True)

    detected_count = sum(1 for r in results if r.get("detected"))
    report = {
        "artifact": "MC1-MUTATION-TESTING",
        "phase": "MC1",
        "purpose": (
            "Proves the MC1 test suite discriminates: each planted defect must turn the suite RED."
            "A suite that passes on broken source would prove nothing about the correct source."
        ),
        "mutations_total": len(results),
        "mutations_detected": detected_count,
        "mutations_missed": len(results) - detected_count,
        "real_source_tree_modified": False,
        "results": results,
    }
    out = REPO_ROOT / "outputs" / "MC1-MUTATION-TESTING.json"
    out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print()
    print(f"wrote {out}")
    print(f"  detected: {detected_count}/{len(results)}")
    return 0 if detected_count == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
