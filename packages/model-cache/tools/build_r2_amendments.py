"""Build the MC0-F-R2 amendment record.

Lists exactly which frozen artifacts the R2 workspace-namespace repair changed, with before/after
hashes and a one-line justification each. This file is what narrows negative control N27: a drift is
authorized only if it appears here.

Scope discipline is the point. R2 was authorized to amend ONLY artifacts that encode workspace
namespace semantics; the other 38 frozen artifacts must stay byte-identical.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]

#: hashes captured BEFORE the R2 repair, from the MC1 entry manifest.
BEFORE = {
    "contracts/CACHE-KEY-MATERIAL-v1.json": (
        "51be95c616f0a41b31cbd4550aba3a254ef05f6f4a15dcb518b934198fa168c1"
    ),
    "contracts/CANONICAL-MODEL-REQUEST-v1.json": (
        "a5d818797ea1c4040c67a62e2b0d7c8acfb334a26ca2cac96653ecebc7d9706b"
    ),
    "contracts/WORKSPACE-NAMESPACE-v1.md": (
        "4401d89a7fa0332ba82967784b5a0ea2783f09d47c970d99db9db82c60faa4ce"
    ),
    "docs/MC0-MODEL-CACHE-CONTRACT.md": (
        "eb3805b969f0632d93dbd9c41bb604e3f1dd1360f10c58c821ac6a7f5ad0de48"
    ),
}

JUSTIFICATION = {
    "contracts/WORKSPACE-NAMESPACE-v1.md": (
        "PRIMARY. Carries the frozen R2 algorithm. Replaced the R1 steps (Path.resolve + UTF-8 NFC) "
        "with lexical absolutization, no target resolution, and no Unicode normalization. Adds the "
        "measured primitive table, the frozen same-path/distinct-path lists, the cross-workspace "
        "invariant, and the epoch-1 decision. The rejected R1 text is preserved verbatim in "
        "outputs/MC0-F-R2-HISTORY.md."
    ),
    "docs/MC0-MODEL-CACHE-CONTRACT.md": (
        "Section 5 only. Restates the namespace ruling as LEXICAL_ABSOLUTE_PATH_IDENTITY, records "
        "the R1 rejection and its reason, and freezes the consequences (NFC/NFD, non-drive case, "
        "link vs target all yield different namespaces). No other section touched."
    ),
    "contracts/CANONICAL-MODEL-REQUEST-v1.json": (
        "workspace_namespace property DESCRIPTION only. The JSON Schema pattern "
        "(^ws-[0-9a-f]{32}$), required list, and every other constraint are byte-identical."
    ),
    "contracts/CACHE-KEY-MATERIAL-v1.json": (
        "Namespace DESCRIPTION and one disposition-table NOTE only. The pattern, the required field "
        "list, the five key fields, and the digest-domain block are byte-identical."
    ),
}

#: Artifacts that were DELIBERATELY NOT amended, with the reason, so the boundary is explicit.
NOT_AMENDED = {
    "contracts/DURABLE-CACHE-ENTRY-v1.json": (
        "Its workspace_namespace node is a bare {type, pattern} with no algorithm prose, so it "
        "encoded no namespace semantics and needed no edit. Verified byte-identical."
    ),
    "contracts/MC0-CONTRACT-EPOCH-v1.md": (
        "The epoch decision (remains 1) is recorded in the namespace contract and the R2 history; "
        "the epoch boundary list itself is unchanged by R2."
    ),
    "contracts/CANONICAL-MODEL-RESPONSE-v1.json": "no namespace semantics",
    "contracts/CACHEABILITY-MATRIX-v1.json": "no namespace semantics",
    "contracts/PROVIDER-DISPOSITION-v1.json": "no namespace semantics",
    "contracts/REPLAY-PROJECTION-v1.md": "no namespace semantics",
    "contracts/STREAMING-NORMALIZATION-v1.md": "no namespace semantics",
    "contracts/USAGE-NORMALIZATION-v1.md": "no namespace semantics",
}


def sha256_of(relative: str) -> str:
    return hashlib.sha256((REPO_ROOT / relative).read_bytes()).hexdigest()


def main() -> int:
    manifest = json.loads(
        (REPO_ROOT / "outputs" / "MC1-FROZEN-INPUT-MANIFEST.json").read_text(encoding="utf-8")
    )
    baseline = {a["path"]: a["sha256"] for a in manifest["artifacts"]}

    amendments = []
    for relative, before in BEFORE.items():
        after = sha256_of(relative)
        amendments.append(
            {
                "path": relative,
                "sha256_before_r2": before,
                "sha256_after_r2": after,
                "changed": before != after,
                "justification": JUSTIFICATION[relative],
            }
        )

    # Anything that drifted without being in BEFORE is unauthorized drift.
    unauthorized = sorted(
        path
        for path in baseline
        if sha256_of(path) != baseline[path] and path not in BEFORE
    )

    report = {
        "artifact": "MC0-F-R2-AMENDMENTS",
        "phase": "MC0-F-R2",
        "purpose": (
            "The complete, closed list of frozen artifacts the R2 workspace-namespace repair amended.",
            "Negative control N27 authorizes drift ONLY for paths listed here."
        ),
        "owner_authorization": (
            "MC0-F-R2 + MC1-R1: amend only files that encode workspace namespace semantics; do NOT "
            "alter namespace width, field name, key field count, digest recipe, provider/model, "
            "stream, message, tool, usage, or authority semantics."
        ),
        "amendments": amendments,
        "amendment_count": len(amendments),
        "frozen_artifacts_total": len(baseline),
        "frozen_artifacts_unchanged": len(baseline) - sum(1 for a in amendments if a["changed"]),
        "unauthorized_drift": unauthorized,
        "unauthorized_drift_count": len(unauthorized),
        "deliberately_not_amended": NOT_AMENDED,
    }

    out = REPO_ROOT / "outputs" / "MC0-F-R2-AMENDMENTS.json"
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    print(f"wrote {out}")
    print(f"  amendments: {len(amendments)}")
    for amendment in amendments:
        mark = "CHANGED" if amendment["changed"] else "NOT CHANGED"
        print(f"    {mark:12s} {amendment['path']}")
    print(f"  frozen unchanged: {report['frozen_artifacts_unchanged']}/{len(baseline)}")
    print(f"  unauthorized drift: {len(unauthorized)} {unauthorized}")
    return 0 if not unauthorized else 1


if __name__ == "__main__":
    raise SystemExit(main())
