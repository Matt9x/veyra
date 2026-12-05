"""Build the PRE-MC5-OPT1 manifest and rebaseline the MC2 frozen-input manifest.

OPT1 is a SEMANTIC-PRESERVING OPTIMIZATION phase between CP1 and MC5: it makes the accepted
MC0-MC4 stack faster and smaller without changing any identity, storage, coordination or
accounting semantic. The CP1 manifest is NOT rewritten -- it is preserved byte-for-byte as
historical evidence and superseded for MC5 binding by this manifest.

Discipline (mirrors MC1-R1-N3):
  * every path whose content changed since CP1 MUST carry a declared, stated justification;
  * a declared path that did NOT change is a stale declaration and is refused;
  * a changed path without a declaration is undeclared drift and is refused;
  * every changed entry preserves its previous (CP1) hash in-file under `sha256_previous_cp1`,
    so the rebaseline is auditable rather than a silent overwrite.

The MC2 frozen-input manifest is rebaselined IN PLACE under the same discipline (CP1 precedent):
two MC1 identity module entries moved with the OPT1 changes, and their previous hashes are
preserved per entry under `sha256_before_opt1`.
"""

from __future__ import annotations

import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

from build_cp1_manifest import (  # noqa: E402
    REPO,
    RUNTIME,
    find_absolute_path_leaks,
    git,
)
from cp1_hash_modes import TEXT_LF_CANONICAL, content_hash  # noqa: E402

CP1_MANIFEST = REPO / "outputs" / "PRE-MC5-CP1-MANIFEST.json"
OPT1_MANIFEST = REPO / "outputs" / "PRE-MC5-OPT1-MANIFEST.json"
MC2_MANIFEST = REPO / "outputs" / "MC2-FROZEN-INPUT-MANIFEST.json"

#: The DECLARED OPT1 change scope. Every entry changed since CP1 must appear here with a stated
#: justification, and every entry here must actually have changed. Anything else refuses.
OPT1_CHANGE_JUSTIFICATIONS = {
    "src/zonghe_model_cache/__init__.py": (
        "OPT1: removed the unused PHASE / IMPLEMENTED_PHASES module constants; the scope "
        "declarations that tests and documents actually read (MC4_SCOPE, PERSISTENT_TELEMETRY_SINK, "
        "SEMANTIC_CACHE) are retained."
    ),
    "src/zonghe_model_cache/request_identity.py": (
        "OPT1: the frozen Draft 2020-12 request validator is compiled once per process (lru_cache) "
        "instead of once per validation; the frozen schema, the digest recipe and every acceptance "
        "or refusal decision are unchanged."
    ),
    "src/zonghe_model_cache/errors.py": (
        "OPT1: removed the unused RuntimeContractDrift.REVIEW_BANNER duplicate; the banner remains "
        "defined where it is used (request_identity, runtime_bridge)."
    ),
    "src/zonghe_model_cache/store.py": (
        "OPT1: capture derives the MC1 identity once and serializes the durable entry once (the "
        "identity is passed into the builder and the builder-validated entry is not re-validated; "
        "caller-supplied entries still are); lookup hashes the EXACT stored bytes against "
        "entry_digest (previously it re-serialized the decoded document first) and computes the "
        "requested key locator once; the redundant per-connection journal_mode pragma moved to "
        "initialization (WAL is a persistent file property adopted once); dead crash-injection "
        "scaffolding (_InjectedCrash, CRASH_POINTS, default_store_path) removed; the two strict "
        "JSON decoders merged; the store-format version check deduplicated. Every lookup check, "
        "every crash point and every refusal vocabulary member is unchanged."
    ),
    "src/zonghe_model_cache/store_entry.py": (
        "OPT1: the frozen response and durable-entry validators are compiled once per process "
        "(lru_cache over the frozen artifact loader); added entry_digest_of_bytes so the storage "
        "digest can be computed over already-canonical bytes; module-level hashlib import."
    ),
    "src/zonghe_model_cache/flight.py": (
        "OPT1: removed the unused SingleFlightCoordinator.active_keys introspection method; "
        "registry, lock discipline and lifecycle semantics untouched."
    ),
    "src/zonghe_model_cache/flight_identity.py": (
        "OPT1: profile_digest and flight_key_digest are memoized (pure functions of immutable "
        "frozen dataclasses); the unused _USERINFO regex and the never-called "
        "_UnspecifiedPolicy.as_dict removed. The opaque-token secret boundary is untouched."
    ),
    "src/zonghe_model_cache/flight_errors.py": (
        "OPT1: removed the unused FlightOutcome constant class and LIFECYCLE_STATES declaration; "
        "the typed failure vocabulary actually used by flight.py is unchanged."
    ),
    "src/zonghe_model_cache/composition/__init__.py": (
        "OPT1: the harness derives its fixed request identity once and reuses it through lookup, "
        "capture and key-material paths (previously up to three full derivations per composed "
        "call); the unused _started_generation method removed. Emitted events and outcomes are "
        "unchanged."
    ),
    "src/zonghe_model_cache/telemetry/__init__.py": (
        "OPT1: removed the duplicate scope constants from the subpackage; the canonical "
        "declarations (MC4_SCOPE, PERSISTENT_TELEMETRY_SINK, SEMANTIC_CACHE) remain at the package "
        "root where tests and documents read them."
    ),
    "src/zonghe_model_cache/telemetry/usage.py": (
        "OPT1: removed the unused KnownUnknownSum.total_samples property; as_dict output and the "
        "known/unknown accounting rules are unchanged."
    ),
    "outputs/MC2-FROZEN-INPUT-MANIFEST.json": (
        "OPT1: rebaselined in place (CP1 precedent) so its recorded hashes describe the "
        "OPT1-authorized state of the two changed MC1 identity modules; the previous values are "
        "preserved per entry under sha256_before_opt1."
    ),
    "outputs/MC1-MUTATION-TESTING.json": (
        "OPT1 qualification re-run against the optimized stack: 16/16 mutations detected, "
        "unchanged discrimination. The file is the tool's own output artifact."
    ),
    "outputs/MC2-MUTATION-TESTING.json": (
        "OPT1 qualification re-run against the optimized stack: 17/17 mutations detected. The M2b "
        "mutation anchor was updated to the OPT1 code shape (the lookup digest check now reads "
        "entry_digest_of_bytes over the exact stored bytes); the mutation's intent -- a corrupt "
        "digest collapsing into MISS must be detected -- is unchanged."
    ),
    "outputs/MC3-MUTATION-TESTING.json": (
        "OPT1 qualification re-run against the optimized stack: results identical to the accepted "
        "MC3 record (same 8/12 set). The four focused-suite residuals are the pre-existing MC3 "
        "state, not an OPT1 regression; M1/M6 are detected by their focused companions M1'/M6' in "
        "MC3-R1-MUTATION-TESTING.json, and M12's anchor was already missing before OPT1."
    ),
}

#: Evidence artifacts added by OPT1 itself (additive; they pin the CP1 artifacts as history).
OPT1_EVIDENCE_ADDITIONS = {
    "outputs/PRE-MC5-CP1-MANIFEST.json": "PRE-MC5-CP1",
    "outputs/PRE-MC5-CP1-REPORT.md": "PRE-MC5-CP1",
}


def build_opt1_manifest() -> dict:
    cp1 = json.loads(CP1_MANIFEST.read_text(encoding="utf-8"))

    changed: list[dict] = []
    unchanged = 0
    for section in ("semantic_frozen_baseline", "qualification_evidence_baseline"):
        for entry in cp1[section]:
            current = content_hash((REPO / entry["path"]).read_bytes(), entry["hash_mode"])
            if current == entry["sha256"]:
                unchanged += 1
                continue
            justification = OPT1_CHANGE_JUSTIFICATIONS.get(entry["path"])
            if justification is None:
                raise SystemExit(
                    "REFUSED: path changed since CP1 without a declared OPT1 justification: "
                    + entry["path"]
                )
            moved = dict(entry)
            moved["sha256_previous_cp1"] = entry["sha256"]
            moved["sha256"] = current
            moved["opt1_justification"] = justification
            changed.append(moved)

    declared_paths = set(OPT1_CHANGE_JUSTIFICATIONS)
    changed_paths = {e["path"] for e in changed}
    if changed_paths != declared_paths:
        stale = sorted(declared_paths - changed_paths)
        raise SystemExit(
            "REFUSED: declared OPT1 paths that did NOT change (stale declarations): " + repr(stale)
        )

    semantic = []
    evidence = []
    previous_by_section = {"semantic_frozen_baseline": semantic, "qualification_evidence_baseline": evidence}
    for section, target in previous_by_section.items():
        for entry in cp1[section]:
            if entry["path"] in changed_paths:
                target.append(next(e for e in changed if e["path"] == entry["path"]))
            else:
                target.append(dict(entry))

    # Additive evidence: the CP1 artifacts are listed so OPT1 can prove it preserved them.
    existing_evidence = {e["path"] for e in evidence}
    for path, owner in sorted(OPT1_EVIDENCE_ADDITIONS.items()):
        if path in existing_evidence:
            continue
        data = (REPO / path).read_bytes()
        evidence.append(
            {
                "path": path,
                "hash_mode": TEXT_LF_CANONICAL,
                "hash_mode_justification": (
                    "committed repository text governed by .gitattributes (* text=auto eol=lf); "
                    "newline representation is a checkout artifact, not content"
                ),
                "evidence_owner_phase": owner,
                "sha256": content_hash(data, TEXT_LF_CANONICAL),
            }
        )

    semantic_paths_set = {e["path"] for e in semantic}
    cp1_semantic_paths_set = {e["path"] for e in cp1["semantic_frozen_baseline"]}
    report = {
        "artifact": "PRE-MC5-OPT1-MANIFEST",
        "checkpoint_phase": "PRE-MC5-OPT1",
        "change_class": "SEMANTIC_PRESERVING_OPTIMIZATION",
        "supersedes": "outputs/PRE-MC5-CP1-MANIFEST.json",
        "supersedes_note": (
            "The CP1 manifest is preserved byte-for-byte as historical evidence and remains pinned "
            "by cp1_manifest_sha256. OPT1 supersedes it for MC5 binding: only the declared, "
            "justified paths moved, and every moved entry carries its previous CP1 hash in-file."
        ),
        "pre_commit_head": git(REPO, "rev-parse", "HEAD"),
        "runtime_head": git(RUNTIME, "rev-parse", "HEAD"),
        "runtime_tracked_clean": git(RUNTIME, "status", "--porcelain") == "",
        "runtime_staged_empty": git(RUNTIME, "diff", "--cached", "--name-only") == "",
        "cp1_manifest_sha256": content_hash(CP1_MANIFEST.read_bytes(), TEXT_LF_CANONICAL),
        "changed_paths": sorted(changed_paths),
        "semantic_baseline_delta": {
            "added": sorted(semantic_paths_set - cp1_semantic_paths_set),
            "removed": sorted(cp1_semantic_paths_set - semantic_paths_set),
            "changed": sorted(p for p in changed_paths if p in semantic_paths_set),
        },
        "hash_modes": cp1["hash_modes"],
        "semantic_frozen_baseline": semantic,
        "qualification_evidence_baseline": evidence,
        "counts": {
            "semantic_frozen_baseline": len(semantic),
            "qualification_evidence_baseline": len(evidence),
            "changed_since_cp1": len(changed),
            "unchanged_since_cp1": unchanged,
        },
        "missing_paths": [e["path"] for e in semantic + evidence if not (REPO / e["path"]).exists()],
    }
    return report


def rebaseline_mc2_manifest() -> list[str]:
    """Rebaseline MC2 manifest entries whose content moved with OPT1 (previous values preserved)."""
    document = json.loads(MC2_MANIFEST.read_text(encoding="utf-8"))
    rebaselined: list[str] = []
    for entry in document["artifacts"]:
        path = REPO / entry["path"]
        current = content_hash(path.read_bytes(), TEXT_LF_CANONICAL)
        if current == entry["sha256"]:
            continue
        justification = OPT1_CHANGE_JUSTIFICATIONS.get(entry["path"])
        if justification is None:
            raise SystemExit(
                "REFUSED: MC2 manifest entry drifted without a declared OPT1 justification: "
                + entry["path"]
            )
        entry["sha256_before_opt1"] = entry["sha256"]
        entry["sha256"] = current
        entry["opt1_justification"] = justification
        rebaselined.append(entry["path"])

    if rebaselined:
        note = document.get("hash_mode_note", "")
        addition = (
            " OPT1: entries whose content moved with the authorized semantic-preserving optimization "
            "are rebaselined here; each previous value is preserved in-file under "
            "sha256_before_opt1, so the CP1-era state remains auditable."
        )
        if "OPT1:" not in note:
            document["hash_mode_note"] = note + addition
    MC2_MANIFEST.write_text(json.dumps(document, indent=2), encoding="utf-8")
    return rebaselined


def main() -> int:
    rebaselined = rebaseline_mc2_manifest()
    report = build_opt1_manifest()

    leaks = find_absolute_path_leaks(report)
    report["absolute_path_leaks"] = leaks
    if leaks or report["missing_paths"]:
        print("REFUSING TO WRITE", file=sys.stderr)
        print(json.dumps({"leaks": leaks[:5], "missing": report["missing_paths"][:5]}, indent=2), file=sys.stderr)
        return 1

    OPT1_MANIFEST.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print("rebaselined MC2 entries  :", rebaselined)
    print("semantic_frozen_baseline :", report["counts"]["semantic_frozen_baseline"])
    print("qualification_evidence   :", report["counts"]["qualification_evidence_baseline"])
    print("changed since CP1        :", report["counts"]["changed_since_cp1"])
    print("unchanged since CP1      :", report["counts"]["unchanged_since_cp1"])
    print("ABSOLUTE_PATHS           :", len(leaks))
    print("cp1_manifest_sha256      :", report["cp1_manifest_sha256"])
    print("wrote", OPT1_MANIFEST)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
