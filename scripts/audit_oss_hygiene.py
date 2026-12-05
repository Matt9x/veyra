"""Automated open-source hygiene, license-hold, boundary, and link auditor for Veyra."""

from __future__ import annotations

import ast
import json
import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path

EXPECTED_ABI_V05_DIGEST = (
    "b047d21f147ac00132e2b8b42a97b5d236ca95c45649626d6063aa6fb6f42756"
)

# Construct machine/host identifiers indirectly so this file never false-positives on itself.
FORBIDDEN_MACHINE_TOKENS: tuple[str, ...] = (
    "34" + "721",
    "Codex" + "Workspace",
    "LAPTOP-" + "49LBQMVB",
    "archive" + "-user",
)

PUBLIC_USER_PATH_PREFIXES: tuple[str, ...] = (
    "README",
    "CONTRIBUTING.md",
    "SECURITY.md",
    "THIRD-PARTY-NOTICES.md",
    "LICENSE-PROPOSAL.md",
    "CHANGELOG.md",
    "CITATION.cff",
    "docs/",
    "research/",
    "experiments/",
    "examples/",
    "src/",
    "tests/",
    "scripts/",
    ".github/",
)

USER_PATH_ALLOWLIST: frozenset[str] = frozenset(
    {
        "packages/core/src/veritas/command_parser.py",
        "packages/core/src/veritas/publication_hygiene.py",
        "packages/core/tests/test_adr0040_p4b_acceptance.py",
        "packages/core/tests/test_command_parser.py",
        "packages/model-cache/tests/historical/test_cp1_checkpoint.py",
        "packages/model-cache/tests/test_negative_controls.py",
        "packages/model-cache/tests/test_path_hygiene.py",
        "packages/model-cache/tools/build_cp1_manifest.py",
        "packages/retrieval-policy/tests/test_structural.py",
    }
)

PRIVATE_KEY_FIXTURE_ALLOWLIST: frozenset[str] = frozenset(
    {
        "packages/runtime/tests/contract/test_g04_rewind_scope.py",
        "packages/runtime/tests/contract/test_gap_g11_terminal.py",
        "packages/toolbridge/tests/test_m4_probes.py",
    }
)

ALLOWED_EMAIL_DOMAINS: frozenset[str] = frozenset(
    {
        "users.noreply.github.com",
        "example.com",
        "example.org",
    }
)

TEXT_SUFFIXES: frozenset[str] = frozenset(
    {".py", ".md", ".json", ".jsonl", ".toml", ".txt", ".yml", ".yaml", ".cff"}
)

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
USER_HOME_RE = re.compile(r"(?:C:[\\/]+Users[\\/]|/Us" r"ers/|/ho" r"me/)", re.IGNORECASE)
SECRET_RES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("openai_key", re.compile(r"\bsk-[A-Za-z0-9]{20,}\b")),
    ("github_pat", re.compile(r"\bghp_[A-Za-z0-9]{20,}\b")),
    ("aws_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
)
MD_LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^)]+)\)")


def repo_root() -> Path:
    return Path(__file__).resolve().parents[1]


def list_candidate_files(root: Path) -> list[Path]:
    """Return tracked files plus non-ignored working-tree files."""
    tracked = set(
        subprocess.check_output(
            ["git", "-C", str(root), "ls-files"],
            text=True,
            encoding="utf-8",
        ).splitlines()
    )
    untracked = set(
        subprocess.check_output(
            ["git", "-C", str(root), "ls-files", "--others", "--exclude-standard"],
            text=True,
            encoding="utf-8",
        ).splitlines()
    )
    rels = sorted(r for r in (tracked | untracked) if r)
    return [root / rel for rel in rels if (root / rel).is_file()]


def _check_license_hold(root: Path, failures: list[str]) -> None:
    for p in root.iterdir():
        if p.is_file() and (p.name == "LICENSE" or p.name.startswith("LICENSE.")):
            failures.append(f"Root LICENSE hold violated by file: {p.name}")
    pyproject = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    if "license" in pyproject.get("project", {}):
        failures.append("Root pyproject.toml must not declare project.license during LICENSE hold")


def _check_abi_digest(root: Path, failures: list[str]) -> None:
    env = os.environ.copy()
    env["PYTHONPATH"] = str((root / "packages" / "core" / "src").resolve())
    env["PYTHONUTF8"] = "1"
    proc = subprocess.run(
        [sys.executable, "-B", "-m", "veritas.zr_abi_v05", "--export-schema"],
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    if proc.returncode != 0:
        failures.append(f"Core zr_abi_v05 --export-schema failed: {proc.stderr.strip()}")
    else:
        exported = json.loads(proc.stdout)
        if exported.get("schema_digest") != EXPECTED_ABI_V05_DIGEST:
            failures.append(
                f"Core zr_abi_v05 SCHEMA_DIGEST mismatch: {exported.get('schema_digest')}"
            )
    rt_abi = (
        root / "packages/runtime/src/zonghe_runtime/runtime/real_core_client_v05.py"
    ).read_text(encoding="utf-8")
    if EXPECTED_ABI_V05_DIGEST not in rt_abi:
        failures.append("Runtime real_core_client_v05.py missing expected SCHEMA_DIGEST")


def _check_ui_imports(files: list[Path], root: Path, failures: list[str]) -> None:
    banned = {"PySide6", "textual"}
    for path in files:
        rel = path.relative_to(root).as_posix()
        if not (
            path.suffix == ".py"
            and (rel.startswith("src/") or "/src/" in rel)
        ):
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=rel)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    if top in banned:
                        failures.append(f"Disallowed UI import {top} in {rel}")
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".")[0]
                if top in banned:
                    failures.append(f"Disallowed UI import {top} in {rel}")


def _check_markdown_links(files: list[Path], root: Path, failures: list[str]) -> None:
    for path in files:
        if path.suffix.lower() != ".md":
            continue
        rel = path.relative_to(root).as_posix()
        text = path.read_text(encoding="utf-8", errors="ignore")
        in_fence = False
        for lineno, line in enumerate(text.splitlines(), 1):
            stripped = line.lstrip()
            if stripped.startswith("```") or stripped.startswith("~~~"):
                in_fence = not in_fence
                continue
            if in_fence:
                continue
            # Ignore inline code spans when scanning for Markdown links
            scrubbed = re.sub(r"`[^`]*`", "", line)
            for match in MD_LINK_RE.finditer(scrubbed):
                raw_target = match.group(1).strip()
                target = raw_target.split("#", 1)[0].split(" ", 1)[0]
                if (
                    not target
                    or "://" in target
                    or target.startswith("mailto:")
                    or target.startswith("#")
                ):
                    continue
                resolved = (path.parent / target).resolve()
                if not resolved.exists():
                    failures.append(f"Broken relative Markdown link in {rel}:{lineno} -> {raw_target}")


def _check_content_and_withheld(files: list[Path], root: Path, failures: list[str]) -> None:
    g01_files = [
        f for f in files
        if f.relative_to(root).as_posix().startswith("packages/benchmark/benchmarks/g01-g22-protocol-v1/")
    ]
    if len(g01_files) > 6:
        failures.append(f"Unexpected withheld g01-g22 benchmark payload files ({len(g01_files)} > 6)")

    for path in files:
        rel = path.relative_to(root).as_posix()
        if path.name == ".env" or path.name.startswith(".env."):
            failures.append(f"Forbidden env file tracked/present: {rel}")
            continue
        if "runtime-phase2a" in rel and (rel.endswith(".json") or rel.endswith(".jsonl")):
            failures.append(f"Withheld runtime-phase2a payload file present: {rel}")
        if path.suffix.lower() not in TEXT_SUFFIXES:
            continue

        text = path.read_text(encoding="utf-8", errors="ignore")
        for tok in FORBIDDEN_MACHINE_TOKENS:
            if tok in text:
                failures.append(f"Forbidden local identifier '{tok}' in {rel}")

        is_public = rel.startswith(PUBLIC_USER_PATH_PREFIXES) or path.suffix.lower() == ".json"
        if (is_public or rel not in USER_PATH_ALLOWLIST) and USER_HOME_RE.search(text):
            failures.append(f"Local user home path pattern in {rel}")

        for email_match in EMAIL_RE.finditer(text):
            domain = email_match.group(1).lower()
            if domain not in ALLOWED_EMAIL_DOMAINS and not domain.endswith(".invalid"):
                failures.append(f"Disallowed email '{email_match.group(0)}' in {rel}")

        for label, pat in SECRET_RES:
            for m in pat.finditer(text):
                matched = m.group(0)
                if "ARCHIVEFIXTURE" in matched or "ARCHIVEFIXTU" in matched:
                    continue
                if label == "private_key" and rel in PRIVATE_KEY_FIXTURE_ALLOWLIST:
                    continue
                failures.append(f"Potential secret ({label}) matched in {rel}")


def main() -> int:
    root = repo_root()
    failures: list[str] = []
    files = list_candidate_files(root)

    _check_license_hold(root, failures)
    _check_abi_digest(root, failures)
    _check_ui_imports(files, root, failures)
    _check_markdown_links(files, root, failures)
    _check_content_and_withheld(files, root, failures)

    if failures:
        print(f"AUDIT FAILED ({len(failures)} issue(s)):", file=sys.stderr)
        for item in failures:
            print(f"  - {item}", file=sys.stderr)
        return 1

    print(
        f"AUDIT PASS: checked {len(files)} file(s); license hold, ABI pin, "
        "UI exclusion, hygiene, and Markdown links all verified."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
