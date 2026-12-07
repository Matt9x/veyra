"""Automated open-source hygiene, license, boundary, and link auditor for Veyra."""

from __future__ import annotations

import ast
import hashlib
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

# Reviewed synthetic fixtures from the original Veyra migration. The fingerprint
# covers the exact matched token or full key-shaped block in that source file.
SECRET_FIXTURE_FINGERPRINTS: dict[tuple[str, str], str] = {
    ("packages/core/tests/test_session_intel.py", "openai_key"):
        "5e3df8bae5621523b6a8f66e39659ff1ae32e330079d9044470264de4b7d7390",
    ("packages/runtime/tests/contract/test_di0_backend.py", "openai_key"):
        "393b1ef79bfd99491ed2dcc7d77b27d7f0ccfed8628e6bdf42e8b294788767d0",
    ("packages/runtime/tests/contract/test_g04_rewind_scope.py", "private_key"):
        "b6d407ad573401289b7cf197de0b7a36b8260e2aa499eae3105ef61cf4d6dd34",
    ("packages/runtime/tests/contract/test_gap_g11_terminal.py", "private_key"):
        "60e8305ca27df9b4a1cac1d097f964f9578b9b5c3517d3362e8406b92199b586",
    ("packages/runtime/tests/contract/test_r7_provider_adapter.py", "openai_key"):
        "13d89cdc0790b64e494f5d0ebada0b6614d7f96b76e13fa80094ac9651a69600",
    ("packages/runtime/tests/contract/test_upg0_provider_terminal.py", "openai_key"):
        "c930fea0064b6cad3481c224c8fdb4c6f576d9be96b11c7660cac36f92b3f8b4",
    ("packages/toolbridge/tests/test_m4_mcp_discovery.py", "aws_key"):
        "2a96d7fb4fd9641c4b7f861d02e64212d1320f82e1ba5d8547d3119cdf8d6a98",
    ("packages/toolbridge/tests/test_m4_mcp_discovery.py", "openai_key"):
        "5f5458780acb5d6caa14555bff0541140046a4b5e5d35b9157984395b7411fd7",
    ("packages/toolbridge/tests/test_m4_probes.py", "aws_key"):
        "2a96d7fb4fd9641c4b7f861d02e64212d1320f82e1ba5d8547d3119cdf8d6a98",
    ("packages/toolbridge/tests/test_m4_probes.py", "github_pat"):
        "8419064eef8432cc723f5eecd4d91464c37f1580f0a5c400fba0fc0126a796d6",
    ("packages/toolbridge/tests/test_m4_probes.py", "openai_key"):
        "5f5458780acb5d6caa14555bff0541140046a4b5e5d35b9157984395b7411fd7",
    ("packages/toolbridge/tests/test_m4_probes.py", "private_key"):
        "4c6b8bee31e34b6dfc05c40155f6fc5c8918d51ac6b34866576da9cce12a9553",
}

# Exact approved license texts, read with universal newlines.
APACHE_LICENSE = "283ea6cc2997a1a70da0049e09adf9317bb60ca1b51279b65196b83a69e1996b"
VERITAS_MIT_LICENSE = "3a52139e5d90d8f94635eea928e63bc5ffc2c70c8217526e050653ab31f10bac"
MEMORY_GRAPH_MIT_LICENSE = "76ff9e7c18896552d452249ea374bf97e42b81047311ab3416ed881ac890f4d5"
APACHE_LICENSE_FILES = {"LICENSE": APACHE_LICENSE, "NOTICE": None}
PACKAGE_LICENSES: dict[str, tuple[str, dict[str, str | None]]] = {
    ".": ("Apache-2.0", APACHE_LICENSE_FILES),
    "packages/benchmark": ("Apache-2.0", APACHE_LICENSE_FILES),
    "packages/core": (
        "Apache-2.0 AND MIT",
        {"LICENSE": APACHE_LICENSE, "LICENSE.veritas-mit": VERITAS_MIT_LICENSE, "NOTICE": None},
    ),
    "packages/memory-graph": ("MIT", {"LICENSE": MEMORY_GRAPH_MIT_LICENSE}),
    "packages/model-cache": ("Apache-2.0", APACHE_LICENSE_FILES),
    "packages/retrieval-policy": ("Apache-2.0", APACHE_LICENSE_FILES),
    "packages/runtime": ("Apache-2.0", APACHE_LICENSE_FILES),
    "packages/skillforge": ("Apache-2.0", APACHE_LICENSE_FILES),
    "packages/toolbridge": ("Apache-2.0", APACHE_LICENSE_FILES),
}
LICENSE_TEXT_FILENAMES = frozenset({"LICENSE", "LICENSE.veritas-mit", "NOTICE"})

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


def _check_licenses(root: Path, failures: list[str]) -> None:
    root_license_files = set(APACHE_LICENSE_FILES) | {"THIRD-PARTY-NOTICES.md"}
    for path in root.iterdir():
        if path.name not in root_license_files and path.name.upper().startswith(
            ("LICENSE", "NOTICE", "THIRD-PARTY-NOTICES")
        ):
            failures.append(f"Unexpected root license or notice file: {path.name}")
    if not (root / "THIRD-PARTY-NOTICES.md").is_file():
        failures.append("Missing root THIRD-PARTY-NOTICES.md")
    if not (root / "docs/provenance/HISTORICAL-LICENSE-DECISION.md").is_file():
        failures.append("Missing archived license decision in docs/provenance/")

    for package, (expected_spdx, expected_files) in PACKAGE_LICENSES.items():
        package_dir = root / package
        metadata = package_dir / "pyproject.toml"
        try:
            project = tomllib.loads(metadata.read_text(encoding="utf-8")).get("project", {})
        except (OSError, UnicodeError, tomllib.TOMLDecodeError):
            failures.append(f"Missing or invalid package metadata in {package}")
            continue
        if (
            not isinstance(project, dict)
            or project.get("license") != expected_spdx
            or project.get("license-files") != list(expected_files)
        ):
            failures.append(f"Release license metadata mismatch in {package}")

        for filename, expected_digest in expected_files.items():
            path = package_dir / filename
            if path.is_symlink() or not path.is_file():
                failures.append(f"Missing regular license file in {package}: {filename}")
                continue
            try:
                license_text = path.read_text(encoding="utf-8").strip()
            except (OSError, UnicodeError):
                failures.append(f"Unreadable license file in {package}: {filename}")
                continue
            if not license_text or (
                expected_digest is not None
                and hashlib.sha256(license_text.encode("utf-8")).hexdigest() != expected_digest
            ):
                failures.append(f"Release license text mismatch in {package}: {filename}")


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
        failures.append(f"Core zr_abi_v05 --export-schema failed with exit code {proc.returncode}")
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
                    failures.append(f"Broken relative Markdown link in {rel}:{lineno}")


def _is_reviewed_secret_fixture(
    rel: str, label: str, pattern: re.Pattern[str], text: str, match: re.Match[str]
) -> bool:
    expected = SECRET_FIXTURE_FINGERPRINTS.get((rel, label))
    if expected is None:
        return False

    fixture = match.group()
    if label == "private_key":
        closing = fixture.replace("BEGIN", "END")
        next_header = pattern.search(text, match.end())
        limit = next_header.start() if next_header else len(text)
        end = text.find(closing, match.end(), limit)
        if end == -1:
            return False
        fixture = text[match.start() : end + len(closing)]
    return hashlib.sha256(fixture.encode("utf-8")).hexdigest() == expected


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
        if path.suffix.lower() not in TEXT_SUFFIXES and path.name not in LICENSE_TEXT_FILENAMES:
            continue

        text = path.read_text(encoding="utf-8", errors="ignore")
        for tok in FORBIDDEN_MACHINE_TOKENS:
            if tok in text:
                failures.append(f"Forbidden local identifier in {rel}")

        is_public = rel.startswith(PUBLIC_USER_PATH_PREFIXES) or path.suffix.lower() == ".json"
        if (is_public or rel not in USER_PATH_ALLOWLIST) and USER_HOME_RE.search(text):
            failures.append(f"Local user home path pattern in {rel}")

        for email_match in EMAIL_RE.finditer(text):
            domain = email_match.group(1).lower()
            if domain not in ALLOWED_EMAIL_DOMAINS and not domain.endswith(".invalid"):
                failures.append(f"Disallowed email in {rel}")

        for label, pat in SECRET_RES:
            for match in pat.finditer(text):
                if not _is_reviewed_secret_fixture(rel, label, pat, text, match):
                    failures.append(f"Potential secret ({label}) matched in {rel}")


def main() -> int:
    root = repo_root()
    failures: list[str] = []
    files = list_candidate_files(root)

    _check_licenses(root, failures)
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
        f"AUDIT PASS: checked {len(files)} file(s); release licenses, ABI pin, "
        "UI exclusion, hygiene, and Markdown links all verified."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
