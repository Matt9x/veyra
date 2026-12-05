"""MC4 structural fences -- telemetry reads outcomes; it does not decide them."""

from __future__ import annotations

import ast
import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
PACKAGE = REPO_ROOT / "src" / "zonghe_model_cache"
TELEMETRY = PACKAGE / "telemetry"
COMPOSITION = PACKAGE / "composition"


def _production_modules():
    for path in sorted(TELEMETRY.rglob("*.py")):
        if "__pycache__" not in path.parts:
            yield path


def _code_only(text: str) -> str:
    """Strip docstrings and comments so prose cannot satisfy or trip a fence."""
    text = re.sub(r'"""[\s\S]*?"""', "", text)
    text = re.sub(r"#[^\n]*", "", text)
    return text


def test_mc4_modules_exist() -> None:
    for name in ("events.py", "usage.py", "aggregator.py", "cache_age.py", "safety.py",
                 "pricing.py", "__init__.py"):
        assert (TELEMETRY / name).is_file(), name + " must exist"
    assert (PACKAGE / "composition" / "__init__.py").is_file()


def test_no_runtime_core_or_network_import() -> None:
    forbidden = {
        "zonghe_runtime", "veritas", "zonghe_core", "socket", "http", "urllib", "requests",
        "httpx", "aiohttp", "subprocess", "shutil",
    }
    offenders = {}
    for path in _production_modules():
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            names = []
            if isinstance(node, ast.Import):
                names = [a.name.split(".")[0] for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                names = [node.module.split(".")[0]]
            for name in names:
                if name in forbidden:
                    offenders.setdefault(path.name, []).append(name)
    assert offenders == {}, offenders


def test_telemetry_has_no_persistence_or_lease() -> None:
    banned = re.compile(r"sqlite3|fcntl|flock|redis|multiprocessing|heartbeat|fsync|open\(")
    offenders = {}
    for path in _production_modules():
        code = _code_only(path.read_text(encoding="utf-8"))
        found = banned.findall(code)
        if found:
            offenders[path.name] = sorted(set(found))
    assert offenders == {}, offenders


def test_telemetry_mints_no_authority() -> None:
    banned = re.compile(
        r"EvidenceRecord|authorize|grant_permission|decide_done|CORE_VERDICT|mint_receipt|skip_verification"
    )
    offenders = {}
    for path in _production_modules():
        code = _code_only(path.read_text(encoding="utf-8"))
        found = banned.findall(code)
        if found:
            offenders[path.name] = sorted(set(found))
    assert offenders == {}, offenders


def test_telemetry_cannot_change_cache_or_flight_state() -> None:
    banned = re.compile(r"\.capture\(|\.lookup\(|_retire_if_idle|_registry_lock|\.cancel\(|invalidate")
    offenders = {}
    for path in _production_modules():
        code = _code_only(path.read_text(encoding="utf-8"))
        found = banned.findall(code)
        if found:
            offenders[path.name] = sorted(set(found))
    assert offenders == {}, offenders


def test_telemetry_does_not_import_mc1_identity_or_mc2_store_semantics() -> None:
    """Telemetry consumes outcome VOCABULARY, not the identity/store machinery that decides outcomes."""
    banned_modules = {"request_identity", "store", "store_entry", "store_location", "workspace_namespace"}
    offenders = {}
    for path in _production_modules():
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.ImportFrom) and node.module and node.level > 0:
                tail = (node.module or "").split(".")[-1]
                if tail in banned_modules:
                    offenders.setdefault(path.name, []).append(tail)
    assert offenders == {}, offenders


def test_no_telemetry_field_is_read_by_mc0_mc3_decision_code() -> None:
    """No accepted MC0-MC3 module may import or reference telemetry: no feedback loop is possible."""
    accepted = (
        "canonical_json.py", "contracts.py", "errors.py", "request_identity.py",
        "runtime_bridge.py", "workspace_namespace.py", "store.py", "store_entry.py",
        "store_errors.py", "store_location.py", "flight.py", "flight_identity.py", "flight_errors.py",
    )
    offenders = {}
    for name in accepted:
        # Docstrings and comments are stripped first: the fence must catch a real dependency, not the word
        # "telemetry" appearing in prose that documents its absence.
        code = _code_only((PACKAGE / name).read_text(encoding="utf-8"))
        if "telemetry" in code:
            offenders[name] = "references telemetry in code"
    assert offenders == {}, offenders


def test_composition_harness_is_not_imported_by_accepted_modules() -> None:
    offenders = {}
    for path in sorted(PACKAGE.glob("*.py")):
        code = _code_only(path.read_text(encoding="utf-8"))
        if "composition" in code:
            offenders[path.name] = "references composition harness in code"
    assert offenders == {}, offenders


def test_fence_is_discriminating() -> None:
    """The fence must be able to go RED: a planted violation is detected."""

    def scan(text: str):
        banned = re.compile(r"EvidenceRecord|authorize|sqlite3")
        return banned.findall(_code_only(text))

    clean = "x = 1\n# EvidenceRecord in a comment is ignored\n"
    dirty = "import sqlite3\nx = 1\n"
    assert scan(clean) == [], "prose must not trip the fence"
    assert scan(dirty) == ["sqlite3"], "a real violation must be detected"
