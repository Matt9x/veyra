"""TB-M4 bounded probe tests (P01–P19 + structural authority/boundary locks).

Every test here exercises the private bounded metadata-probe capability. Nothing
in this file grants, implies, or tests a user-task execution surface.
"""

import ast
import os
import sys
import tempfile
import threading
import time
from pathlib import Path

import pytest
from pydantic import ValidationError

import toolbridge
from toolbridge.domain.models import AvailabilityReason, AvailabilityStatus
from toolbridge.probes import (
    BUILTIN_PROBE_IDS,
    BUILTIN_VERSION_PROBE_ARGV,
    DEFAULT_ENV_NAME_ALLOWLIST,
    DEFAULT_PROBE_TIMEOUT_SECONDS,
    MAX_PROBE_TIMEOUT_SECONDS,
    PROBE_OUTPUT_CAP_BYTES,
    ProbeSpec,
    SanitizedCapture,
    SecretGuardReason,
    build_child_env,
    builtin_probe_spec,
    detect_secret_classes,
    is_known_probe_id,
    mcp_probe_spec,
    redact_text,
    run_probe,
)
from toolbridge.probes._process import sanitize_capture
from toolbridge.probes.runner import _execute_bounded

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = PROJECT_ROOT / "src" / "toolbridge"

#: M4 owns exactly these subtrees. M5 owns `snapshot/` and `cli.py` and must
#: never be declared impossible from here.
M4_SOURCE_ROOTS = (SRC_ROOT / "probes", SRC_ROOT / "sources")

PYTHON = sys.executable


def _spec(code: str, *, timeout: float | None = None) -> ProbeSpec:
    """A bounded probe spec running a controlled local Python child.

    This uses the PRIVATE bounded-process seam on purpose. The public
    ``run_probe`` deliberately refuses arbitrary argv (see P04), so tests must
    not weaken that contract in order to run a controlled child.
    """

    kwargs = {} if timeout is None else {"timeout_seconds": timeout}
    return ProbeSpec(probe_id="mcp/handshake", argv=(PYTHON, "-c", code), **kwargs)


def _run(code: str, *, timeout: float | None = None):
    return _execute_bounded(_spec(code, timeout=timeout))


def _non_docstring_literals(tree: ast.AST):
    """Yield executable string literals, excluding docstrings.

    Documentation is allowed to *name* what must never be implemented; only
    executable string constants can actually construct a shell or a forbidden
    protocol call.
    """

    docstring_ids = set()
    for node in ast.walk(tree):
        if isinstance(
            node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
        ):
            body = getattr(node, "body", [])
            if (
                body
                and isinstance(body[0], ast.Expr)
                and isinstance(body[0].value, ast.Constant)
                and isinstance(body[0].value.value, str)
            ):
                docstring_ids.add(id(body[0].value))
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Constant)
            and isinstance(node.value, str)
            and id(node) not in docstring_ids
        ):
            yield node.value


# --- P01 / P02 / P03 built-in argv ----------------------------------------


def test_p01_version_git_argv_is_exact():
    assert builtin_probe_spec("version/git").argv == ("git", "--version")


def test_p02_version_python_argv_is_exact():
    assert builtin_probe_spec("version/python").argv == ("python", "--version")


def test_p03_version_node_argv_is_exact():
    assert builtin_probe_spec("version/node").argv == ("node", "--version")


def test_probe_allowlist_is_closed():
    assert BUILTIN_PROBE_IDS == (
        "version/git",
        "version/python",
        "version/node",
        "mcp/handshake",
    )
    assert set(BUILTIN_VERSION_PROBE_ARGV) == {
        "version/git",
        "version/python",
        "version/node",
    }
    for probe_id in BUILTIN_PROBE_IDS:
        assert is_known_probe_id(probe_id)
    assert not is_known_probe_id("version/rust")
    assert not is_known_probe_id("version/git ")


# --- P04 unknown probe id -------------------------------------------------


def test_p04_unknown_probe_id_is_config_invalid():
    from toolbridge.domain.errors import DomainError, ErrorCode

    for probe_id in ("version/rust", "version/git ", "VERSION/GIT", "", "git"):
        with pytest.raises(DomainError) as exc_info:
            builtin_probe_spec(probe_id)
        assert exc_info.value.code is ErrorCode.CONFIG_INVALID

    # mcp/handshake needs operator argv and is not constructible as a builtin.
    with pytest.raises(DomainError) as exc_info:
        builtin_probe_spec("mcp/handshake")
    assert exc_info.value.code is ErrorCode.CONFIG_INVALID

    with pytest.raises(ValidationError):
        ProbeSpec(probe_id="version/rust", argv=("rustc", "--version"))


# --- P04b version probe argv is inseparable from probe_id ------------------


@pytest.mark.parametrize(
    "probe_id",
    ["version/git", "version/python", "version/node"],
)
def test_p04b_version_probe_argv_cannot_be_bypassed(probe_id):
    """A version probe id must not smuggle an arbitrary program."""

    with pytest.raises(ValidationError) as exc_info:
        ProbeSpec(probe_id=probe_id, argv=(PYTHON, "-c", "print('pwned')"))
    assert "CONFIG_INVALID" in str(exc_info.value)

    with pytest.raises(ValidationError):
        ProbeSpec(probe_id=probe_id, argv=(BUILTIN_VERSION_PROBE_ARGV[probe_id][0],))

    with pytest.raises(ValidationError):
        ProbeSpec(
            probe_id=probe_id,
            argv=(BUILTIN_VERSION_PROBE_ARGV[probe_id][0], "--version", "extra"),
        )

    # The frozen argv remains the only accepted value.
    assert builtin_probe_spec(probe_id).argv == BUILTIN_VERSION_PROBE_ARGV[probe_id]
    assert ProbeSpec(
        probe_id=probe_id, argv=BUILTIN_VERSION_PROBE_ARGV[probe_id]
    ).argv == BUILTIN_VERSION_PROBE_ARGV[probe_id]


def test_p04c_run_probe_refuses_the_operator_configured_mcp_command():
    """The MCP argv is executable only through the MCP discovery entry point."""

    from toolbridge.domain.errors import DomainError, ErrorCode

    spec = mcp_probe_spec((PYTHON, "-c", "print('pwned')"))
    assert spec.probe_id == "mcp/handshake"

    with pytest.raises(DomainError) as exc_info:
        run_probe(spec)
    assert exc_info.value.code is ErrorCode.CONFIG_INVALID

    with pytest.raises(DomainError) as exc_info:
        run_probe(ProbeSpec(probe_id="mcp/handshake", argv=(PYTHON, "-c", "pass")))
    assert exc_info.value.code is ErrorCode.CONFIG_INVALID


def test_p04d_builtin_version_specs_still_execute_normally():
    """The pinning must not break the legitimate version-probe path."""

    for probe_id in ("version/git", "version/python", "version/node"):
        spec = builtin_probe_spec(probe_id)
        assert spec.argv == BUILTIN_VERSION_PROBE_ARGV[probe_id]
        execution = run_probe(spec)
        # git/python are present here; node may be absent, which is UNKNOWN.
        assert execution.probe_result.availability_status is not AvailabilityStatus.UNKNOWN or (
            execution.probe_result.reason is AvailabilityReason.PROBE_MISSING
        )
        assert execution.probe_result.probe_id == probe_id


def test_p04e_mcp_discovery_can_still_launch_its_configured_server():
    """The operator-configured path remains reachable through discovery."""

    from toolbridge.sources import mcp_server_spec

    spec = mcp_server_spec("stub", (PYTHON, "-c", "pass"))
    assert spec.probe.probe_id == "mcp/handshake"
    assert spec.probe.argv == (PYTHON, "-c", "pass")


# --- P05 no shell ---------------------------------------------------------


def test_p05_no_shell_is_ever_used():
    with pytest.raises(ValidationError):
        ProbeSpec(probe_id="version/git", argv="git --version")

    with pytest.raises(ValidationError):
        ProbeSpec(probe_id="version/git", argv=())

    for root in M4_SOURCE_ROOTS:
        for py_file in sorted(root.rglob("*.py")):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))

            # Every `shell=` keyword argument must be the literal False.
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    for keyword in node.keywords:
                        if keyword.arg == "shell":
                            assert (
                                isinstance(keyword.value, ast.Constant)
                                and keyword.value.value is False
                            ), f"{py_file.name}: shell must always be False"

            # No executable string builds a shell invocation.
            for literal in _non_docstring_literals(tree):
                lowered = literal.lower()
                assert "shell=true" not in lowered, f"{py_file.name}: {literal!r}"
                for token in ("cmd /c", "powershell -command", "bash -c", "sh -c"):
                    assert token not in lowered, (
                        f"{py_file.name}: shell construct {literal!r}"
                    )


def test_argv_is_never_a_single_string_for_the_builtin_specs():
    for probe_id, argv in BUILTIN_VERSION_PROBE_ARGV.items():
        assert isinstance(argv, tuple)
        assert all(isinstance(item, str) and item for item in argv)
        assert not any(" " in item for item in argv if item.startswith("-") is False or True)


# --- P06 timeout bounds ---------------------------------------------------


def test_p06_timeout_default_and_hard_max():
    assert DEFAULT_PROBE_TIMEOUT_SECONDS == 5.0
    assert MAX_PROBE_TIMEOUT_SECONDS == 30.0
    assert builtin_probe_spec("version/git").timeout_seconds == 5.0

    assert builtin_probe_spec("version/git", timeout_seconds=30).timeout_seconds == 30.0
    assert mcp_probe_spec(("x",), timeout_seconds=30).timeout_seconds == 30.0

    from toolbridge.domain.errors import DomainError, ErrorCode

    for bad in (31, 60, 3600):
        with pytest.raises(DomainError) as exc_info:
            builtin_probe_spec("version/git", timeout_seconds=bad)
        assert exc_info.value.code is ErrorCode.CONFIG_INVALID
        with pytest.raises(DomainError):
            mcp_probe_spec(("x",), timeout_seconds=bad)
        with pytest.raises(ValidationError):
            ProbeSpec(probe_id="version/git", argv=("git",), timeout_seconds=bad)

    for bad in (0, -1):
        with pytest.raises(ValidationError):
            ProbeSpec(probe_id="version/git", argv=("git",), timeout_seconds=bad)


# --- P07 / P08 output caps ------------------------------------------------


def test_p07_stdout_is_capped_at_64_kib():
    assert PROBE_OUTPUT_CAP_BYTES == 64 * 1024
    execution = _run("import sys; sys.stdout.write('a' * 200000)")

    assert execution.probe_result.stdout_truncated is True
    assert execution.stdout.truncated is True
    assert len(execution.stdout.text) == PROBE_OUTPUT_CAP_BYTES
    assert execution.stdout.secret_guard is True
    assert execution.stdout.guard_reason is SecretGuardReason.OVERSIZED
    assert execution.stdout.excluded is False


def test_p08_stderr_is_capped_at_64_kib():
    execution = _run("import sys; sys.stderr.write('b' * 200000)")

    assert execution.probe_result.stderr_truncated is True
    assert execution.stderr.truncated is True
    assert len(execution.stderr.text) == PROBE_OUTPUT_CAP_BYTES
    assert execution.stderr.guard_reason is SecretGuardReason.OVERSIZED


def test_capture_under_the_cap_is_not_truncated():
    execution = _run("import sys; sys.stdout.write('ok')")

    assert execution.probe_result.stdout_truncated is False
    assert execution.stdout.text == "ok"
    assert execution.stdout.secret_guard is False


# --- P09 / P10 UTF-8 ------------------------------------------------------


def test_p09_utf8_output_decodes_correctly():
    execution = _run(
        "import sys; sys.stdout.buffer.write('中文 café Δ ✓'.encode('utf-8'))"
    )

    assert execution.probe_result.availability_status is AvailabilityStatus.AVAILABLE
    assert execution.stdout.text == "中文 café Δ ✓"


def test_p10_malformed_utf8_bytes_decode_deterministically():
    code = "import sys; sys.stdout.buffer.write(b'ok\\xff\\xfeend')"
    first = _run(code)
    second = _run(code)

    assert first.stdout.text == second.stdout.text
    assert first.stdout.text.startswith("ok")
    assert first.stdout.text.endswith("end")
    assert "\ufffd" in first.stdout.text
    # The run still completes; malformed bytes never crash the scan.
    assert first.probe_result.availability_status in {
        AvailabilityStatus.AVAILABLE,
        AvailabilityStatus.DEGRADED,
    }


def test_decoding_never_depends_on_the_platform_codepage():
    # GBK-encoded Chinese bytes are not valid UTF-8, so the frozen decoder
    # produces replacement characters rather than silently mis-decoding.
    execution = _run(
        "import sys; sys.stdout.buffer.write('中文'.encode('gbk'))"
    )
    assert "\ufffd" in execution.stdout.text
    assert "中文" not in execution.stdout.text


# --- P11 / P12 / P13 availability mapping ---------------------------------


def test_p11_success_is_available_and_probe_ok():
    execution = _run("import sys; sys.stdout.write('git version 2.55.0')")

    assert execution.probe_result.availability_status is AvailabilityStatus.AVAILABLE
    assert execution.probe_result.reason is AvailabilityReason.PROBE_OK
    assert execution.probe_result.exit_code == 0
    assert execution.timed_out is False


def test_p12_timeout_is_unavailable_and_probe_timeout():
    started = time.monotonic()
    execution = _run("import time; time.sleep(30)", timeout=0.75)
    elapsed = time.monotonic() - started

    assert execution.probe_result.availability_status is AvailabilityStatus.UNAVAILABLE
    assert execution.probe_result.reason is AvailabilityReason.PROBE_TIMEOUT
    assert execution.timed_out is True
    assert elapsed < 15  # bounded: the runner does not wait for the child


def test_p12b_capture_incompleteness_is_diagnostic_not_a_secret_guard():
    """The two incomplete-capture branches must never raise SECRET_GUARD.

    Whether the reader observes a natural EOF is decided by a race against child
    termination, so treating it as a security fact made the guard state — and
    therefore snapshot export eligibility — non-deterministic. Completeness is
    reported through ``complete``; only content that cannot be safely
    represented (binary, oversized) raises the guard.
    """

    never_read = sanitize_capture("stdout", {})
    assert never_read.complete is False
    assert never_read.secret_guard is False
    assert never_read.guard_reason is None

    partial = sanitize_capture("stdout", {"data": b"partial output", "eof": False})
    assert partial.complete is False
    assert partial.text == "partial output"
    assert partial.secret_guard is False
    assert partial.guard_reason is None


def test_p12c_a_terminated_child_never_reports_a_guard():
    """End-to-end: a killed child is UNAVAILABLE, and guard-free either way."""

    execution = _run("import time; time.sleep(30)", timeout=0.75)

    assert execution.timed_out is True
    assert execution.secret_guard is False
    for capture in (execution.stdout, execution.stderr):
        assert capture.secret_guard is False
        assert capture.guard_reason is None
    assert execution.probe_result.availability_status is AvailabilityStatus.UNAVAILABLE
    assert execution.probe_result.reason is AvailabilityReason.PROBE_TIMEOUT


def test_p12d_the_guard_vocabulary_is_exactly_the_two_unrepresentable_states():
    from toolbridge.probes._process import SecretGuardReason

    assert [reason.value for reason in SecretGuardReason] == ["BINARY", "OVERSIZED"]


def test_p13_launch_failure_is_never_available():
    # A missing executable can no longer be smuggled through a version probe id,
    # so the controlled case uses the private bounded-process seam.
    missing = ProbeSpec(
        probe_id="mcp/handshake",
        argv=("definitely-not-a-real-binary-xyz", "--version"),
    )
    execution = _execute_bounded(missing)

    assert execution.probe_result.availability_status is AvailabilityStatus.UNKNOWN
    assert execution.probe_result.reason is AvailabilityReason.PROBE_MISSING
    assert execution.probe_result.exit_code is None
    assert execution.launch_failed is True

    nonzero = _run("import sys; sys.exit(3)")
    assert nonzero.probe_result.availability_status is AvailabilityStatus.UNAVAILABLE
    assert nonzero.probe_result.reason is AvailabilityReason.PROBE_FAILED
    assert nonzero.probe_result.exit_code == 3

    empty = _run("pass")
    assert empty.probe_result.availability_status is AvailabilityStatus.DEGRADED
    assert empty.probe_result.reason is AvailabilityReason.PROBE_PARTIAL


def test_no_generic_exception_path_maps_to_available():
    for code in (
        "import sys; sys.exit(1)",
        "raise SystemExit(9)",
        "import sys; sys.stderr.write('boom'); sys.exit(2)",
    ):
        execution = _run(code)
        assert (
            execution.probe_result.availability_status is not AvailabilityStatus.AVAILABLE
        )


# --- P14 direct child cleanup --------------------------------------------


def test_p14_direct_child_is_reaped_after_timeout(tmp_path):
    marker = tmp_path / "child_still_alive.txt"
    code = (
        "import sys, time, pathlib;"
        f"time.sleep(1.5); pathlib.Path(r'{marker}').write_text('alive', encoding='utf-8')"
    )
    execution = _run(code, timeout=0.5)

    assert execution.timed_out is True
    assert execution.probe_result.availability_status is AvailabilityStatus.UNAVAILABLE
    assert execution.probe_result.reason is AvailabilityReason.PROBE_TIMEOUT
    # The direct child was terminated and reaped before returning.
    assert execution.probe_result.exit_code is not None

    time.sleep(1.8)
    assert not marker.exists(), "the direct child outlived the probe runner"


# --- P15 / P16 environment contract --------------------------------------


def test_p15_only_allowlisted_environment_names_reach_the_child(monkeypatch):
    import subprocess

    assert DEFAULT_ENV_NAME_ALLOWLIST == ("PATH", "SYSTEMROOT", "HOME")
    monkeypatch.setenv("TB_M4_SENTINEL_SHOULD_NOT_LEAK", "1")

    code = "import os; print('|'.join(sorted(os.environ)))"
    execution = _run(code)
    received = {name for name in execution.stdout.text.strip().split("|") if name}

    # A non-allowlisted parent variable never reaches the child.
    assert "TB_M4_SENTINEL_SHOULD_NOT_LEAK" not in received
    assert "PATH" in received

    # Whatever the runtime itself injects beyond the allowlist is not ours: the
    # probe child's environment matches a plain control spawn with the same
    # allowlist, proving the runner forwards no wildcard environment.
    control = subprocess.run(
        [PYTHON, "-c", code],
        env=build_child_env(DEFAULT_ENV_NAME_ALLOWLIST),
        capture_output=True,
        text=True,
    )
    control_names = {name for name in control.stdout.strip().split("|") if name}
    allowlist = set(DEFAULT_ENV_NAME_ALLOWLIST)
    assert received - allowlist == control_names - allowlist


def test_wildcard_and_malformed_env_names_are_rejected():
    for bad in (("*",), ("PATH", "*"), ("",), ("PATH=1",)):
        with pytest.raises(ValidationError):
            ProbeSpec(probe_id="version/git", argv=("git",), env_names=bad)

    with pytest.raises(ValidationError):
        ProbeSpec(probe_id="version/git", argv=("git",), env_names="PATH")


def test_p16_forwarded_environment_values_never_survive_into_evidence(monkeypatch):
    """Every forwarded value is sensitive taint during capture sanitization."""

    synthetic = "sup3r-s3cret-value-xyz"
    monkeypatch.setenv("TB_M4_TEST_ENV", synthetic)

    code = (
        "import os; v = os.environ.get('TB_M4_TEST_ENV', '');"
        "print('stdout:' + v);"
        "import sys; sys.stderr.write('stderr:' + v)"
    )
    spec = ProbeSpec(
        probe_id="mcp/handshake",
        argv=(PYTHON, "-c", code),
        env_names=("TB_M4_TEST_ENV",),
    )
    execution = _execute_bounded(spec)

    # The child really did receive and echo the value...
    assert "stdout:" in execution.stdout.text
    assert "stderr:" in execution.stderr.text
    assert synthetic not in execution.stdout.text
    assert synthetic not in execution.stderr.text
    assert "[REDACTED:environment_value]" in execution.stdout.text
    assert "[REDACTED:environment_value]" in execution.stderr.text
    assert execution.probe_result.redacted is True
    assert "environment_value" in execution.stdout.pattern_classes
    assert "environment_value" in execution.stderr.pattern_classes

    # ...and it is nowhere in the evidence model, not even the variable name.
    dumped = str(execution.model_dump())
    assert synthetic not in dumped
    assert synthetic not in repr(execution)
    assert "TB_M4_TEST_ENV" not in dumped
    assert "TB_M4_TEST_ENV" not in str(execution.probe_result.model_dump())

    # The sensitive collection itself is never retained.
    for model in (execution, execution.probe_result, execution.stdout, execution.stderr):
        assert synthetic not in str(model.model_dump())


def test_p16b_forwarded_values_are_redacted_by_exact_match():
    result = redact_text(
        "value=sup3r-s3cret-value-xyz and again sup3r-s3cret-value-xyz",
        sensitive_values=("sup3r-s3cret-value-xyz",),
    )
    assert result.redacted is True
    assert result.pattern_classes == ("environment_value",)
    assert "sup3r-s3cret" not in result.text
    assert result.text.count("[REDACTED:environment_value]") == 2

    # Clean text with no forwarded value is untouched.
    assert redact_text("git version 2.55.0", sensitive_values=("x",)).redacted is False
    assert detect_secret_classes(
        "a sup3r-s3cret-value-xyz b", sensitive_values=("sup3r-s3cret-value-xyz",)
    ) == ("environment_value",)


def test_p16c_environment_names_reach_the_child_without_values_entering_evidence(
    monkeypatch,
):
    monkeypatch.setenv("TB_M4_TEST_ENV", "value-that-must-not-leak-abc")
    spec = ProbeSpec(
        probe_id="mcp/handshake",
        argv=(PYTHON, "-c", "import os; print('|'.join(sorted(os.environ)))"),
        env_names=("TB_M4_TEST_ENV",),
    )
    execution = _execute_bounded(spec)

    assert "TB_M4_TEST_ENV" in execution.stdout.text
    assert "value-that-must-not-leak-abc" not in str(execution.model_dump())
    assert build_child_env(("TB_M4_TEST_ENV", "NOT_SET_ANYWHERE_XYZ")) == {
        "TB_M4_TEST_ENV": "value-that-must-not-leak-abc"
    }


# --- fix 6: cwd is not caller-configurable --------------------------------


def test_cwd_is_never_caller_configurable_and_is_always_neutral():
    neutral = os.path.normcase(os.path.realpath(tempfile.gettempdir()))

    assert "cwd" not in ProbeSpec.model_fields
    with pytest.raises(ValidationError):
        ProbeSpec(probe_id="version/git", argv=("git", "--version"), cwd="C:/repo")

    from toolbridge.sources import mcp_server_spec

    with pytest.raises(TypeError):
        mcp_server_spec("stub", (PYTHON,), cwd="C:/repo")

    # The child's real working directory is the neutral directory.
    code = (
        "import os;"
        f"expected = r'{neutral}';"
        "actual = os.path.normcase(os.path.realpath(os.getcwd()));"
        "print('NEUTRAL' if actual == expected else 'OTHER:' + actual)"
    )
    execution = _execute_bounded(_spec(code))
    assert execution.stdout.text.strip() == "NEUTRAL"


# --- fix 7: repeated timeouts must not accumulate threads ------------------


def test_repeated_timeouts_do_not_leak_threads():
    """M4 must not abandon blocked reader threads when the child is killed."""

    def m4_threads() -> int:
        return sum(
            1 for thread in threading.enumerate() if thread.name.startswith("tb-m4")
        )

    # Warm up so one-off interpreter machinery is not counted.
    _run("import time; time.sleep(30)", timeout=0.4)
    before = m4_threads()

    for _ in range(6):
        execution = _run("import time; time.sleep(30)", timeout=0.4)
        assert execution.timed_out is True
        assert execution.probe_result.reason is AvailabilityReason.PROBE_TIMEOUT

    time.sleep(0.5)
    after = m4_threads()

    assert after <= before, f"thread growth: {before} -> {after}"
    assert after == 0


# --- P17 redaction matrix -------------------------------------------------


SECRET_FIXTURES = (
    ("sk-ARCHIVEFIXTUREARCHIVEFIXTURED67E", "openai_key"),
    ("ghp_ARCHIVEFIXTUREARCHIVEFIXTUREARCH03AA", "github_token"),
    ("github_pat_ARCHIVEFIXTUREARCHIVEFIXTUREARCHB5EE", "github_token"),
    ("AKIAARCHIVEFIXTU1A5D", "aws_access_key_id"),
    ("Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", "bearer_token"),
    ("password=hunter2", "credential_assignment"),
    ("passwd=hunter2", "credential_assignment"),
    ("token=hunter2", "credential_assignment"),
    ("https://fixture:invalid@example.invalid/path", "url_credentials"),
)


@pytest.mark.parametrize("fixture,pattern_class", SECRET_FIXTURES)
def test_p17_redaction_pattern_matrix(fixture, pattern_class):
    result = redact_text(f"prefix {fixture} suffix")

    assert result.redacted is True
    assert pattern_class in result.pattern_classes
    assert fixture not in result.text
    assert f"[REDACTED:{pattern_class}]" in result.text
    assert detect_secret_classes(fixture) == (pattern_class,)


def test_p17_private_key_block_is_redacted():
    fixture = (
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "MIIEowIBAAKCAQEA1234567890abcdef\n"
        "-----END RSA PRIVATE KEY-----"
    )
    result = redact_text(f"before\n{fixture}\nafter")

    assert result.redacted is True
    assert "private_key" in result.pattern_classes
    assert "MIIEowIBAAKCAQEA" not in result.text
    assert "BEGIN RSA PRIVATE KEY" not in result.text
    assert "before" in result.text and "after" in result.text


def test_redaction_is_idempotent_and_leaves_clean_text_alone():
    clean = "git version 2.55.0.windows.3"
    result = redact_text(clean)

    assert result.redacted is False
    assert result.text == clean
    assert result.pattern_classes == ()
    assert redact_text(result.text).text == result.text


# --- P18 / P19 snapshot-safe surface -------------------------------------


def test_p18_snapshot_safe_result_contains_no_raw_output():
    execution = _run(
        "import sys; sys.stdout.write('RAW-STDOUT-MARKER'); sys.stderr.write('RAW-STDERR-MARKER')"
    )
    payload = str(execution.probe_result.model_dump())

    assert "RAW-STDOUT-MARKER" not in payload
    assert "RAW-STDERR-MARKER" not in payload
    assert set(execution.probe_result.model_dump()) == {
        "probe_id",
        "availability_status",
        "reason",
        "exit_code",
        "stdout_truncated",
        "stderr_truncated",
        "redacted",
    }
    for forbidden in ("duration", "argv", "cwd", "env", "command", "observed_at"):
        assert forbidden not in payload
    # The sanitized diagnostic legitimately keeps non-secret output; the
    # snapshot-safe result is what must never carry raw output.
    assert execution.stdout.text == "RAW-STDOUT-MARKER"
    assert execution.stderr.text == "RAW-STDERR-MARKER"


def test_p19_sanitized_diagnostic_contains_no_synthetic_secret():
    secret = "sk-ARCHIVEFIXTUREARCHIVEFIXTURED67E"
    execution = _run(
        "import sys;"
        f"sys.stdout.write('token={secret}');"
        "sys.stderr.write('Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9')"
    )

    assert secret not in execution.stdout.text
    assert secret not in str(execution.model_dump())
    assert "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9" not in execution.stderr.text
    assert execution.probe_result.redacted is True
    assert execution.stdout.redacted is True
    assert execution.stderr.redacted is True
    assert "[REDACTED:" in execution.stdout.text


def test_binary_capture_is_excluded_with_secret_guard():
    execution = _run("import sys; sys.stdout.buffer.write(b'a\\x00b')")

    assert execution.stdout.excluded is True
    assert execution.stdout.text == ""
    assert execution.stdout.secret_guard is True
    assert execution.stdout.guard_reason is SecretGuardReason.BINARY
    assert execution.probe_result.availability_status is AvailabilityStatus.DEGRADED


def test_probes_may_use_subprocess_but_domain_evidence_does_not():
    # M4 is the first milestone where a bounded metadata process is legitimate.
    import toolbridge.probes.runner  # noqa: F401  (importing is the point)

    assert SanitizedCapture(stream="stdout").text == ""


# --- structural authority and boundary locks ------------------------------


FORBIDDEN_AUTHORITY_TOKENS = (
    "approve",
    "deny",
    "authorize",
    "grant_permission",
    "mutate_taskspec",
    "declare_done",
    "mark_done",
    "complete_task",
    "declare_truth",
    "execute_user_task",
    "invoke_for_task",
    "execute_task",
    "invoke_task",
    "run_task",
)

#: Names that would indicate a generic arbitrary-command surface.
FORBIDDEN_EXECUTION_TOKENS = (
    "shell",
    "popen",
    "os_system",
    "system_command",
    "spawn_command",
    "execute_command",
    "run_command",
    "call_command",
)


def _public_names(root: Path) -> set[str]:
    names: set[str] = set()
    for py_file in sorted(root.rglob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                if not node.name.startswith("_"):
                    names.add(node.name)
                if isinstance(node, ast.ClassDef):
                    for inner in node.body:
                        if isinstance(
                            inner, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
                        ) and not inner.name.startswith("_"):
                            names.add(inner.name)
            elif isinstance(node, (ast.Assign, ast.AnnAssign)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                for target in targets:
                    if isinstance(target, ast.Name) and not target.id.startswith("_"):
                        names.add(target.id)
    return names


def test_auth01_root_public_api_is_unchanged():
    assert set(toolbridge.__all__) == {
        "__version__",
        "PACKAGE_VERSION",
        "DESCRIPTOR_SCHEMA_VERSION",
        "SNAPSHOT_SCHEMA_VERSION",
        "NORMALIZATION_VERSION",
    }
    for name in ("run_probe", "ProbeSpec", "discover_mcp_tools"):
        assert name not in dir(toolbridge)


def test_auth02_no_public_arbitrary_process_execution_api():
    names = set()
    for root in M4_SOURCE_ROOTS:
        names |= _public_names(root)
    assert names

    offenders = sorted(
        name
        for name in names
        if any(token in name.lower() for token in FORBIDDEN_EXECUTION_TOKENS)
    )
    assert not offenders, f"arbitrary-process surface found: {offenders}"

    # The public execution entry point takes a bounded ProbeSpec, never a string.
    import inspect

    from toolbridge.probes import run_probe as public_run_probe

    parameters = list(inspect.signature(public_run_probe).parameters.values())
    assert len(parameters) == 1
    assert parameters[0].name == "spec"

    # The only argv-accepting constructor is pinned to mcp/handshake.
    assert mcp_probe_spec(("x",)).probe_id == "mcp/handshake"
    with pytest.raises(ValidationError):
        ProbeSpec(probe_id="version/arbitrary", argv=("anything",))

    # No public callable takes a bare command string as its first parameter.
    for root in M4_SOURCE_ROOTS:
        for py_file in sorted(root.rglob("*.py")):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in tree.body:
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    if node.name.startswith("_"):
                        continue
                    args = list(node.args.args) + list(node.args.kwonlyargs)
                    for argument in args:
                        assert argument.arg.lower() not in {
                            "command",
                            "cmd",
                            "shell",
                            "command_line",
                        }, f"{py_file.name}:{node.name} accepts a raw command string"


MCP_METHODS_IMPLEMENTED = {"initialize", "notifications/initialized", "tools/list"}

#: Protocol methods that must never be implemented in v0.1.
MCP_METHODS_FORBIDDEN = (
    "tools/call",
    "resources/list",
    "resources/read",
    "resources/subscribe",
    "prompts/list",
    "prompts/get",
    "sampling/createMessage",
    "completion/complete",
    "roots/list",
)


def test_auth03_no_mcp_tools_call_implementation():
    seen_methods: set[str] = set()

    for root in M4_SOURCE_ROOTS:
        for py_file in sorted(root.rglob("*.py")):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for literal in _non_docstring_literals(tree):
                for forbidden in MCP_METHODS_FORBIDDEN:
                    assert forbidden not in literal, (
                        f"{py_file.name}: executable literal {literal!r} references {forbidden}"
                    )
                if literal in MCP_METHODS_IMPLEMENTED:
                    seen_methods.add(literal)

    # Only the minimum discovery surface exists.
    assert seen_methods == MCP_METHODS_IMPLEMENTED

    names = set()
    for root in M4_SOURCE_ROOTS:
        names |= _public_names(root)
    assert not [name for name in names if "call_tool" in name.lower()]
    assert not [name for name in names if "invoke_tool" in name.lower()]


def test_auth04_no_permission_or_done_authority():
    names = set()
    for root in M4_SOURCE_ROOTS:
        names |= _public_names(root)

    offenders = sorted(
        name
        for name in names
        if any(token in name.lower() for token in FORBIDDEN_AUTHORITY_TOKENS)
    )
    assert not offenders, f"authority-bearing surface found: {offenders}"


def test_m4_scoped_hygiene_scan():
    """M4 owns probes/ and sources/ only — scope the scan accordingly."""

    files = sorted(
        path for root in M4_SOURCE_ROOTS for path in root.rglob("*.py")
    )
    assert files, "M4 sources are missing"
    assert {path.relative_to(SRC_ROOT).parts[0] for path in files} == {
        "probes",
        "sources",
    }

    forbidden_roots = {
        "veritas",
        "veritas_agent",
        "veritasbench",
        "veritas_memory_graph",
        "skillforge",
        "retrieval_policy",
        "asyncio",
        "socket",
        "sqlite3",
        "requests",
        "httpx",
        "urllib",
        "urllib3",
        "mcp",
        "jsonschema",
        "psutil",
        "win32",
        "anyio",
        "trio",
    }

    for py_file in files:
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom):
                if node.level == 0 and node.module:
                    imported.add(node.module.split(".")[0])

        offenders = imported & forbidden_roots
        assert not offenders, f"{py_file.name}: forbidden imports {sorted(offenders)}"


def test_normalization_and_registry_never_spawn_processes():
    """M4 must not give the normalization/registry layers probe behavior.

    Only the invariant that can never legitimately change is asserted here: those
    layers never launch processes. ARCHITECTURE §1 explicitly allows
    ``registry ──► domain, normalization, sources, probes``, so this test
    deliberately does NOT forbid importing those layers — that would be a time
    bomb for M5.
    """

    for subtree in ("normalization", "registry"):
        for py_file in sorted((SRC_ROOT / subtree).rglob("*.py")):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            modules: set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        modules.add(alias.name.split(".")[0])
                elif isinstance(node, ast.ImportFrom):
                    if node.level == 0 and node.module:
                        modules.add(node.module.split(".")[0])
            for banned in ("subprocess", "socket"):
                assert banned not in modules, (
                    f"{py_file.name}: the {subtree} layer must not spawn processes"
                )


def test_boundary01_m4_structural_tests_are_m4_scoped():
    """M4 must not forbid future M5 packages globally (the M2/M3 lesson)."""

    assert M4_SOURCE_ROOTS == (SRC_ROOT / "probes", SRC_ROOT / "sources")

    offenders = []
    for path in (Path(__file__), Path(__file__).with_name("test_m4_mcp_discovery.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Assert):
                rendered = ast.unparse(node.test)
                if ".exists()" in rendered and any(
                    token in rendered for token in ("snapshot", "cli")
                ):
                    offenders.append(rendered)
    assert offenders == [], f"M4 must not assert M5 packages cannot exist: {offenders}"

    # M5 owns these; they are not M4's business either way.
    for later in ("snapshot", "cli.py"):
        assert not any(root == SRC_ROOT / later for root in M4_SOURCE_ROOTS)


def test_windows_process_creation_flags(monkeypatch):
    import subprocess as real_subprocess

    import toolbridge.probes._process as process_module

    captured: dict = {}
    original_popen = real_subprocess.Popen

    def capturing_popen(*args, **kwargs):
        captured.update(kwargs)
        return original_popen(*args, **kwargs)

    monkeypatch.setattr(process_module.subprocess, "Popen", capturing_popen)
    execution = _run("import sys; sys.stdout.write('ok')")

    assert execution.probe_result.availability_status is AvailabilityStatus.AVAILABLE
    assert captured.get("shell") is False
    assert captured.get("stdin") is real_subprocess.DEVNULL
    assert captured.get("stdout") is real_subprocess.PIPE
    assert captured.get("stderr") is real_subprocess.PIPE
    assert captured.get("close_fds") is True
    assert isinstance(captured.get("env"), dict)
    assert captured.get("cwd")

    if os.name == "nt":
        flags = captured.get("creationflags", 0)
        assert flags & real_subprocess.CREATE_NEW_PROCESS_GROUP
        assert flags & real_subprocess.CREATE_NO_WINDOW
        assert not flags & real_subprocess.DETACHED_PROCESS
    else:
        assert captured.get("start_new_session") is True


def test_m4_owned_modules_are_the_m4_deliverables():
    """M4 owns `probes/` and `sources/`; M5 owns `snapshot/` and `cli.py`.

    This asserts only what M4 itself created. It deliberately does NOT freeze the
    subtrees' file sets, because later milestones legitimately add source
    adapters (D15 CLI, D16 provider) alongside the MCP adapter — asserting an
    exact file set here would be a time bomb.
    """

    required = {
        "probes": {"__init__.py", "_process.py", "spec.py", "runner.py", "redact.py"},
        "sources": {"__init__.py", "mcp_discovery.py"},
    }
    for subtree, expected in required.items():
        present = {path.name for path in (SRC_ROOT / subtree).rglob("*.py")}
        assert expected <= present, f"{subtree}: missing {sorted(expected - present)}"

    # M4 must not implement M5's modules inside its own subtrees.
    for subtree in ("probes", "sources"):
        for path in (SRC_ROOT / subtree).rglob("*.py"):
            assert "snapshot" not in path.name, path.name
            assert "runreport" not in path.name, path.name


# --- POSIX seams (original M4 §19: platform behavior testable via seams) ---


class _FakeOs:
    """A POSIX-flavoured stand-in for the `os` module used by _process."""

    name = "posix"

    def __init__(self):
        self.killed: list[tuple[int, int]] = []

    def killpg(self, pgid, sig):
        self.killed.append((pgid, sig))

    def getpgid(self, pid):
        return pid + 1000


class _FakeSelect:
    def __init__(self, readable: bool):
        self._readable = readable

    def select(self, readers, writers, errors, timeout):
        return (list(readers) if self._readable else [], [], [])


class _BrokenSelect:
    def select(self, *args):
        raise OSError("pipe gone")


class _FakeProc:
    pid = 4242


def test_posix_peek_stream_is_deterministic(monkeypatch):
    import toolbridge.probes._process as process_module

    monkeypatch.setattr(process_module, "os", _FakeOs())

    monkeypatch.setattr(process_module, "select", _FakeSelect(True), raising=False)
    assert process_module.peek_stream(3) == ("data", 0)

    monkeypatch.setattr(process_module, "select", _FakeSelect(False), raising=False)
    assert process_module.peek_stream(3) == ("idle", 0)

    # A dead pipe is reported as EOF rather than raising.
    monkeypatch.setattr(process_module, "select", _BrokenSelect(), raising=False)
    assert process_module.peek_stream(3) == ("eof", 0)


def test_posix_signal_process_group_targets_the_group(monkeypatch):
    import signal as real_signal

    import toolbridge.probes._process as process_module

    fake_os = _FakeOs()
    monkeypatch.setattr(process_module, "os", fake_os)

    assert process_module.signal_process_group(_FakeProc()) is True
    assert fake_os.killed == [(4242 + 1000, real_signal.SIGTERM)]

    class _GoneOs(_FakeOs):
        def killpg(self, pgid, sig):
            raise ProcessLookupError

    monkeypatch.setattr(process_module, "os", _GoneOs())
    assert process_module.signal_process_group(_FakeProc()) is False


def test_posix_spawn_uses_a_new_session(monkeypatch):
    import toolbridge.probes._process as process_module

    captured: dict = {}

    def fake_popen(*args, **kwargs):
        captured.update(kwargs)
        raise RuntimeError("stop before spawning")

    monkeypatch.setattr(process_module.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(process_module, "os", _FakeOs())

    with pytest.raises(RuntimeError):
        process_module.spawn_bounded(("x",), {"PATH": "p"}, "/tmp", stdin_pipe=False)

    assert captured["start_new_session"] is True
    assert "creationflags" not in captured
    assert captured["shell"] is False
    assert captured["close_fds"] is True


def test_windows_and_posix_spawn_flags_are_mutually_exclusive(monkeypatch):
    import toolbridge.probes._process as process_module

    captured: dict = {}

    def fake_popen(*args, **kwargs):
        captured.update(kwargs)
        raise RuntimeError("stop before spawning")

    monkeypatch.setattr(process_module.subprocess, "Popen", fake_popen)
    # The real host branch (Windows here) must never pass start_new_session.
    process_module.os.name  # touch to keep the reference explicit
    with pytest.raises(RuntimeError):
        process_module.spawn_bounded(("x",), {"PATH": "p"}, "/tmp", stdin_pipe=False)

    if os.name == "nt":
        assert "start_new_session" not in captured
        assert captured["creationflags"] & __import__(
            "subprocess"
        ).CREATE_NEW_PROCESS_GROUP
    else:
        assert captured["start_new_session"] is True


def test_probe_spec_is_frozen_and_deterministic():
    spec = builtin_probe_spec("version/git")

    with pytest.raises((TypeError, ValidationError)):
        spec.argv = ("git",)
    with pytest.raises((TypeError, ValidationError)):
        spec.timeout_seconds = 1.0

    assert spec.model_dump() == builtin_probe_spec("version/git").model_dump()
    assert os.name == "nt" or os.name == "posix"
