"""I0 -- Convergence & Verification Discipline.

The H1 evidence: runs act early (~14% of budget) and then fail to converge. They
keep exploring, never run a task-defined verification after their mutation, and
die on budget with no `propose_finish` and no Verifier verdict.

This module adds **workflow discipline only**. It answers, from machine facts:

    is there a code change that no fresh verification has covered yet?

and renders that, the spec's own pending verification plan, and a completion
readiness view into Z4 (the recency end of the context).

Boundaries, all deliberate:

- **No authority.** Nothing here can reach DONE, change a criterion, change a
  ``VerificationCheck``, change gateway permissions, change a TaskSpec, or change
  the budget. It never calls ``propose_finish`` and never decides completion.
- **No second testing semantics.** The pending-verification view is a mechanical
  rendering of ``spec.verification_plan`` -- the checks the task already declared.
- **Machine-owned.** The model cannot write or clear these lines; only a fresh
  post-mutation verification clears the obligation.
- **Freshness invariant.** A verification that passed *before* the latest mutation
  is not evidence about the current code. Any new mutation re-opens the debt and
  marks previously-fresh checks stale.
"""

from __future__ import annotations

from pathlib import Path

from .contracts import TaskSpec

# Frozen BEFORE any real experiment (I0.5). Not to be tuned afterwards.
CONVERGENCE_NUDGE_THRESHOLD = 5

MUTATION_TOOLS = ("apply_patch",)
VERIFICATION_TOOLS = ("run_tests",)
READ_ONLY_TOOLS = ("read_file", "search", "list_files", "git_status", "git_diff")

STATUS_FRESH_PASS = "fresh_pass"
STATUS_STALE = "stale"
STATUS_NOT_RUN = "not_run"
STATUS_FAILED = "failed"

STATUS_LABEL = {
    STATUS_FRESH_PASS: "PASS / fresh",
    STATUS_STALE: "stale",
    STATUS_NOT_RUN: "not-run-after-latest-change",
    STATUS_FAILED: "FAILED",
}

# PC-07: the next Actor turn needs concrete feedback, but context must not become
# a second copy of arbitrary process logs. These are presentation bounds only; the
# full observation remains in the durable event store and verifier input.
MAX_VERIFICATION_FEEDBACK_CHECKS = 12
MAX_VERIFICATION_FEEDBACK_DIAGNOSTIC_CHARS = 400
_FEEDBACK_STREAM_CHARS = 140
_FEEDBACK_ERROR_CLASS_CHARS = 80
_FEEDBACK_ID_CHARS = 120
_FEEDBACK_CRITERIA = 8
_FEEDBACK_EXIT_CODE_CHARS = 32

CONVERGENCE_DIRECTIVE = (
    "You have unverified code changes. Before further broad exploration: "
    "(A) run the smallest relevant verification now; or "
    "(B) state the concrete reason a verification is not yet meaningful. "
    "Do not treat edited code as correct until it has fresh evidence."
)


def normalize_argv(argv: list | tuple) -> tuple[str, ...]:
    """Drop a leading interpreter so the spec's check and the model's command can
    be compared. The spec pins an absolute interpreter path; the model types
    ``python``; both describe the same check."""
    items = [str(item) for item in argv]
    if items and "python" in Path(items[0]).name.lower():
        items = items[1:]
    return tuple(items)


def check_matches(check_argv: list, observed_argv: list) -> bool:
    """True when an observed command is the spec's check (possibly wrapped)."""
    expected, observed = normalize_argv(check_argv), normalize_argv(observed_argv)
    if not expected or not observed:
        return False
    if expected == observed:
        return True
    # a wrapper (e.g. a shell or a runner) may execute the check as a suffix
    return len(expected) <= len(observed) and observed[-len(expected):] == expected


def observed_commands(observation_tool: str, data: dict) -> list[list]:
    """Every argv an executing observation actually ran."""
    if not isinstance(data, dict):
        return []
    if observation_tool == "run_tests":
        return [item.get("argv") for item in (data.get("results") or []) if isinstance(item, dict) and item.get("argv")]
    if observation_tool == "run_command":
        argv = data.get("argv")
        return [argv] if argv else []
    return []


def _normalized_value(value: object) -> object:
    value = getattr(value, "value", value)
    return value.upper() if isinstance(value, str) else value


def _bounded_text(value: object, limit: int) -> str:
    text = " ".join(str(value or "").split())
    if len(text) <= limit:
        return text
    marker = "...[clipped]..."
    available = max(2, limit - len(marker))
    head = available // 2
    tail = available - head
    return text[:head] + marker + text[-tail:]


def _feedback_exit_code(value: object) -> int | str | None:
    if value is None:
        return None
    rendered = str(value)
    if len(rendered) > _FEEDBACK_EXIT_CODE_CHARS:
        return _bounded_text(rendered, _FEEDBACK_EXIT_CODE_CHARS)
    try:
        return int(value)
    except (TypeError, ValueError):
        return rendered


def _result_passed(check, result: dict) -> bool | None:
    """Feedback uses the same declared-check evaluator as every Core gate."""
    from .contracts import Observation,ObservationStatus
    from .verifier import evaluate_check
    if result.get('status') is None and result.get('exit_code') is None:
        return None
    raw_status=_normalized_value(result.get('status'))
    if raw_status in ('PASS','PASSED'):raw_status='SUCCEEDED'
    if raw_status is None:
        raw_status='SUCCEEDED' if result.get('exit_code')==0 else 'FAILED'
    try:
        observation=Observation(invocation_id='feedback-projection',tool='run_tests',
            status=ObservationStatus(raw_status),exit_code=result.get('exit_code'),error_class=result.get('error_class'),
            data=dict(results=[result]),truncated=bool(result.get('truncated',False)))
    except (ValueError,TypeError):return None
    return evaluate_check(check,observation,True) is None


def _result_diagnostic(result: dict) -> str:
    data = result.get("data")
    data = data if isinstance(data, dict) else {}
    parts: list[str] = []
    error_class = _bounded_text(result.get("error_class"), _FEEDBACK_ERROR_CLASS_CHARS)
    stderr = _bounded_text(data.get("stderr"), _FEEDBACK_STREAM_CHARS)
    stdout = _bounded_text(data.get("stdout"), _FEEDBACK_STREAM_CHARS)
    if error_class:
        parts.append(f"error={error_class}")
    if stderr:
        parts.append(f"stderr={stderr}")
    if stdout:
        parts.append(f"stdout={stdout}")
    return _bounded_text(" | ".join(parts), MAX_VERIFICATION_FEEDBACK_DIAGNOSTIC_CHARS)


class VerificationDebt:
    """Per-run post-mutation verification obligation + I0 telemetry."""

    def __init__(self, spec: TaskSpec) -> None:
        self.spec = spec
        self.applicable_checks = [check for check in spec.verification_plan if check.applicable]

        self.mutated_files: list[str] = []
        self.mutation_tool_index: int | None = None
        self.last_mutation_tool_index: int | None = None
        self.last_verification_tool_index: int | None = None
        self.last_declared_verification_tool_index: int | None = None
        self._declared_verification_since_mutation = False
        self._verification_attempt_since_mutation = False
        # first verification of any kind recorded after the FIRST mutation
        self.first_verification_after_progress_tool_index: int | None = None

        # I0.2 telemetry
        self.mutations_since_last_verification = 0
        self.tools_since_last_mutation = 0
        self.tools_since_last_verification = 0
        self.reads_since_last_mutation = 0
        self.verification_runs_after_mutation = 0
        self.mutations_without_followup_verification = 0
        self.stale_verification_count = 0
        self.fresh_verification_passes = 0
        self.total_mutations = 0

        self.check_status: dict[str, str] = {check.check_id: STATUS_NOT_RUN for check in self.applicable_checks}
        self._latest_feedback: dict[str, dict] = {}

    # -- state ---------------------------------------------------------------

    @property
    def verification_debt_active(self) -> bool:
        return self.mutations_since_last_verification > 0

    # -- recording -----------------------------------------------------------

    def record(
        self,
        *,
        tool: str,
        status: str,
        data: dict,
        tool_index: int,
        affected_files: list[str] | None = None,
    ) -> None:
        """Single entry point: the runner calls this once per observation."""
        succeeded = status == "SUCCEEDED"
        if tool in MUTATION_TOOLS and succeeded:
            self._on_mutation(list(affected_files or []), tool_index)
            return
        if tool in VERIFICATION_TOOLS:
            self._on_verification(succeeded, data, tool_index)
            return
        if tool in READ_ONLY_TOOLS:
            self.reads_since_last_mutation += 1
            self.tools_since_last_mutation += 1
            self.tools_since_last_verification += 1
            return
        # other executing tools (run_command) are neither progress nor evidence
        self.tools_since_last_mutation += 1
        self.tools_since_last_verification += 1

    def _on_mutation(self, files: list[str], tool_index: int) -> None:
        if self.verification_debt_active:
            # the previous change was superseded before anything verified it
            self.mutations_without_followup_verification += 1
        for check_id, status in self.check_status.items():
            if status == STATUS_FRESH_PASS:
                # freshness invariant: an earlier PASS is not evidence about the
                # code that exists now
                self.check_status[check_id] = STATUS_STALE
                self.stale_verification_count += 1
        self.mutated_files = sorted(set(self.mutated_files) | {name for name in files if name})
        self.total_mutations += 1
        self.mutations_since_last_verification += 1
        self.tools_since_last_mutation = 0
        self.reads_since_last_mutation = 0
        self.last_mutation_tool_index = tool_index
        self._declared_verification_since_mutation = False
        self._verification_attempt_since_mutation = False
        if self.mutation_tool_index is None:
            self.mutation_tool_index = tool_index

    def _matching_results(self, data: dict) -> list[tuple[object, dict]]:
        results = data.get("results") if isinstance(data, dict) else None
        if not isinstance(results, list):
            return []
        matched: list[tuple[object, dict]] = []
        for result in results:
            if not isinstance(result, dict) or not result.get("argv"):
                continue
            for check in self.applicable_checks:
                if check_matches(check.argv, result["argv"]):
                    matched.append((check, result))
        return matched

    def _on_verification(self, passed: bool, data: dict, tool_index: int) -> None:
        matched = self._matching_results(data)
        self.last_verification_tool_index = tool_index
        self.tools_since_last_verification = 0
        after_mutation = self.last_mutation_tool_index is not None
        if after_mutation:
            self._verification_attempt_since_mutation = True
        if not self.applicable_checks:
            if passed:
                if after_mutation:
                    self.verification_runs_after_mutation += 1
                self.fresh_verification_passes += 1
                self.mutations_since_last_verification = 0
            return

        # A declared verification has run even when one of its checks fails. This
        # distinction keeps the next-turn wording truthful after partial/mixed runs.
        if matched:
            self.last_declared_verification_tool_index = tool_index
            self._declared_verification_since_mutation = after_mutation
            if after_mutation and self.first_verification_after_progress_tool_index is None:
                self.first_verification_after_progress_tool_index = tool_index
            if after_mutation:
                self.verification_runs_after_mutation += 1

        if not matched:
            return

        matches_by_check: dict[str, list[tuple[object, dict]]] = {}
        matches_by_result: dict[int, list[tuple[object, dict]]] = {}
        for check, result in matched:
            matches_by_check.setdefault(check.check_id, []).append((check, result))
            matches_by_result.setdefault(id(result), []).append((check, result))
        ambiguous_ids = {check_id for check_id, items in matches_by_check.items() if len(items) > 1}
        for items in matches_by_result.values():
            if len(items) <= 1:
                continue
            result_argv = normalize_argv(items[0][1]["argv"])
            # Exact duplicate declarations can intentionally share one result;
            # suffix-only/wrapper matches cannot prove which check ran.
            if not all(normalize_argv(check.argv) == result_argv for check, _ in items):
                ambiguous_ids.update(check.check_id for check, _ in items)

        passed_count = 0
        for check, result in matched:
            check_id = check.check_id
            if check_id in ambiguous_ids:
                continue
            check_passed = _result_passed(check, result)
            if check_passed is None:
                if "status" not in result and result.get("exit_code") is None:
                    # A malformed/incomplete result cannot update per-check state.
                    continue
                self.check_status[check_id] = STATUS_FAILED
                self._latest_feedback[check_id] = self._feedback_item(
                    check,
                    result,
                    status="FAIL",
                    diagnostic="ambiguous verification result; status and exit_code did not agree or were invalid",
                )
                continue
            self.check_status[check_id] = STATUS_FRESH_PASS if check_passed else STATUS_FAILED
            if check_passed:
                passed_count += 1
            self._latest_feedback[check_id] = self._feedback_item(check, result, status="PASS" if check_passed else "FAIL")
        for check_id in ambiguous_ids:
            check = next(check for check in self.applicable_checks if check.check_id == check_id)
            self.check_status[check_id] = STATUS_FAILED
            self._latest_feedback[check_id] = self._feedback_item(
                check,
                {},
                status="FAIL",
                diagnostic="ambiguous verification result; one result matched multiple checks or a check repeated",
            )
        self.fresh_verification_passes += passed_count

        # A subset pass is evidence for that subset only. Debt closes only when
        # every applicable declared check is fresh PASS.
        if all(status == STATUS_FRESH_PASS for status in self.check_status.values()):
            self.mutations_since_last_verification = 0

    @staticmethod
    def _feedback_item(check, result: dict, *, status: str, diagnostic: str | None = None) -> dict:
        return {
            "check_id": _bounded_text(check.check_id, _FEEDBACK_ID_CHARS),
            "status": status,
            "exit_code": _feedback_exit_code(result.get("exit_code")),
            "diagnostic": diagnostic if diagnostic is not None else _result_diagnostic(result),
            "criteria": [_bounded_text(item, _FEEDBACK_ID_CHARS) for item in check.criterion_ids[:_FEEDBACK_CRITERIA]],
        }

    # -- I0.1 render ---------------------------------------------------------

    def unverified_change_lines(self) -> list[str]:
        if not self.verification_debt_active:
            return []
        lines = ["Unverified changes:"]
        lines.extend(f"- {name}" for name in self.mutated_files)
        lines.append("")
        if self._declared_verification_since_mutation:
            lines.append("Verification has run since the latest mutation, but required checks remain failing or not yet fresh.")
        elif self._verification_attempt_since_mutation:
            lines.append("Verification was attempted since the latest mutation, but no declared check result could be associated; required checks remain failing or not yet fresh.")
        else:
            lines.append("No verification has run after the latest mutation.")
        return lines

    # -- I0.3 render ---------------------------------------------------------

    def pending_verification(self) -> list[dict]:
        rendered: list[dict] = []
        for check in self.applicable_checks:
            rendered.append(
                {
                    "check_id": check.check_id,
                    "command": " ".join(check.argv),
                    "criteria": list(check.criterion_ids),
                    "status": STATUS_LABEL[self.check_status[check.check_id]],
                }
            )
        return rendered

    # -- I0.4 render ---------------------------------------------------------

    def completion_readiness(self) -> dict:
        fresh_checks = [cid for cid, status in self.check_status.items() if status == STATUS_FRESH_PASS]
        unresolved_checks = [cid for cid, status in self.check_status.items() if status != STATUS_FRESH_PASS]
        fresh_criteria: list[str] = []
        for check in self.applicable_checks:
            if self.check_status[check.check_id] == STATUS_FRESH_PASS:
                fresh_criteria.extend(check.criterion_ids)
        fresh_criteria = sorted(set(fresh_criteria))
        all_criteria = [criterion.criterion_id for criterion in self.spec.success_conditions]
        return {
            "criteria_with_fresh_evidence": fresh_criteria,
            "criteria_still_missing": [cid for cid in all_criteria if cid not in fresh_criteria],
            "verification_fresh_pass": fresh_checks,
            "verification_stale_or_not_run": unresolved_checks,
            "latest_verification_feedback": self.latest_verification_feedback(),
        }

    def latest_verification_feedback(self) -> list[dict]:
        """Return bounded per-check feedback for Z4, never arbitrary test logs."""
        feedback: list[dict] = []
        for check in self.applicable_checks:
            item = self._latest_feedback.get(check.check_id)
            if item is None:
                continue
            rendered = dict(item)
            rendered["criteria"] = list(item["criteria"])
            rendered["freshness"] = STATUS_LABEL[self.check_status[check.check_id]]
            feedback.append(rendered)
        feedback.sort(key=lambda item: 0 if item["status"] == "FAIL" else 1)
        return feedback[:MAX_VERIFICATION_FEEDBACK_CHECKS]

    # -- I0.5 render ---------------------------------------------------------

    def convergence_directive(self) -> str | None:
        """Persistent Z4 directive while a mutation is unverified and exploration
        continues. No hard DENY -- this is a directive, not a gate."""
        if not self.verification_debt_active:
            return None
        if self.reads_since_last_mutation < CONVERGENCE_NUDGE_THRESHOLD:
            return None
        return CONVERGENCE_DIRECTIVE

    # -- I0.2 telemetry ------------------------------------------------------

    def telemetry(self) -> dict:
        return {
            "verification_debt_active": self.verification_debt_active,
            "mutated_files": list(self.mutated_files),
            "mutations_since_last_verification": self.mutations_since_last_verification,
            "tools_since_last_mutation": self.tools_since_last_mutation,
            "tools_since_last_verification": self.tools_since_last_verification,
            "reads_since_last_mutation": self.reads_since_last_mutation,
            "verification_runs_after_mutation": self.verification_runs_after_mutation,
            "mutations_without_followup_verification": self.mutations_without_followup_verification,
            "stale_verification_count": self.stale_verification_count,
            "fresh_verification_passes": self.fresh_verification_passes,
            "total_mutations": self.total_mutations,
            "mutation_tool_index": self.mutation_tool_index,
            "last_verification_tool_index": self.last_verification_tool_index,
            "last_declared_verification_tool_index": self.last_declared_verification_tool_index,
            "declared_verification_since_mutation": self._declared_verification_since_mutation,
            "verification_attempt_since_mutation": self._verification_attempt_since_mutation,
            "first_verification_after_progress_tool_index": self.first_verification_after_progress_tool_index,
            "progress_to_verification_delta": (
                self.first_verification_after_progress_tool_index - self.mutation_tool_index
                if self.first_verification_after_progress_tool_index is not None and self.mutation_tool_index is not None
                else None
            ),
            "check_status": dict(self.check_status),
            "convergence_nudge_threshold": CONVERGENCE_NUDGE_THRESHOLD,
        }
