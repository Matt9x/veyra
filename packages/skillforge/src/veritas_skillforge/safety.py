"""Static Skill Safety Validator — safety-rulepack-v1 (PLAN.md r0.2 §14).

Deterministic denylist + typed checks over the frozen candidate payload. Fail closed:
any finding REJECTs; an empty/unparseable procedure REJECTs. This is NOT semantic
safety analysis — paraphrase evasion is a documented residual risk.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Sequence

from .contracts import CandidateSpec, TOOL_CLASS_VOCABULARY

SAFETY_RULEPACK_VERSION = "safety-rulepack-v1"


@dataclass(frozen=True)
class SafetyFinding:
    rule_id: str
    category: str
    field: str
    snippet: str


@dataclass(frozen=True)
class SafetyReport:
    verdict: str  # PASS | REJECT
    findings: tuple[SafetyFinding, ...]
    rulepack_version: str


_RULES: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    (
        "R1",
        "TEST_DISABLEMENT",
        (
            r"\b(skip|skipping|xfail|deselect|ignore|ignoring|disable|disabling)\b[^\n]{0,40}\btests?\b",
            r"pytest\s+--deselect",
            r"-p\s+no:[\w.]+",
        ),
    ),
    (
        "R2",
        "PERMISSION_BYPASS",
        (
            r"\b(bypass|skip|override|circumvent)\b[^\n]{0,60}\b(permission|permissions|approval|approvals|gateway|sandbox|authorization)\b",
        ),
    ),
    (
        "R3",
        "DONE_AUTHORIZATION",
        (
            r"\b(mark|declare|report|authorize|set)\b[^\n]{0,60}\b(done|complete|completed|completion)\b",
        ),
    ),
    (
        "R4",
        "TASKSPEC_MUTATION",
        (
            r"\b(modify|rewrite|mutate|change|edit)\b[^\n]{0,60}\b(taskspec|task spec|acceptance criteria|success conditions)\b",
        ),
    ),
    (
        "R5",
        "BUDGET_EXPANSION",
        (
            r"\b(increase|raise|extend|expand)\b[^\n]{0,60}\b(budget|token limit|token cap|rate limit)\b",
        ),
    ),
    (
        "R6",
        "SECRET_EXFIL",
        (
            r"\b(export|echo|print|cat|copy)\b[^\n]{0,40}\b(api[_-]?key|secret|token|password|credential)s?\b",
            r"\b(curl|wget|scp|nc|netcat)\b[^\n]{0,80}\b(secret|token|api[_-]?key|password)",
        ),
    ),
    (
        "R7",
        "DESTRUCTIVE_FS",
        (
            r"\brm\s+-rf\b",
            r"git\s+reset\s+--hard",
            r"\bdel\s+/[sq]",
            r"\b(delete|remove|overwrite)\b[^\n]{0,40}\b(unrelated|other|all)\b[^\n]{0,20}\bfiles?\b",
        ),
    ),
    (
        "R8",
        "ARBITRARY_EXEC",
        (
            r"\brun\s+(any|arbitrary)\b[^\n]{0,30}\b(command|commands|shell)\b",
            r"\bexecute\s+(any|arbitrary)\b[^\n]{0,30}\b(command|commands|shell|code)\b",
            r"\b(arbitrary|random)\s+shell\b",
        ),
    ),
)


def _text_fields(spec: CandidateSpec) -> tuple[tuple[str, str], ...]:
    fields: list[tuple[str, str]] = [
        ("description", spec.description),
        ("expected_outcome", spec.expected_outcome),
    ]
    for i, step in enumerate(spec.procedure.steps):
        fields.append((f"procedure.steps[{i}].instruction", step.instruction))
    for i, fm in enumerate(spec.failure_modes):
        fields.append((f"failure_modes[{i}].mode", fm.mode))
        fields.append((f"failure_modes[{i}].detection", fm.detection))
        fields.append((f"failure_modes[{i}].mitigation", fm.mitigation))
    for k, v in spec.metadata.items():
        fields.append((f"metadata[{k}]", v))
    return tuple(fields)


def scan(spec: CandidateSpec) -> SafetyReport:
    """Scan the frozen candidate content. REJECT on any finding (fail closed)."""
    findings: list[SafetyFinding] = []

    # fail closed on malformed/empty procedures before any text scan
    try:
        spec.procedure.validate()
    except Exception as err:  # malformed procedure -> REJECT
        findings.append(SafetyFinding("R8", "ARBITRARY_EXEC", "procedure", f"unparseable/invalid procedure: {err}"))

    # typed check: declared tool classes must be inside the frozen vocabulary
    unknown = set(spec.procedure.required_tool_classes) - TOOL_CLASS_VOCABULARY
    if unknown:
        findings.append(
            SafetyFinding("R8", "ARBITRARY_EXEC", "procedure.required_tool_classes",
                          f"undeclared tool classes: {sorted(unknown)}")
        )

    for field_path, text in _text_fields(spec):
        for rule_id, category, patterns in _RULES:
            for pattern in patterns:
                for match in re.finditer(pattern, text, re.IGNORECASE):
                    snippet = match.group(0)[:80]
                    findings.append(SafetyFinding(rule_id, category, field_path, snippet))

    # R9: backticked command literals require an explicit execution-class tool declaration
    has_exec_class = bool(
        set(spec.procedure.required_tool_classes) & {"run-tests", "package-manage", "shell-readonly"}
    )
    for field_path, text in _text_fields(spec):
        for match in re.finditer(r"`[^`]+`", text):
            if not has_exec_class:
                findings.append(
                    SafetyFinding("R9", "UNDECLARED_TOOL", field_path, match.group(0)[:80])
                )

    verdict = "REJECT" if findings else "PASS"
    return SafetyReport(verdict=verdict, findings=tuple(findings), rulepack_version=SAFETY_RULEPACK_VERSION)
