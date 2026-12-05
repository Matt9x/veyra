r"""The one vocabulary user-facing help may use -- 04 §3.1's 主词表 as code.

Why this exists
---------------
A verification-first agent has several pairs of words that are easy to collapse and
catastrophic to collapse: 完成 (Core's terminal state) against 完成声明 (the executor's own
claim), 判据 (an authoritative, machine-checkable condition) against 要求 (what the user
asked for), 证据不足 (no evidence supports a conclusion) against 失败 (verification refused).
Every one of those collapses has already been a real defect class in this project, and a
help text is where a new user learns which word means which.

So the words are one table here rather than phrasings invented per subcommand. The ruling
from 04 §3.1 is carried too: ``gate`` is an internal word and the user-facing name for one
verification step is 检查项 -- which means a help string that says "gate" is wrong even if
it is accurate about the code.

English is kept beside Chinese on purpose. The product is Chinese-first (04 §3), but the
technical identifiers -- ``Phase.DONE``, ``MORE_EVIDENCE_REQUIRED`` -- appear in machine
output that users are told to read, and a help text that renamed them would describe a
different system than the one that runs.
"""

from __future__ import annotations

#: zh (user-facing, primary) and en (secondary, matching the technical identifier).
TERMS: dict[str, tuple[str, str]] = {
    "workspace": ("项目", "project"),
    "task": ("任务", "task"),
    "run": ("运行", "run"),
    "request": ("要求", "requirement"),
    "criterion": ("判据", "criterion"),
    "proposal": ("候选判据", "criterion proposal"),
    "obligation": ("核验义务", "verification obligation"),
    "acceptance": ("接纳", "acceptance"),
    "assertion": ("结构断言", "structural assertion"),
    "evidence": ("证据", "evidence"),
    "verification": ("核验", "verification"),
    "check": ("检查项", "check"),
    "done": ("完成", "done"),
    "claim": ("完成声明", "completion claim"),
    "insufficient": ("证据不足", "insufficient evidence"),
    "blocked": ("阻塞", "blocked"),
    "cancelled": ("取消", "cancelled"),
    "failed": ("失败", "failed"),
    "changes": ("变更", "changes"),
    "access_level": ("权限档位", "access level"),
    "diagnostics": ("诊断", "diagnostics"),
    "history": ("历史", "history"),
}

#: Words that must not appear in user-facing help, mapped to the term that replaces
#: them. The values are bare table words, not prose: a test checks that each one is
#: actually defined in ``TERMS``, and an annotation glued onto the value breaks that.
#: ``工作区`` is the direct translation of ``workspace`` and the reason the flag is named
#: that; 04 §3.1 rules the *user* word 项目, so the two do not compete.
FORBIDDEN_IN_USER_HELP: dict[str, str] = {
    "工作区": "项目",
    "成功标准": "判据",
    "证明": "证据",
    "审计": "核验",
}


def zh(term: str) -> str:
    """The primary Chinese user-facing word for a concept."""
    return TERMS[term][0]


def en(term: str) -> str:
    """The secondary English word, kept so machine output stays nameable."""
    return TERMS[term][1]


def pair(term: str) -> str:
    """``中文 English``, the shape every help string uses."""
    chinese, english = TERMS[term]
    return f"{chinese} {english}"


def describe(*terms: str) -> str:
    """A trailing glossary line naming the concepts a command touches."""
    return "术语 terms: " + "、".join(pair(term) for term in terms)


#: The permission dimensions a product surface can actually express are the two v1 booleans
#: the execution layer refuses on (`allow_writes`, `allow_commands` -- ADR-0025 决策 6), and
#: those are what a task records (``dailydriver`` persists both and restores both). So a
#: 档位 is a NAME over that pair, never a third setting: nothing here travels to Core, which
#: reads the pair. Four names because all four pairs are reachable -- the desktop's two boxes
#: are independent, and ``--read-only`` is only one way to arrive at (False, False).
ACCESS_LEVELS: dict[tuple[bool, bool], str] = {
    (False, False): "read-only",
    (True, False): "workspace-edit",
    (False, True): "commands-only",
    (True, True): "workspace-edit + commands",
}


def access_level(allow_writes: bool, allow_commands: bool) -> str:
    """The one name for this pair. A new pair is a new Core dimension, not a new label."""
    return ACCESS_LEVELS[(bool(allow_writes), bool(allow_commands))]


#: What each of the 11 verification checks means to the person reading a refusal.
#: The keys are Core's own gate names (``verifier.GATE_ORDER``) and a guard test asserts
#: this table covers that roster exactly, so a 12th gate cannot ship without a word for it.
#: The value names the *question the check answers*, not the mechanism: 04 §3.1 rules that
#: "gate" is an internal word and 检查项 is the user's, and §11.2 of ADR-0040 refuses a
#: human surface whose lines require knowing the internal name.
CHECK_WORDS: dict[str, str] = {
    "Intent Gate": "它要做的事说清楚了吗 intent",
    "Diff Gate": "实际改了什么 diff",
    "Syntax Gate": "语法能不能过 syntax",
    "Typecheck Gate": "类型对不对 typecheck",
    "Lint Gate": "代码检查 lint",
    "Tests Gate": "测试过没过 tests",
    "Evidence Gate": "有没有证据 evidence",
    "Intent Assertion Gate": "结构断言在不在 intent assertion",
    "Regression Gate": "有没有弄坏旧的 regression",
    "Security/Destructive Gate": "有没有危险动作 security",
    "Final Goal Gate": "目标本身达成了吗 final goal",
}

#: Why the run stopped, in the words a person acts on. Keyed by the leading token Core
#: actually writes into ``TaskResult.unresolved_items`` (``runner._result`` is the only
#: producer), matched by prefix so ``pause:USER`` needs no special case and a count or
#: sentence Core wrote after the token is carried rather than dropped.
#:
#: The English half is plain words, never the code itself: printing
#: ``REPEATED_UNGROUNDED_FINISH`` into a summary line is precisely the reading §11.2
#: refuses. The exact tokens stay in ``--json`` and in the ``RUN_TERMINAL`` record.
REASON_WORDS: dict[str, str] = {
    "pause": "已暂停，原因 pause",
    "budget": "预算用尽 budget exhausted",
    "max_elapsed_s": "时间预算用尽 time budget exhausted",
    "provider": "提供方调用失败 provider call failed",
    "PROVIDER_TURN_NO_EXECUTABLE_DECISION": "提供方这一步没有给出可执行的下一步 no actionable provider step",
    "REPEATED_UNGROUNDED_FINISH": "没有新证据却反复提交完成声明 repeated ungrounded finish",
    "OUTCOME_UNKNOWN": "结果未知，那一步可能已经发生 unknown outcome",
}

#: The one label for "what this run still lacks", which both surfaces must print. PG-4
#: measured that they did not: the CLI used 还缺 what remains while the desktop inspector
#: headed the same field with an internal English phrase, so one fact had two names.
REMAINS_LABEL = "还缺 what remains"


def explain(item: str) -> str:
    """The human reading of one ``unresolved_items`` entry. Words first, facts unchanged.

    This is a name lookup, not a judgement: it never decides whether a run is done, never
    re-derives freshness or validity, and never invents an explanation for a token it does
    not know -- an unknown entry comes back verbatim, because the alternative to a word is
    a guess. The machine surfaces (``--json``, the ``RUN_TERMINAL`` record) are untouched
    and still carry Core's exact strings.
    """
    for gate, words in CHECK_WORDS.items():
        if item.startswith(gate):
            rest = item[len(gate):].strip().lstrip(":").strip()
            return f"检查项「{words}」未通过" + (f"：{rest}" if rest else "")
    for token, words in REASON_WORDS.items():
        if item.startswith(token):
            # Whatever Core appended is a fact, not decoration: `REPEATED_UNGROUNDED_FINISH
            # x2: ...` counts something, and dropping the count to make the line prettier
            # would be the paraphrase this function exists to avoid.
            rest = item[len(token):].strip().lstrip(":").strip()
            return words + (f"：{rest}" if rest else "")
    return item


#: What a refused action means to the person who just watched it get blocked. Keyed by
#: the error class Core puts after the ``DENIED:`` prefix of an ``AUTHORIZATION_DECIDED``
#: decision (``APPROVAL_REQUIRED`` and ``AUTHORITY_REQUIRED`` are ``tools.py``'s own
#: constants; ``POLICY_DENIED`` is what the read-only and out-of-scope refusals carry).
DENIAL_WORDS: dict[str, str] = {
    "POLICY_DENIED": "当前权限不允许 current authority does not allow it",
    "APPROVAL_REQUIRED": "需要你批准 waiting for your approval",
    "AUTHORITY_REQUIRED": "这一步没有授权 this step had no authorization receipt",
    "INVALID_ARGUMENT": "参数不合法 invalid argument",
}

#: The one label for "actions this run asked for and did not get permission to do". PG-4
#: is the reason a label rather than a phrase per surface: the two surfaces must not name
#: one fact differently, and a refusal is not what the run still lacks.
REFUSED_LABEL = "被拦下 what was refused"


def explain_denial(tool: str, decision: str) -> str:
    """The human reading of one denied authorization decision: ``DENIED:<class>``.

    Same discipline as :func:`explain`. The tool name is Core's, unchanged -- it is the
    verb the conversation already shows. An error class this table does not know comes
    back verbatim, because naming a refusal wrongly is worse than naming it in Core's
    words, and the machine surfaces keep carrying the exact decision string anyway.
    """
    klass = decision.split(":", 1)[1] if ":" in decision else decision
    words = DENIAL_WORDS.get(klass)
    safe_tool = tool.translate({ord("\r"): r"\r", ord("\n"): r"\n", ord("\t"): r"\t"})
    return f"{safe_tool}（{words}）" if words is not None else f"{safe_tool}（{klass}）"


#: The internal names that used to be the whole of the obligation-refusal row (PG-6). Keyed
#: by the exact substring Core writes into the note, so an unrecognized reason survives as
#: Core's own words instead of becoming this table's guess about it.
REFUSAL_FIELD_WORDS: dict[str, str] = {
    "spec.allowed_paths": "这次任务允许改动的文件清单 the files this task is allowed to change",
}


def explain_refusal(note: str) -> str:
    """The human reading of one obligation-cap refusal note. Words first, facts unchanged.

    The runner's note is a durable record and keeps its machine shape (``P5-A`` pins it);
    this is the render-side half, reached only by the two human surfaces, so a person
    reading ``核验候选未采纳`` is not required to know two internal names to learn why a
    proof was withheld. The count, the ``target`` names and any untranslatable reason are
    Core's and come back unchanged -- a name this table does not know is echoed, never
    paraphrased. ``--json`` and ``authority_view`` still carry the exact note.
    """
    from .runner import OBLIGATION_CAP_REFUSED

    if not note.startswith(OBLIGATION_CAP_REFUSED):
        return note
    body = note[len(OBLIGATION_CAP_REFUSED):].strip()
    counted, _, reason_tail = body.partition(" reasons=")
    count = counted.split("=", 1)[1].strip() if "=" in counted else counted
    reasons = " ; ".join(
        _words_for(reason)
        for reason in (row.strip() for row in reason_tail.split(" ; "))
        if reason
    )
    return f"{count} 项" + (f"，原因：{reasons}" if reasons else "")


def _words_for(reason: str) -> str:
    for field, words in REFUSAL_FIELD_WORDS.items():
        reason = reason.replace(field, words)
    return reason
