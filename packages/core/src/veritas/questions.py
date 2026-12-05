"""Question and answer lifecycle (WP-06b).

The gap this closes
-------------------
``WAITING_FOR_INPUT`` was a state a run could enter and nothing could leave in a
controlled way: no question identity, no record of which input was the answer, and no
way to tell a second answer from a retry of the first. The source contract (v2
interface, section 4.4) names the missing entry point:

    answer_question(session_id, question_id, client_message_id, content) -> MessageReceipt

Three rules come with it, and each one is a refusal rather than a behaviour:

* a question belongs to one session, and an answer from another session is refused;
* a question may be answered once, and a repeat attempt is refused with
  ``QUESTION_CLOSED`` while the original answer stands;
* an expired question cannot be answered at all, and expiry is a state transition
  rather than a comparison somebody has to remember to make.

The meeting point of two rules, stated because it looks like a contradiction
--------------------------------------------------------------------------
"One answer per question, duplicates refused" and "the same idempotency key with the
same content returns the original receipt" meet on the retry of an answer. They do not
conflict once "duplicate" is read precisely:

    same key + same content    -> a RETRY. It returns the stored receipt; the question
                                  is not answered twice, because nothing is applied.
    any other request           -> a DUPLICATE ATTEMPT. ``QUESTION_CLOSED``; refused
                                  before the admission layer is consulted, so it
                                  cannot leave a record or an event behind.

That is why the replay shortcut below sits ABOVE the closed-state check. Putting it
below would make a client's retry fail with the one error that says "give up".

What this module is not
-----------------------
Not a prompt. It does not decide whether a question is worth asking, it does not
attach policy to an answer, and it does not resume anything -- resuming is the Core's,
and WP-06c is where answer/resume/steer exclusivity is wired. This module decides only
whether an answer is admissible and what receipt it produced.
"""

from __future__ import annotations

import time
from enum import Enum
from typing import Callable

from pydantic import ConfigDict, StrictFloat, StrictStr

from .admission import AdmissionLog, MessageKind, MessageReceipt, content_hash
from .contracts import StrictModel

QUESTIONS_SCHEMA_VERSION = "v1"


class QuestionState(str, Enum):
    OPEN = "OPEN"
    ANSWERED = "ANSWERED"
    CLOSED = "CLOSED"
    EXPIRED = "EXPIRED"


TERMINAL_STATES = (QuestionState.ANSWERED, QuestionState.CLOSED, QuestionState.EXPIRED)


class QuestionErrorCode(str, Enum):
    """Versioned refusal codes.

    The source contract names ``QUESTION_CLOSED`` among its versioned error enum and
    leaves the list open ("such as"), so the other three are additions with the same
    discipline: a stable, machine-comparable value that distinguishes REFUSAL from
    unavailability. Nothing here is a product fault -- every one of them is the Core
    correctly saying no.
    """

    QUESTION_UNKNOWN = "QUESTION_UNKNOWN"
    SESSION_MISMATCH = "SESSION_MISMATCH"
    QUESTION_EXPIRED = "QUESTION_EXPIRED"
    QUESTION_CLOSED = "QUESTION_CLOSED"


class QuestionError(RuntimeError):
    def __init__(self, code: QuestionErrorCode, message: str) -> None:
        super().__init__(message)
        self.code = code.value


class Answer(StrictModel):
    """The one answer a question accepts. The content itself is not stored."""

    model_config = ConfigDict(extra="forbid")

    client_message_id: StrictStr
    content_hash: StrictStr
    message_id: StrictStr
    answered_at: StrictStr


class Question(StrictModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: StrictStr = QUESTIONS_SCHEMA_VERSION
    question_id: StrictStr
    session_id: StrictStr
    question: StrictStr
    raised_at: StrictStr
    # Absolute, so a question's deadline cannot move when the policy around it changes.
    expires_at: StrictFloat | None = None
    state: QuestionState = QuestionState.OPEN
    answer: Answer | None = None
    closed_at: StrictStr | None = None
    close_reason: StrictStr | None = None


class QuestionBook:
    """The questions of one Core, plus the admission log their answers go through."""

    def __init__(
        self,
        *,
        admissions: AdmissionLog | None = None,
        clock: Callable[[], float] | None = None,
        default_ttl_s: float | None = None,
    ) -> None:
        self.admissions = admissions if admissions is not None else AdmissionLog(clock=clock)
        self._clock = clock or time.time
        self._default_ttl_s = default_ttl_s
        self._questions: dict[str, Question] = {}
        self._order: list[str] = []

    # -- reads -----------------------------------------------------------------

    def get(self, question_id: str) -> Question | None:
        """The question as of NOW: a due deadline is applied before it is returned."""
        question = self._questions.get(str(question_id))
        if question is None:
            return None
        self._refresh(question)
        return question

    def questions(self) -> list[Question]:
        return [self.get(question_id) for question_id in self._order]

    def open_for_session(self, session_id: str) -> list[Question]:
        return [
            question
            for question in self.questions()
            if question.session_id == str(session_id) and question.state is QuestionState.OPEN
        ]

    # -- raising ---------------------------------------------------------------

    def raise_question(
        self,
        session_id: str,
        question: str,
        *,
        ttl_s: float | None = None,
        question_id: str | None = None,
    ) -> Question:
        session_id = str(session_id).strip()
        if not session_id:
            raise QuestionError(QuestionErrorCode.SESSION_MISMATCH, "a question needs a session")
        if not isinstance(question, str) or not question.strip():
            raise QuestionError(QuestionErrorCode.QUESTION_UNKNOWN, "a question needs text")
        resolved_id = str(question_id) if question_id else f"q-{len(self._order) + 1}"
        if resolved_id in self._questions:
            raise QuestionError(
                QuestionErrorCode.QUESTION_CLOSED,
                f"question id {resolved_id!r} is already in use; ids are identities, not labels",
            )
        effective_ttl = ttl_s if ttl_s is not None else self._default_ttl_s
        now = self._clock()
        record = Question(
            question_id=resolved_id,
            session_id=session_id,
            question=question,
            raised_at=self._iso(now),
            expires_at=(now + float(effective_ttl)) if effective_ttl is not None else None,
        )
        self._questions[resolved_id] = record
        self._order.append(resolved_id)
        return record

    # -- answering -------------------------------------------------------------

    def answer_question(
        self,
        session_id: str,
        question_id: str,
        client_message_id: str,
        content: str,
    ) -> MessageReceipt:
        """Admit one answer, close the question, return the durable receipt.

        The order of the checks is the contract, not an implementation detail -- see
        the module docstring on why the replay shortcut precedes the closed check.
        """
        question = self.get(question_id)
        if question is None:
            raise QuestionError(QuestionErrorCode.QUESTION_UNKNOWN, f"no question {question_id!r}")

        # Session binding first: an answer addressed to someone else's question must
        # not be able to move that question's state, and must not learn whether it was
        # answerable.
        if question.session_id != str(session_id).strip():
            raise QuestionError(
                QuestionErrorCode.SESSION_MISMATCH,
                f"question {question_id!r} belongs to another session",
            )

        # A retry of the answer that landed: the contract says the original receipt,
        # and nothing is applied twice. The decision is still made by the ADMISSION
        # layer rather than here -- one rule, one place -- so the retry is recorded as
        # a replay in the audit trail instead of being quietly absorbed by this method.
        if question.state is QuestionState.ANSWERED and question.answer is not None:
            same_request = (
                question.answer.client_message_id == str(client_message_id).strip()
                and question.answer.content_hash == content_hash(content)
            )
            if same_request:
                return self.admissions.admit(
                    question.session_id, client_message_id, content, MessageKind.ANSWER
                )

        if question.state is QuestionState.EXPIRED:
            raise QuestionError(
                QuestionErrorCode.QUESTION_EXPIRED,
                f"question {question_id!r} expired before an answer arrived",
            )
        if question.state in TERMINAL_STATES:
            # There is no transition out of ANSWERED or CLOSED: a second, different
            # attempt is refused and the first answer stands unmodified.
            raise QuestionError(
                QuestionErrorCode.QUESTION_CLOSED,
                f"question {question_id!r} is {question.state.value} and accepts no further answer",
            )

        receipt = self.admissions.admit(question.session_id, client_message_id, content, MessageKind.ANSWER)
        question.answer = Answer(
            client_message_id=receipt.client_message_id,
            content_hash=receipt.content_hash,
            message_id=receipt.message_id,
            answered_at=receipt.admitted_at,
        )
        question.state = QuestionState.ANSWERED
        return receipt

    # -- closing ---------------------------------------------------------------

    def close_question(self, question_id: str, *, reason: str) -> Question:
        """Close an OPEN question. A terminal question has no transition out of it."""
        question = self.get(question_id)
        if question is None:
            raise QuestionError(QuestionErrorCode.QUESTION_UNKNOWN, f"no question {question_id!r}")
        if question.state in TERMINAL_STATES:
            raise QuestionError(
                QuestionErrorCode.QUESTION_CLOSED,
                f"question {question_id!r} is already {question.state.value}",
            )
        question.state = QuestionState.CLOSED
        question.closed_at = self._iso(self._clock())
        question.close_reason = str(reason)
        return question

    # -- internals -------------------------------------------------------------

    def _refresh(self, question: Question) -> None:
        """Apply a deadline that has passed. Idempotent, and the only writer of EXPIRED."""
        if question.state is not QuestionState.OPEN or question.expires_at is None:
            return
        if self._clock() >= question.expires_at:
            question.state = QuestionState.EXPIRED
            question.closed_at = self._iso(self._clock())
            question.close_reason = "expired"

    def _iso(self, seconds: float) -> str:
        from datetime import datetime, timezone

        return datetime.fromtimestamp(seconds, timezone.utc).isoformat(timespec="milliseconds")
