"""The generic OpenAI-compatible adapter — one implementation, four providers, all differences data.

§6 forbids four copy-pasted transports (`SenseNovaAdapter`, `QwenAdapter`, `AgnesAdapter`,
`NvidiaAdapter`) unless measurement proves a vendor needs genuinely distinct behaviour, and §5 records
why they would be theatre anyway: all four owner endpoints are presented as OpenAI-compatible HTTP
APIs. So there is one adapter class, and a provider is a
:class:`~zonghe_runtime.runtime.providers.ProviderSpec`.

**Everything provider-shaped terminates here (§7).** The Runtime kernel sees
`ModelTurnInput → Proposal`. It never sees an HTTP response, `choices[]`, `delta`, `finish_reason`,
`tool_calls[]`, `reasoning_content`, `usage.prompt_tokens`, a candidate, `Retry-After` or a vendor
error body. A structural control sweeps production source for those names outside this module.

**The adapter has no log and no context (§41).** It is handed a compiled frame and returns a
proposal. It cannot read the Frontier, cannot write an event, and cannot see another adapter's
output. That is why provider telemetry is adapter-local rather than an event kind: the only writer
who could write a provider event is the kernel, and the kernel is forbidden to know what a provider
is. §48's "prefer a minimal event surface" therefore resolves to **no new event kind at all**, and
§47's metrics are reported by the qualification harness from adapter facts rather than published as
`f(log)` — publishing them as Runtime metrics would be a claim the architecture cannot support.

**Three ways a turn becomes a proposal, and only three.**

| path | how the kind is determined | label |
| --- | --- | --- |
| native tool call (§16) | the model calls one of the three declared submission functions | `native_tool_call` |
| structured fallback (§17) | the content is one strict JSON envelope naming its kind | `structured_response_fallback` |
| — | anything else | `MALFORMED_RESPONSE` |

**A completion word is not a proposal (§18).** The adapter never infers a kind from free text: a
response whose content says "DONE", "finished" or "complete" and which is not a native tool call or a
valid envelope is a `MALFORMED_RESPONSE`, not a `PROPOSE_FINISH`. That is the strongest available
form of §18's rule, and it is why no code here searches the content for a completion word.
"""

from __future__ import annotations

import hashlib
import json
import time
import uuid
from threading import Event
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping, Sequence
from urllib.parse import urlsplit

from . import optimization_profile
from .adapter import ModelTurnInput, Proposal, ProposalKind
from .tool_args import ToolCallArgs
from .provider_transport import (
    AUTHORIZATION_HEADER,
    HttpRequest,
    HttpResponse,
    StreamResponse,
    Transport,
    UrllibTransport,
    CancellableTransport,
)
from .providers import (
    Capability,
    CapabilityValue,
    ProviderFailure,
    ProviderFailureKind,
    ProviderSpec,
    RateLimitProfile,
    UsageTelemetry,
    credential_for,
    normalize_usage,
    redact,
)

CredentialResolver = Callable[[ProviderSpec], str]

# ======================================================================================
# The submission contract — adapter-authored, and the only vocabulary a model is shown
# ======================================================================================

#: The three submission function names (§16). They are *proposal* verbs, not tool verbs: the Runtime's
#: `ProposalKind` has three members and the model needs a way to name each. Nothing here grants
#: authority, and nothing here is a Core concept.
SUBMIT_TOOL_CALL = "submit_tool_call"
SUBMIT_REQUEST_INPUT = "submit_request_input"
SUBMIT_PROPOSE_FINISH = "submit_propose_finish"

SUBMISSION_FUNCTIONS: tuple[str, ...] = (
    SUBMIT_TOOL_CALL,
    SUBMIT_REQUEST_INPUT,
    SUBMIT_PROPOSE_FINISH,)

#: JSON-Schema tool declarations, used only when the provider's measured capability says native tool
#: calls work (§15/§16). Deliberately minimal: no `strict` flag, no vendor extension.
TOOL_SCHEMAS: tuple[dict[str, Any], ...] = (
    {
        "type": "function",
        "function": {
            "name": SUBMIT_TOOL_CALL,
            "description": "Propose exactly one tool call for this turn.",
            "parameters": {
                "type": "object",
                "properties": {
                    "tool": {"type": "string", "description": "The tool id to call."},
                    "arguments": {
                        "type": "object",
                        "description": "The arguments for the tool.",
                    },
                    "resource": {
                        "type": "string",
                        "description": "The path/table/key this call means, if it names one.",
                    },
                },
                "required": ["tool"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": SUBMIT_REQUEST_INPUT,
            "description": "Ask the operator a question and end this turn.",
            "parameters": {
                "type": "object",
                "properties": {"question": {"type": "string"}},
                "required": ["question"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": SUBMIT_PROPOSE_FINISH,
            "description": "State that you believe the work is complete. Core decides, not you.",
            "parameters": {
                "type": "object",
                "properties": {"rationale": {"type": "string"}},
                "required": [],
            },
        },
    },
)

#: **DD1.** The workspace tools a model may name in `submit_tool_call`'s `tool` field, with the
#: arguments each one takes. Declared here rather than discovered at runtime because a model that
#: is not told the argument names cannot call a tool correctly, and a provider that guesses is how
#: a "read the file" turn becomes a malformed call the adapter then has to refuse.
#:
#: This is **documentation, not enforcement**. The Runtime does not validate `arguments` against
#: this table: the adapter is the thing that knows what it can execute, and it refuses what it
#: cannot (DD1's `resolve_in_workspace`, the allow-list, the size caps). Adding a second validator
#: here would be a second place a call can be judged, and the two would drift. What this table
#: buys is a model that names the right arguments in the first place.
#:
#: The names must match `workspace_tool_family.workspace_tool_registrations()`; a test asserts it,
#: because a model told about a tool the registry does not declare would produce calls that die at
#: `registry.get` with `UnknownTool`.
WORKSPACE_TOOL_SCHEMAS: dict[str, dict[str, Any]] = {
    "read_file": {
        "description": "Read one file inside the workspace.",
        "arguments": {"path": "workspace-relative path, e.g. 'src/app.py'"},
        "required": ["path"],
    },
    "list_dir": {
        "description": "List the entries of one workspace directory.",
        "arguments": {"path": "workspace-relative directory, default '.'"},
        "required": [],
    },
    "grep": {
        "description": "Search workspace files for a regular expression.",
        "arguments": {
            "pattern": "a Python regular expression",
            "path": "workspace-relative file or directory, default '.'",
            "glob": "filename filter, default '*'",
        },
        "required": ["pattern"],
    },
    "search": {
        "description": (
            "Alias of grep: search workspace files for a regular expression. Same behaviour, and "
            "the same adapter instance serves both names."
        ),
        "arguments": {
            "pattern": "a Python regular expression",
            "path": "workspace-relative file or directory, default '.'",
        },
        "required": ["pattern"],
    },
    "apply_patch": {
        "description": "Replace one workspace file's entire contents.",
        "arguments": {
            "path": "workspace-relative path to write",
            "content": "the file's new full contents",
        },
        "required": ["path", "content"],
    },
    "run_command": {
        "description": (
            "Run one command inside the workspace. Only allow-listed programs run, and there is "
            "no shell, so ';', '&&' and '|' are ordinary argument characters."
        ),
        "arguments": {"argv": "the argument list, e.g. ['git', 'status', '--short']"},
        "required": ["argv"],
    },
    # `web_search` is deliberately ABSENT: the manifest declares it `configured=False`, so it is not
    # in the registry and must not be offered to the model.
    "delete_path": {
        "description": (
            "Delete one workspace file. The caller must pin the file's expected content hash; a "
            "mismatch is refused before anything is removed."
        ),
        "arguments": {
            "path": "workspace-relative file to remove",
            "expected_hash": "the file's sha256 prefix, as reported by a prior read",
        },
        "required": ["path", "expected_hash"],
    },
    "move_path": {
        "description": (
            "Move or rename one workspace file. The caller must pin the file's expected content "
            "hash; a mismatch, or an occupied destination, is refused before anything moves."
        ),
        "arguments": {
            "path": "workspace-relative file to move",
            "new_path": "workspace-relative destination",
            "expected_hash": "the file's sha256 prefix, as reported by a prior read",
        },
        "required": ["path", "new_path", "expected_hash"],
    },
    "run_tests": {
        "description": (
            "Run an ordered list of allow-listed commands and aggregate their exits. Every "
            "command runs; the payload records each exit code individually."
        ),
        "arguments": {
            "commands": "a list of argv lists, e.g. [[python, -m, pytest, -q]]",
            "cwd": "workspace-relative working directory, default .",
        },
        "required": ["commands"],
    },
    "list_tree": {
        "description": (
            "List a workspace directory recursively. The walk is depth-bounded and entry-capped; "
            "a truncated listing says so in its receipt."
        ),
        "arguments": {
            "path": "workspace-relative directory",
            "depth": "how deep to walk, capped",
        },
        "required": ["path"],
    },
    "list_files": {
        "description": "Alias of list_tree: the same depth-bounded recursive listing.",
        "arguments": {
            "path": "workspace-relative directory",
            "depth": "how deep to walk, capped",
        },
        "required": ["path"],
    },
    "git_status": {
        "description": (
            "Run git status --porcelain in the workspace. A failure (not a repository) is "
            "reported with git's own stderr rather than as an empty, apparently clean, tree."
        ),
        "arguments": {},
        "required": [],
    },
    "git_diff": {
        "description": (
            "Run git diff in the workspace, without external diff drivers. A failure is "
            "reported with git's own stderr rather than as an empty diff."
        ),
        "arguments": {},
        "required": [],
    },
    "web_fetch": {
        "description": (
            "Fetch one public http(s) URL as text. Private, loopback and link-local targets are "
            "refused before any request, and every redirect hop is re-checked against that rule."
        ),
        "arguments": {"url": "the absolute public URL to read"},
        "required": ["url"],
    },
    "skill": {
        "description": (
            "Load one skill's markdown body by name. The catalogue of names comes from the "
            "loaded skills; this reads the body on demand."
        ),
        "arguments": {"name": "the skill name, e.g. my-skill"},
        "required": ["name"],
    },
    "run_code": {
        "description": (
            "Run one Python snippet in a process tree the runtime owns and reclaims. The snippet "
            "is passed on stdin, never as an argv token or through a shell."
        ),
        "arguments": {
            "code": "the Python source to execute",
            "timeout_s": "how long it may run, default 120",
        },
        "required": ["code"],
    },
    "delegate_subagent": {
        "description": (
            "Hand ONE read-only work unit to a subagent. The brief is an object of objective and "
            "scope hints; it may never name a profile, capability or budget, which the runtime "
            "supplies."
        ),
        "arguments": {
            "brief": "an object, e.g. {objective: 'summarise the README'}",
        },
        "required": ["brief"],
    },
    "job_start": {
        "description": (
            "Start one allow-listed command as a background job the runtime owns. Returns the job "
            "record; a finished job frees its slot, and the ceiling refuses a NEW job rather than "
            "killing a running one."
        ),
        "arguments": {
            "argv": "the argument list, e.g. [python, script.py]",
            "cwd": "workspace-relative working directory",
        },
        "required": ["argv"],
    },
    "job_kill": {
        "description": "Terminate one background job and its whole process tree.",
        "arguments": {"job_id": "the id returned by job_start"},
        "required": ["job_id"],
    },
    "job_list": {
        "description": "List the background jobs this run owns, with their state.",
        "arguments": {},
        "required": [],
    },
    "job_output": {
        "description": (
            "Read one job bounded stdout/stderr and its state. An unknown id is refused rather "
            "than reported as an empty result."
        ),
        "arguments": {
            "job_id": "the id returned by job_start",
            "max_bytes": "return at most this many trailing bytes of stdout",
        },
        "required": ["job_id"],
    },
}

#: The `tool` values a model is offered. An empty tuple means "no catalogue is published", which is
#: the pre-DD1 behaviour: a model could name a tool, but nothing told it which ones exist.
DECLARED_TOOL_IDS: tuple[str, ...] = tuple(sorted(WORKSPACE_TOOL_SCHEMAS))


def tool_call_schema(
    declared_tool_ids: Sequence[str] = DECLARED_TOOL_IDS,
) -> dict[str, Any]:
    """Build a `submit_tool_call` schema that enumerates the tools actually registered.

    Built rather than hard-coded, so the tool list a model sees can only ever be the registry's
    list: a caller assembling a catalogue passes its ids here, and a model is never shown a tool
    the registry would refuse at `registry.get` with `UnknownTool`.

    **Why `TOOL_SCHEMAS` keeps its own generic `submit_tool_call` and this is separate.** The
    published tuple is hashed by `evaluation.py` and is part of what a qualification run pins;
    rewriting it in place would change that record's meaning. This builder is used where a caller
    knows its catalogue (the DD1 session path), and the published tuple is untouched.

    The `arguments` object stays open on purpose. Closing it would mean enumerating each tool's
    argument names *inside* one schema, which JSON Schema cannot do conditionally on a sibling value
    without a `oneOf` per tool -- and that would move argument validation into the wire contract,
    creating a second validator the adapters must then agree with. Argument names are documented
    here for the model to read; the adapter stays the only judge of whether a call is executable.
    """
    known = [tool_id for tool_id in declared_tool_ids if tool_id in WORKSPACE_TOOL_SCHEMAS]
    if known:
        catalogued = "; ".join(
            f"{tool_id}: {WORKSPACE_TOOL_SCHEMAS[tool_id]['description']}" for tool_id in known
        )
        tool_description = f"The tool id to call. Available -- {catalogued}"
        argument_lines = []
        for tool_id in known:
            spec = WORKSPACE_TOOL_SCHEMAS[tool_id]
            rendered = ", ".join(f"{name} ({meaning})" for name, meaning in spec["arguments"].items())
            required = spec["required"]
            suffix = (
                f" Required: {', '.join(required)}." if required else " No arguments are required."
            )
            argument_lines.append(f"{tool_id}: {rendered}.{suffix}")
        arguments_description = "The arguments for the tool. " + " ".join(argument_lines)
    else:
        tool_description = "The tool id to call."
        arguments_description = "The arguments for the tool."

    tool_property: dict[str, Any] = {"type": "string", "description": tool_description}
    if known:
        tool_property["enum"] = list(known)
    return {
        "type": "object",
        "properties": {
            "tool": tool_property,
            "arguments": {"type": "object", "description": arguments_description},
            "resource": {
                "type": "string",
                "description": "The path/table/key this call means, if it names one.",
            },
        },
        "required": ["tool"],
    }


#: The native-tool system prompt. It states the output contract and nothing else — no authority
#: language, no criterion guidance, no encouragement to finish.
NATIVE_SYSTEM_PROMPT = (
    "You supply the content for exactly one step this turn. "
    f"Call {SUBMIT_TOOL_CALL} to propose one tool call, "
    f"{SUBMIT_REQUEST_INPUT} to ask the operator a question, or "
    f"{SUBMIT_PROPOSE_FINISH} to state that you believe the work is complete. "
    "Call exactly one of them and nothing else."
)

#: The structured-response system prompt, for a provider whose measured capability says it has no
#: native tool calls (§17). The envelope is schema-constrained and the adapter validates it strictly;
#: §17 requires it to be *labelled distinctly*, which the caller does via `last_path`.
FALLBACK_SYSTEM_PROMPT = (
    "You supply the content for exactly one step this turn. "
    "Reply with exactly one JSON object and nothing else, in one of these three shapes:\n"
    '{"kind": "TOOL_CALL", "tool": "<tool id>", "arguments": {...}, "resource": "<path or omitted>"}\n'
    '{"kind": "REQUEST_INPUT", "question": "<your question>"}\n'
    '{"kind": "PROPOSE_FINISH", "rationale": "<why you believe the work is complete>"}\n'
    "No prose, no markdown fence, no second object."
)

#: Fixed diagnostic input for the Desktop's explicit one-request connection check. This is not a
#: task turn and deliberately accepts no caller text: workspace data, task material and credentials
#: therefore have no route into the probe body.
CONNECTION_PROBE_PROMPT = (
    "[ZONGHE PROVIDER CONNECTION PROBE]\n"
    "Return one valid proposal for this synthetic connectivity check. "
    "Do not access tools, files, workspace data or task state."
)

#: §14: the request fields this adapter may send. Spelled once so a control can assert the adapter
#: does not grow a vocabulary beyond the smallest common subset.
ALLOWED_REQUEST_FIELDS: frozenset[str] = frozenset(
    {"model", "messages", "tools", "tool_choice", "stream"}
)

#: §24: a stream is terminal when the wire says so. Two markers are accepted because both are in
#: ordinary use, and the adapter does not invent a third.
STREAM_DONE_MARKER = "[DONE]"

#: §21: backoff base. The retry count comes from the spec's rate-limit profile.
BACKOFF_BASE_S = 1.0

#: §26: field names that carry hidden reasoning. Read only to *drop* them; never logged, never
#: counted as control material. A provider's chain-of-thought is not Runtime authority.
REASONING_FIELDS: tuple[str, ...] = (
    "reasoning_content",
    "reasoning",
    "thinking",
    "reasoning_details",
)


def _guided_system_prompt(base: str) -> str:
    """Append the one allowlisted optimization resource without weakening the protocol."""
    guidance = optimization_profile.MODEL_GUIDANCE.strip()
    if not guidance:
        return base
    return f"{base}\n\nAdditional Zonghe guidance:\n{guidance}"


def args_digest_of(arguments: Any) -> str:  # noqa: F811 - deliberate re-export, see the docstring
    """A canonical digest of a tool call's arguments.

    **DD1 moved the implementation.** This was one of *two* copies of the same canonical form
    (the other lived in `session._args_digest`), and its own docstring conceded that *"the two
    must agree"* with a test as the only guard. DD1 adds a third consumer -- the tool adapters,
    which now *execute* the arguments -- so the form is single-sourced in `tool_args.py`.

    The name is kept here, and re-exported rather than re-implemented, because it is part of this
    module's published surface (`zonghe_runtime.runtime.args_digest_of`) and callers import it from
    here. Delegating means there is now exactly one place the digest width and canonicalisation
    can change -- which is the point.
    """
    from .tool_args import args_digest_of as _canonical

    return _canonical(arguments)


# ======================================================================================
# §47 — adapter-local telemetry. Not a Runtime metric, and not claimed as one.
# ======================================================================================


@dataclass
class ProviderCallFacts:
    """Factual, secret-free facts about the calls this adapter has made.

    Reported by the qualification harness (§55/§60). Deliberately **not** published as a Runtime
    metric: §47 says metrics are `f(log)` if published, and the adapter is forbidden to write to the
    log, so the only honest home for these numbers is here.
    """

    requests: int = 0
    failures_by_kind: dict[str, int] = field(default_factory=dict)
    retries: int = 0
    stream_interruptions: int = 0
    last_status_code: int | None = None
    last_request_id_present: bool = False
    last_path: str = ""
    last_usage: UsageTelemetry = field(default_factory=UsageTelemetry)
    usage_reports: int = 0
    cumulative_usage: UsageTelemetry = field(default_factory=UsageTelemetry)
    request_body_hashes: list[str] = field(default_factory=list)
    cache_event_sink: Callable[[dict], None] | None = field(default=None, repr=False)

    def cache_attempt(self, *, measurement_source, local_eligibility, cache_source="provider",
                      core_model_requests=0, **diagnostics):
        sample = dict(attempt_id=uuid.uuid4().hex, cache_source=cache_source,
                      measurement_source=measurement_source, local_eligibility=local_eligibility,
                      cost_status="OFFLINE_ZERO" if measurement_source == "fixture" else "UNKNOWN",
                      core_model_requests=core_model_requests, **diagnostics)
        if self.cache_event_sink is not None:
            self.cache_event_sink(dict(sample, phase="started"))
        return sample

    def end_cache_attempt(self, sample, usage=None):
        if sample is not None and self.cache_event_sink is not None:
            pair = usage.cache_pair() if usage is not None else None
            self.cache_event_sink(dict(sample, phase="finished", input_tokens=pair[0] if pair else None,
                                       cached_input_tokens=pair[1] if pair else None))

    @property
    def usage_complete(self) -> bool:
        """Every HTTP attempt reported a successfully decoded usage sample."""

        return self.requests > 0 and self.usage_reports == self.requests

    def record_usage(self, usage: UsageTelemetry) -> None:
        self.last_usage = usage
        names = (
            "input_tokens",
            "output_tokens",
            "total_tokens",
            "cached_input_tokens",
            "reasoning_tokens",
        )
        totals: dict[str, int | None] = {}
        for name in names:
            current = getattr(usage, name)
            if self.usage_reports == 0:
                totals[name] = current
            else:
                previous = getattr(self.cumulative_usage, name)
                totals[name] = (
                    previous + current
                    if previous is not None and current is not None
                    else None
                )
        self.cumulative_usage = UsageTelemetry(**totals)
        self.usage_reports += 1

    def record_failure(self, kind: ProviderFailureKind) -> None:
        self.failures_by_kind[kind.value] = self.failures_by_kind.get(kind.value, 0) + 1

    def as_dict(self) -> dict[str, object]:
        return {
            "requests": self.requests,
            "retries": self.retries,
            "stream_interruptions": self.stream_interruptions,
            "last_status_code": self.last_status_code,
            "last_request_id_present": self.last_request_id_present,
            "last_path": self.last_path,
            "failures_by_kind": dict(sorted(self.failures_by_kind.items())),
            "last_usage": self.last_usage.as_dict(),
            "usage_reports": self.usage_reports,
            "usage_complete": self.usage_complete,
            "cumulative_usage": self.cumulative_usage.as_dict(),
            "request_body_hashes": tuple(self.request_body_hashes),
        }


# ======================================================================================
# §23 — the stream assembler. Lives here, and only here.
# ======================================================================================


@dataclass
class AssembledStream:
    """What a stream added up to. Plain data, so the assembler has no behaviour to get wrong."""

    content: str = ""
    tool_calls: list[dict[str, Any]] = field(default_factory=list)
    finish_reason: str | None = None
    usage: UsageTelemetry = field(default_factory=UsageTelemetry)
    terminal_seen: bool = False
    chunks_seen: int = 0


class StreamAssembler:
    """Accumulates provider stream chunks into one response, or refuses to.

    §24 is the reason this is a separate object rather than a loop inside `_decode`: the requirement
    is *"do NOT turn partial text into a Proposal silently"* and *"do NOT assume partial tool-call
    arguments are executable"*, and those are properties of the assembler's state machine rather than
    of a caller's discipline. `terminal_seen` is false until the wire says the response is complete,
    and `finish()` refuses to hand back a response that never terminated.

    Tool-call arguments arrive **split across chunks** and must be concatenated per index before they
    are JSON at all. Concatenating them in the wrong order produces valid-looking JSON that says
    something the model never said, which is why the index is the key and the order is preserved.
    """

    def __init__(self) -> None:
        self._content: list[str] = []
        self._tool_calls: dict[int, dict[str, Any]] = {}
        self._usage = UsageTelemetry()
        self._finish_reason: str | None = None
        self._terminal = False
        self._chunks = 0
        self._invalid = False

    @property
    def chunks_seen(self) -> int:
        return self._chunks

    def feed_line(self, line: bytes) -> None:
        """Consume one raw SSE line. Unrecognised lines are ignored, not guessed at.

        `data: [DONE]` is the terminal marker; a chunk carrying a non-null `finish_reason` is accepted
        as the other terminal form, because both are in ordinary use across OpenAI-compatible
        endpoints and a provider that sends only the latter would otherwise read as interrupted.
        """
        try:
            text = line.decode("utf-8", errors="strict").strip()
        except UnicodeDecodeError:
            self._invalid = True
            return
        if not text or text.startswith(":"):
            return
        if not text.startswith("data:"):
            return
        payload = text[len("data:") :].strip()
        if payload == STREAM_DONE_MARKER:
            self._terminal = True
            return
        try:
            chunk = json.loads(payload)
        except json.JSONDecodeError:
            # A later terminal cannot establish what a corrupt frame contained.
            self._invalid = True
            return
        if not isinstance(chunk, dict):
            self._invalid = True
            return
        self._chunks += 1
        usage = chunk.get("usage")
        if isinstance(usage, dict) and usage:
            self._usage = normalize_usage(usage)
        choices = chunk.get("choices")
        if not isinstance(choices, list) or not choices:
            return
        choice = choices[0]
        if not isinstance(choice, dict):
            return
        if choice.get("finish_reason"):
            self._finish_reason = str(choice["finish_reason"])
            self._terminal = True
        delta = choice.get("delta")
        if not isinstance(delta, dict):
            return
        content = delta.get("content")
        if isinstance(content, str) and content:
            self._content.append(content)
        for entry in delta.get("tool_calls") or ():
            if not isinstance(entry, dict):
                continue
            index = entry.get("index", 0)
            if not isinstance(index, int):
                index = 0
            slot = self._tool_calls.setdefault(index, {"function": {"name": "", "arguments": ""}})
            if entry.get("id"):
                slot["id"] = entry["id"]
            function = entry.get("function") or {}
            if isinstance(function, dict):
                if function.get("name"):
                    slot["function"]["name"] += str(function["name"])
                if function.get("arguments"):
                    slot["function"]["arguments"] += str(function["arguments"])

    def finish(self) -> AssembledStream:
        return AssembledStream(
            content="".join(self._content),
            tool_calls=[] if self._invalid else [self._tool_calls[i] for i in sorted(self._tool_calls)],
            finish_reason=self._finish_reason,
            usage=self._usage,
            terminal_seen=self._terminal and not self._invalid,
            chunks_seen=self._chunks,
        )


# ======================================================================================
# The adapter
# ======================================================================================


@dataclass(frozen=True)
class ExactResponseCache:
    """Opt-in compatibility consumer. Paths and opaque generations are trusted host inputs."""
    private_root: Path
    workspace: Path
    account_generation: str
    workspace_generation: str
    forbidden_roots: tuple[Path, ...] = ()
    max_input_bytes: int = 1 << 20

    def __post_init__(self):
        if not self.private_root.is_absolute() or not self.workspace.is_absolute():
            raise ValueError("CACHE_ROOTS_MUST_BE_ABSOLUTE")
        for generation in (self.account_generation, self.workspace_generation):
            if not isinstance(generation, str) or not 1 <= len(generation) <= 128:
                raise ValueError("CACHE_GENERATION_REQUIRED")
        if type(self.max_input_bytes) is not int or not 2048 <= self.max_input_bytes <= 8 << 20:
            raise ValueError("CACHE_INPUT_BOUND_REQUIRED")


def _cache_origin_usage(response, usage):
    """Accept only explicit complete accounting and non-refusal terminal responses."""
    try:
        payload = json.loads(response.body)
        choices = payload["choices"]
        if len(choices) != 1 or choices[0]["message"].get("refusal") is not None:
            return None
        cache_write = payload["usage"].get("cache_creation_input_tokens")
    except (ValueError, KeyError, TypeError, AttributeError, IndexError):
        return None
    pair = usage.cache_pair()
    counts = (usage.output_tokens, usage.reasoning_tokens, usage.total_tokens, cache_write)
    if pair is None or any(type(value) is not int or value < 0 for value in counts):
        return None
    inputs, reads = pair
    if usage.total_tokens != inputs + usage.output_tokens or usage.reasoning_tokens > usage.output_tokens:
        return None
    return dict(provider_uncached_input_tokens=inputs - reads, provider_cache_read_tokens=reads,
                provider_cache_write_tokens=cache_write, provider_output_tokens=usage.output_tokens,
                provider_reasoning_tokens=usage.reasoning_tokens)


class OpenAICompatibleAdapter:
    """The one production `ModelAdapter`. `ModelTurnInput → Proposal`, and nothing else escapes.

    Constructed with a :class:`ProviderSpec` (data), an optional :class:`Transport` (defaults to the
    stdlib one), and injectable `sleep`/`now` callables so the pacing and backoff policies are
    testable without wall-clock cost.
    """

    #: §7: what the adapter is. Named for the *protocol family*, not the vendor, because the vendor is
    #: data. `ModelAdapter.name()` is never called by production code — measured — so this string
    #: cannot reach the log or the kernel.
    def __init__(
        self,
        spec: ProviderSpec,
        *,
        transport: Transport | None = None,
        credential_resolver: CredentialResolver | None = None,
        secrets: tuple[str, ...] = (),
        native_tools: bool | None = None,
        sleep: Callable[[float], None] | None = None,
        now: Callable[[], float] | None = None,
        exact_response_cache: ExactResponseCache | None = None,
        cache_measurement_source: str = "provider_reported",
    ) -> None:
        self.spec = spec
        self.exact_response_cache = exact_response_cache
        self.cache_telemetry_enabled = exact_response_cache is not None
        self.cache_measurement_source = cache_measurement_source
        self.local_cache_outcome = "OFF"
        self.last_cache_source = None
        self._cache_request_secret = None
        self._cache_workspace = None
        self._cache_core_root = None
        self._credential_resolver = (
            credential_resolver if credential_resolver is not None else credential_for
        )
        self._secrets = secrets
        self._transport: Transport = transport or CancellableTransport(
            provider_id=spec.provider_id
        )
        self._cancel_requested = Event()
        #: `None` = derive from the **measured** capability (§15). `True`/`False` = forced, which the
        #: capability probe uses to ask the question in the first place.
        self._native_tools = native_tools
        self._sleep = sleep or time.sleep
        self._now = now or time.monotonic
        self._last_call_at: float | None = None
        self.facts = ProviderCallFacts()

    # -- ModelAdapter ------------------------------------------------------------------

    def name(self) -> str:
        return f"openai-compatible:{self.spec.provider_id}"

    def cancel(self) -> None:
        self._cancel_requested.set()
        cancel = getattr(self._transport, "cancel", None)
        if callable(cancel):
            cancel()

    def reset_cancel(self) -> None:
        reset = getattr(self._transport, "reset_cancel", None)
        if callable(reset):
            reset()
        self._cancel_requested.clear()

    def _check_cancelled(self) -> None:
        if self._cancel_requested.is_set():
            raise ProviderFailure("REQUEST_CANCELLED", kind=ProviderFailureKind.STREAM_INTERRUPTED,
                                  provider_id=self.spec.provider_id)

    def _wait(self, seconds: float) -> None:
        if self._sleep is time.sleep:
            self._cancel_requested.wait(max(0.0, seconds))
        else:
            self._sleep(seconds)
        self._check_cancelled()

    def _settle_decoded_budget(self, response: HttpResponse) -> bool:
        finish = getattr(self._transport, "finish_request", None)
        if not callable(finish):
            return False
        from .budgeted_model import NormalizedModelUsage
        usage = self.facts.last_usage
        valid = lambda value: type(value) is int and value >= 0
        total = usage.total_tokens if valid(usage.total_tokens) else None
        if valid(usage.input_tokens) and valid(usage.output_tokens):
            combined = usage.input_tokens + usage.output_tokens
            total = combined if total is None else (total if total >= combined else None)
        overrun = finish(response, usage=NormalizedModelUsage(
            tokens=total,
            source="provider_reported_chat_completions" if total is not None else "usage_missing",
        ))
        return total is not None and overrun is not True

    def bind_exact_cache_workspace(self, workspace: Path, core_root: Path):
        self._cache_workspace, self._cache_core_root = workspace, core_root

    def _exact_cache_lookup(self, body):
        from .budgeted_model import BudgetedTransport

        config = self.exact_response_cache
        if self._cache_workspace is not None and config.workspace != self._cache_workspace:
            self.local_cache_outcome = "BYPASS_WORKSPACE_MISMATCH"
            return None
        if not isinstance(self._transport, BudgetedTransport):
            self.local_cache_outcome = "CORE_BINDING_REQUIRED"
            return None
        if len(json.dumps(body, ensure_ascii=False).encode("utf-8")) > config.max_input_bytes:
            self.local_cache_outcome = "BYPASS_INPUT_LIMIT"
            return None
        try:
            from zonghe_model_cache import (DurableResponseStore, LookupOutcome, RequestIdentityError,
                                            StoreError, assert_runtime_body_compatible,
                                            canonical_request_from_runtime_body, derive_identity,
                                            workspace_namespace)
        except ImportError:
            self.local_cache_outcome = "DEPENDENCY_UNAVAILABLE"
            return None
        try:
            assert_runtime_body_compatible(body)
            namespace = workspace_namespace(config.workspace)
            request = canonical_request_from_runtime_body(body, workspace_namespace=namespace,
                                                          provider_id=self.spec.provider_id)
            identity = derive_identity(request)
        except (ImportError, FileNotFoundError):
            self.local_cache_outcome = "DEPENDENCY_UNAVAILABLE"
            return None
        except (RequestIdentityError, OSError):
            self.local_cache_outcome = "BYPASS_CONTRACT_INCOMPATIBLE"
            return None
        endpoint = self.spec.endpoint()
        try:
            parsed = urlsplit(endpoint)
            if (parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username is not None
                    or parsed.query or parsed.fragment or parsed.port == 0):
                raise ValueError("invalid cache endpoint")
        except ValueError:
            self.local_cache_outcome = "BYPASS_ENDPOINT"
            return None
        partition_bytes = json.dumps(["phase2a-epoch-1", "chat_completions", endpoint,
            config.account_generation, namespace, config.workspace_generation],
            ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        partition = hashlib.sha256(partition_bytes).hexdigest()
        try:
            runtime_root = Path(__file__).resolve().parents[3]
            forbidden = (config.workspace, runtime_root, *config.forbidden_roots)
            if self._cache_core_root is not None:
                forbidden += (self._cache_core_root,)
            store = DurableResponseStore(config.private_root / partition / "responses.sqlite3",
                forbidden_roots=forbidden)
            result = store.lookup(request, identity=identity)
            self.local_cache_outcome = result.outcome
            if result.outcome == LookupOutcome.CORRUPT_REFUSAL:
                store.invalidate(request, identity=identity, reason="runtime_integrity_refusal")
                return None
            if result.outcome == LookupOutcome.HIT:
                origin = result.entry["origin_provider_usage"]
                if any(type(value) is not int or value < 0 for value in origin.values()):
                    self.local_cache_outcome = "BYPASS_INCOMPLETE_ORIGIN"
                    return None
                return store, request, identity, result.entry["semantic"], StoreError
            if result.outcome == LookupOutcome.MISS:
                return store, request, identity, None, StoreError
        except (StoreError, OSError):
            self.local_cache_outcome = "CACHE_STORE_UNAVAILABLE"
        return None

    def _replay_cached_proposal(self, semantic):
        from .budgeted_model import BudgetedTransport

        self._check_cancelled()
        transport = self._transport
        assert isinstance(transport, BudgetedTransport)
        output_bytes = len(json.dumps(semantic, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
        if not transport.settle_local_model_projection(output_bytes=output_bytes):
            raise ProviderFailure("LOCAL_MODEL_PROJECTION_REFUSED", kind=ProviderFailureKind.QUOTA_EXHAUSTED,
                                  provider_id=self.spec.provider_id)
        self._check_cancelled()
        sample = self.facts.cache_attempt(cache_source="local_model_cache", core_model_requests=1,
            measurement_source=self.cache_measurement_source, local_eligibility="ELIGIBLE", cas_lookup="HIT",
            provider_requests=0, flight_status="UNSUPPORTED_OWNER_BOUND")
        self.facts.end_cache_attempt(sample)
        self.last_cache_source = "local_model_cache"
        self.facts.last_status_code = None
        self.facts.last_request_id_present = False
        self.facts.last_path = "local_model_cache"
        kind = (ProposalKind.PROPOSE_FINISH if semantic["kind"] == "PROPOSE_FINISH"
                else ProposalKind.REQUEST_INPUT)
        return Proposal(kind=kind, rationale=semantic["rationale"])

    def propose(self, turn_input: ModelTurnInput) -> Proposal:
        """One provider call, one proposal. Raises `ProviderFailure` on anything else.

        The frame is the only input. `turn_input.text` is sent verbatim as the user message — the
        adapter does not summarise it, reorder it, or add a second representation of Runtime state,
        because §43's whole point is that the compiled frame is the single model-facing projection.
        """
        streamed = self.spec.streaming
        body = self._request_body(turn_input, streamed=streamed)
        self.facts.last_usage = UsageTelemetry()
        self.last_cache_source = None
        self.local_cache_outcome = "OFF"
        self._check_cancelled()
        cached = self._exact_cache_lookup(body) if self.exact_response_cache is not None else None
        if cached is not None and cached[3] is not None:
            return self._replay_cached_proposal(cached[3])
        self._pace()
        sample = None
        measured_usage = None

        def on_dispatch():
            nonlocal sample
            from .budgeted_model import BudgetedTransport
            self.facts.end_cache_attempt(sample)
            sample = self.facts.cache_attempt(measurement_source=self.cache_measurement_source,
                local_eligibility="ELIGIBLE" if cached else self.local_cache_outcome,
                core_model_requests=int(isinstance(self._transport, BudgetedTransport)),
                provider_requests=1, cas_lookup=self.local_cache_outcome)

        try:
            response = self._call_with_retry(body, streamed=streamed,
                                            on_dispatch=on_dispatch if self.facts.cache_event_sink else None)
            try:
                proposal = self._decode(response, streamed=streamed)
            finally:
                settled = self._settle_decoded_budget(response)
            measured_usage = self.facts.last_usage
            self.last_cache_source = "provider"
            if cached is not None and settled and not self._cancel_requested.is_set():
                origin = _cache_origin_usage(response, measured_usage)
                secrets = self._secrets + ((self._cache_request_secret,) if self._cache_request_secret else ())
                if (origin is not None and proposal.kind in (ProposalKind.PROPOSE_FINISH, ProposalKind.REQUEST_INPUT)
                        and redact(proposal.rationale, secrets) == proposal.rationale):
                    store, request, identity, _, store_error = cached
                    try:
                        store.capture(request=request, identity=identity, origin_provider_usage=origin,
                                      response=dict(cache_contract_epoch=request["cache_contract_epoch"],
                                                    kind=proposal.kind.name, rationale=proposal.rationale))
                    except (store_error, OSError):
                        self.local_cache_outcome = "CAPTURE_REFUSED"
            self.facts.record_usage(measured_usage)
            return proposal
        finally:
            self._cache_request_secret = None
            self.facts.end_cache_attempt(sample, measured_usage)

    def probe_connection(self) -> Proposal:
        """Issue the fixed Desktop connectivity probe through the production wire path.

        A probe is infrastructure diagnosis, not a Runtime task turn. Keeping its input fixed here
        preserves the one `ModelTurnInput`/`compile_context` production path while still exercising
        authentication, transport, status mapping and strict response decoding. The caller controls
        retry/time bounds by passing a bounded clone of :class:`ProviderSpec`.
        """
        self._pace()
        body: dict[str, Any] = {
            "model": self.spec.model,
            "messages": [
                {
                    "role": "system",
                    "content": _guided_system_prompt(FALLBACK_SYSTEM_PROMPT),
                },
                {"role": "user", "content": CONNECTION_PROBE_PROMPT},
            ],
            "stream": False,
        }
        self.facts.last_usage = UsageTelemetry()
        response = self._call_with_retry(body, streamed=False, split_timeouts=True)
        try:
            proposal = self._decode(response, streamed=False)
        finally:
            self._settle_decoded_budget(response)
        self.facts.record_usage(self.facts.last_usage)
        return proposal

    # -- request construction ----------------------------------------------------------

    def _native_enabled(self) -> bool:
        if self._native_tools is not None:
            return self._native_tools
        return self.spec.capability(Capability.NATIVE_TOOL_CALL) is CapabilityValue.YES

    def _request_body(self, turn_input: ModelTurnInput, *, streamed: bool) -> dict[str, Any]:
        native = self._native_enabled()
        body: dict[str, Any] = {
            "model": self.spec.model,
            "messages": [
                {
                    "role": "system",
                    "content": _guided_system_prompt(
                        NATIVE_SYSTEM_PROMPT if native else FALLBACK_SYSTEM_PROMPT
                    ),
                },
                {"role": "user", "content": turn_input.text},
            ],
            "stream": streamed,
        }
        if native:
            body["tools"] = list(TOOL_SCHEMAS)
            body["tool_choice"] = "auto"
        # §14: no `temperature`, no vendor extensions, no `response_format`. `ALLOWED_REQUEST_FIELDS`
        # is the closed set, and a control asserts this body is a subset of it.
        return body

    def _http_request(self, body: Mapping[str, Any]) -> HttpRequest:
        key = self._credential_resolver(self.spec)
        if self.exact_response_cache is not None:
            self._cache_request_secret = key
        payload = json.dumps(body, ensure_ascii=False).encode("utf-8")
        return HttpRequest(
            url=self.spec.endpoint(),
            headers={
                "Content-Type": "application/json",
                "Accept": "text/event-stream" if body.get("stream") else "application/json",
                AUTHORIZATION_HEADER: f"Bearer {key}",
                "User-Agent": "zonghe-runtime/r7",
            },
            body=payload,
        )

    # -- pacing and retry (§20/§21/§22) -------------------------------------------------

    def _pace(self) -> None:
        """§20: serialize qualification traffic with a conservative local floor.

        SenseNova is known by the owner to hit 429 easily, so the floor is data on the spec
        (`RateLimitProfile.min_interval_s`) rather than a constant here. Sleeping *before* the first
        call of a session is skipped: there is nothing to pace against yet.
        """
        floor = self.spec.rate_limit.min_interval_s
        if floor <= 0 or self._last_call_at is None:
            return
        elapsed = self._now() - self._last_call_at
        if elapsed < floor:
            self._wait(floor - elapsed)

    def _timeout(self) -> float:
        # §22: both timeouts are declared and neither is unbounded. The transport's timeout covers
        # the whole operation, so the larger of the two is used and the coarseness is recorded in
        # `provider_transport`'s module docstring rather than hidden here.
        return max(self.spec.connect_timeout_s, self.spec.request_timeout_s)

    def _retry_delay(self, attempt: int, failure: ProviderFailure) -> float:
        """§20: honour `Retry-After` when present, otherwise bounded exponential backoff."""
        profile: RateLimitProfile = self.spec.rate_limit
        delay = BACKOFF_BASE_S * (2**attempt)
        if failure.retry_after_s is not None:
            delay = max(delay, failure.retry_after_s)
        return min(profile.max_retry_after_s, delay)

    def _call_with_retry(
        self,
        body: Mapping[str, Any],
        *,
        streamed: bool,
        split_timeouts: bool = False,
        on_dispatch=None,
    ):
        """Bounded retries over **transport** failures only (§21).

        **The bound is the loop's exhaustion, not a counter comparison, and that is a correction the
        project's own guard forced.** The first draft wrote `if attempt >= profile.max_retries: raise`,
        and `tests/structural/test_one_bound_owner.py` refused it — correctly. That control's rule is
        that *terminating on a count is the Scheduler's prerogative*: any comparison involving an
        attempt counter, inside a branch that exits, is a second semantic owner of a bound, whatever
        module it lives in. A guard that bites its author is the evidence it works, so the repair is
        the code and never the guard.

        The replacement is a finite `range` whose exhaustion ends the loop, an early exit expressed as
        a truthiness test on the previous failure, and a backoff exponent as the only arithmetic on the
        attempt index. There is no comparison left to get an off-by-one wrong — a better bound than the
        one it replaces rather than a workaround for the control that rejected it.
        """
        profile = self.spec.rate_limit
        previous: ProviderFailure | None = None
        for attempt in range(profile.max_retries + 1):
            self._check_cancelled()
            if previous is not None:
                # A retry is about to happen, so this is where the count is honest: `retries` counts
                # retries that occurred, not failures that could have earned one.
                self.facts.retries += 1
                self._wait(self._retry_delay(attempt - 1, previous))
            self._check_cancelled()
            request = self._http_request(body)
            self._last_call_at = self._now()
            self.facts.requests += 1
            self.facts.request_body_hashes.append(hashlib.sha256(request.body).hexdigest())
            from .budgeted_model import BudgetedTransport
            budgeted = isinstance(self._transport, BudgetedTransport)
            previous_callback = self._transport.on_provider_dispatch if budgeted else None
            if budgeted:
                self._transport.on_provider_dispatch = on_dispatch
            try:
                if not budgeted and on_dispatch is not None:
                    on_dispatch()
                if streamed:
                    response = self._transport.stream(request, timeout_s=self._timeout())
                    headers = dict(response.headers)
                    self.facts.last_request_id_present = any(
                        key.lower() == "x-request-id" and bool(value)
                        for key, value in headers.items()
                    )
                    self._raise_for_status(response.status, headers)
                    self.facts.last_status_code = response.status
                    return self._assemble_stream(response)
                split_sender = getattr(self._transport, "send_split", None)
                if split_timeouts and callable(split_sender):
                    plain = split_sender(
                        request,
                        connect_timeout_s=self.spec.connect_timeout_s,
                        request_timeout_s=self.spec.request_timeout_s,
                    )
                else:
                    plain = self._transport.send(request, timeout_s=self._timeout())
                headers = dict(plain.headers)
                self.facts.last_request_id_present = any(
                    key.lower() == "x-request-id" and bool(value)
                    for key, value in headers.items()
                )
                self._raise_for_status(plain.status, headers)
                self.facts.last_status_code = plain.status
                return plain
            except ProviderFailure as failure:
                fail = getattr(self._transport, "fail_current_request", None)
                if callable(fail):
                    fail()
                self.facts.record_failure(failure.kind)
                if failure.kind is ProviderFailureKind.STREAM_INTERRUPTED:
                    self.facts.stream_interruptions += 1
                if not failure.retryable:
                    raise
                previous = failure
            finally:
                if budgeted:
                    self._transport.on_provider_dispatch = previous_callback
        # Reached only when every attempt raised, so `previous` is the last of them. `max_retries`
        # is non-negative, so the range is never empty and this is never `None`.
        raise previous

    # -- status classification (§19) ---------------------------------------------------

    def _raise_for_status(self, status: int, headers: Mapping[str, str]) -> None:
        """Map one HTTP status onto the provider-neutral vocabulary. **429 is its own kind.**

        §52: a real 429 must become `RATE_LIMITED`, must not be read as a model refusal, and must not
        produce a task failure. §19: no vendor error body crosses this boundary — the message names
        the status and the retry hint, and nothing else, so there is nothing to redact and nothing to
        leak.
        """
        if 200 <= status < 300:
            return
        retry_after = _parse_retry_after(headers.get("Retry-After") or headers.get("retry-after"))
        if status == 429:
            raise ProviderFailure(
                f"provider rate limited the request (HTTP {status})",
                kind=ProviderFailureKind.RATE_LIMITED,
                provider_id=self.spec.provider_id,
                status_code=status,
                retry_after_s=retry_after,
                request_id=headers.get("x-request-id"),
                secrets=self._secrets,
            )
        if status in (401, 403):
            raise ProviderFailure(
                f"provider rejected the credential (HTTP {status})",
                kind=ProviderFailureKind.AUTHENTICATION_FAILED,
                provider_id=self.spec.provider_id,
                status_code=status,
                request_id=headers.get("x-request-id"),
                secrets=self._secrets,
            )
        if status == 408 or status == 504:
            raise ProviderFailure(
                f"provider timed out (HTTP {status})",
                kind=ProviderFailureKind.TIMEOUT,
                provider_id=self.spec.provider_id,
                status_code=status,
                retry_after_s=retry_after,
                secrets=self._secrets,
            )
        if 500 <= status < 600:
            raise ProviderFailure(
                f"provider server error (HTTP {status})",
                kind=ProviderFailureKind.SERVER_ERROR,
                provider_id=self.spec.provider_id,
                status_code=status,
                retry_after_s=retry_after,
                request_id=headers.get("x-request-id"),
                secrets=self._secrets,
            )
        # Every other 4xx is a request-shape problem the caller cannot retry its way out of.
        raise ProviderFailure(
            f"provider rejected the request (HTTP {status})",
            kind=ProviderFailureKind.MALFORMED_RESPONSE,
            provider_id=self.spec.provider_id,
            status_code=status,
            request_id=headers.get("x-request-id"),
            secrets=self._secrets,
        )

    # -- stream assembly (§23/§24/§25) --------------------------------------------------

    def _assemble_stream(self, response: StreamResponse) -> HttpResponse:
        """Drive the assembler over the wire, then refuse anything that never terminated.

        §24: a stream that ends before a terminal marker is `STREAM_INTERRUPTED` and **no proposal is
        produced from it** — not even when the partial text looks complete, and not even when a
        partial tool call parses as JSON. The partial text is discarded here rather than returned
        with a flag, so a caller has no way to use it by accident.
        """
        assembler = StreamAssembler()
        try:
            for line in response.lines:
                assembler.feed_line(line)
        except ProviderFailure:
            raise
        assembled = assembler.finish()
        self.facts.last_usage = assembled.usage
        if not assembled.terminal_seen:
            # The interruption is counted once, in `_call_with_retry`, which is the single place that
            # observes every failure. Counting it here as well made one interruption report as two —
            # found by the offline probe, which is what the probe is for.
            raise ProviderFailure(
                f"stream ended after {assembled.chunks_seen} chunk(s) without a terminal marker; "
                "partial output is discarded rather than turned into a proposal",
                kind=ProviderFailureKind.STREAM_INTERRUPTED,
                provider_id=self.spec.provider_id,
                status_code=response.status,
                secrets=self._secrets,
            )
        # Re-materialise the assembled response as an ordinary payload so the decode path is **one**
        # path. §25's equivalence requirement is easier to hold when both modes converge here.
        message: dict[str, Any] = {"role": "assistant", "content": assembled.content}
        if assembled.tool_calls:
            message["tool_calls"] = assembled.tool_calls
        payload = {"choices": [{"index": 0, "message": message, "finish_reason": assembled.finish_reason}]}
        if assembled.usage.any_reported:
            payload["usage"] = _usage_payload(assembled.usage)
        normalized_response = HttpResponse(
            status=response.status,
            headers=dict(response.headers),
            body=json.dumps(payload).encode("utf-8"),
        )
        alias = getattr(self._transport, "alias_response", None)
        if callable(alias):
            alias(response, normalized_response)
        return normalized_response

    # -- the terminal gate (section 5.3 / A08) ------------------------------------------

    def _require_executable_terminal(
        self, payload: Mapping[str, Any], *, response: HttpResponse
    ) -> None:
        """Refuse every turn the provider did not end normally (section 5.3 / A08).

        The classification is consulted for **every** terminal, including the successes: a branch that
        only checked the failure cases would let an unrecognised spelling through, and an unrecognised
        reason is exactly what must not be executable.
        """
        wire_reason = _finish_reason_of(payload)
        name, reason = classify_termination("chat_completions", wire_reason)
        if name in ("STOP", "TOOL_CALL"):
            return
        message = _first_message(payload) or {}
        content = message.get("content")
        text = content if isinstance(content, str) else _text_from_parts(content)
        raise ProviderTerminalRefusal(
            "the provider did not finish this turn normally: %s" % reason,
            termination=TerminationClass(name),
            wire_reason=reason,
            presentation_text=text,
            provider_id=self.spec.provider_id,
            secrets=self._secrets,
        )

    # -- decode (§16/§17/§18) -----------------------------------------------------------

    def _decode(self, response: HttpResponse, *, streamed: bool) -> Proposal:
        payload = response.json()
        if not isinstance(payload, dict):
            raise self._malformed("response is not a JSON object")
        if not streamed:
            usage = normalize_usage(payload.get("usage"))
            self.facts.last_usage = usage
        # A08: the terminal is checked BEFORE any branch can turn message.content or message.tool_calls
        # into a Proposal. One call, one place -- there is exactly one decode path (section 25).
        self._require_executable_terminal(payload, response=response)
        message = _first_message(payload)
        if message is None:
            raise self._malformed("response carries no choices[0].message")
        # §26: hidden reasoning is dropped here and never stored, logged or counted as control
        # material. It is not read into the proposal under any name.
        content = message.get("content")
        text = content if isinstance(content, str) else _text_from_parts(content)
        tool_calls = message.get("tool_calls")
        if isinstance(tool_calls, list) and tool_calls:
            self.facts.last_path = "native_tool_call"
            return self._from_native_tool_calls(tool_calls, text)
        self.facts.last_path = "structured_response_fallback"
        return self._from_envelope(text)

    def _malformed(self, message: str) -> ProviderFailure:
        return ProviderFailure(
            message,
            kind=ProviderFailureKind.MALFORMED_RESPONSE,
            provider_id=self.spec.provider_id,
            secrets=self._secrets,
        )

    def _from_native_tool_calls(self, tool_calls: list[Any], text: str) -> Proposal:
        """§16 — a provider tool call becomes the Runtime's `Proposal`, with no new variant.

        More than one tool call in a turn is out of contract: Z0 tells the model that exactly one step
        is served per turn. The first is used and the count is recorded as a fact rather than
        silently dropped, because "the model proposed three actions and we ran one" is something a
        reader of the qualification record should be able to see.
        """
        if len(tool_calls) > 1:
            self.facts.failures_by_kind["extra_tool_calls_in_turn"] = len(tool_calls) - 1
        entry = tool_calls[0]
        if not isinstance(entry, dict):
            raise self._malformed("tool_calls[0] is not an object")
        function = entry.get("function")
        if not isinstance(function, dict):
            raise self._malformed("tool_calls[0].function is missing")
        name = function.get("name")
        raw_args = function.get("arguments")
        arguments: Any = raw_args
        if isinstance(raw_args, str):
            try:
                arguments = json.loads(raw_args) if raw_args.strip() else {}
            except json.JSONDecodeError:
                raise self._malformed(
                    "tool call arguments are not valid JSON; partial arguments are never executed"
                ) from None
        if not isinstance(arguments, dict):
            arguments = {} if arguments in (None, "") else {"value": arguments}
        return self._proposal_from(name, arguments, fallback_rationale=text)

    def _from_envelope(self, text: str) -> Proposal:
        """§17 — the structured-response fallback, strictly validated and distinctly labelled.

        §17 permits this *only* when it is deterministic enough to validate and schema-constrained.
        So: the content must be exactly one JSON object, `kind` must be one of the three, and the
        required field for that kind must be present and of the right type. Anything else is
        `MALFORMED_RESPONSE`.

        A markdown fence is *not* stripped. Core's provider strips fences; that tolerance is exactly
        what makes a fallback non-deterministic, and §17 asks for the opposite. If a model fences its
        JSON, this adapter reports a malformed response and the qualification records it.
        """
        stripped = text.strip()
        if not stripped:
            raise self._malformed("response carries neither a tool call nor any content")
        try:
            envelope = json.loads(stripped)
        except json.JSONDecodeError:
            raise self._malformed(
                "response is neither a native tool call nor one JSON object; free text is not a "
                "proposal, and a completion word is not one either"
            ) from None
        if not isinstance(envelope, dict):
            raise self._malformed("structured response is not a JSON object")
        kind = envelope.get("kind")
        if kind not in ("TOOL_CALL", "REQUEST_INPUT", "PROPOSE_FINISH"):
            raise self._malformed(f"structured response names an unknown kind {kind!r}")
        if kind == "TOOL_CALL":
            tool = envelope.get("tool")
            if not isinstance(tool, str) or not tool:
                raise self._malformed("TOOL_CALL envelope carries no tool id")
            arguments = envelope.get("arguments")
            if not isinstance(arguments, dict):
                arguments = {}
            return Proposal(
                kind=ProposalKind.TOOL_CALL,
                action=tool,
                call=ToolCallArgs.from_canonical(arguments),
                resource=_resource_of(arguments, envelope.get("resource")),
                rationale="",
            )
        if kind == "REQUEST_INPUT":
            question = envelope.get("question")
            if not isinstance(question, str) or not question:
                raise self._malformed("REQUEST_INPUT envelope carries no question")
            return Proposal(kind=ProposalKind.REQUEST_INPUT, rationale=question)
        rationale = envelope.get("rationale")
        return Proposal(
            kind=ProposalKind.PROPOSE_FINISH,
            rationale=rationale if isinstance(rationale, str) else "",
        )

    def _proposal_from(self, name: Any, arguments: dict[str, Any], *, fallback_rationale: str) -> Proposal:
        """The one place a submission function name becomes a `ProposalKind`."""
        if name == SUBMIT_TOOL_CALL:
            tool = arguments.get("tool")
            if not isinstance(tool, str) or not tool:
                raise self._malformed("submit_tool_call carries no tool id")
            inner = arguments.get("arguments")
            if not isinstance(inner, dict):
                inner = {}
            return Proposal(
                kind=ProposalKind.TOOL_CALL,
                action=tool,
                call=ToolCallArgs.from_canonical(inner),
                resource=_resource_of(inner, arguments.get("resource")),
                rationale="",
            )
        if name == SUBMIT_REQUEST_INPUT:
            question = arguments.get("question")
            if not isinstance(question, str):
                raise self._malformed("submit_request_input carries no question")
            return Proposal(kind=ProposalKind.REQUEST_INPUT, rationale=question)
        if name == SUBMIT_PROPOSE_FINISH:
            rationale = arguments.get("rationale")
            text = rationale if isinstance(rationale, str) and rationale else fallback_rationale
            return Proposal(kind=ProposalKind.PROPOSE_FINISH, rationale=text)
        raise self._malformed(
            f"submission function {name!r} is not one of the three declared functions"
        )


# ======================================================================================
# Helpers
# ======================================================================================


def _parse_retry_after(value: str | None) -> float | None:
    """Parse an HTTP delay or date; invalid and non-finite input is absent."""
    from datetime import datetime, timezone
    from email.utils import parsedate_to_datetime
    from math import isfinite

    if not value:
        return None
    try:
        seconds = float(value.strip())
    except (TypeError, ValueError):
        try:
            when = parsedate_to_datetime(value)
            if when.tzinfo is None:
                when = when.replace(tzinfo=timezone.utc)
            return max(0.0, (when - datetime.now(timezone.utc)).total_seconds())
        except (TypeError, ValueError, OverflowError):
            return None
    return seconds if isfinite(seconds) and seconds >= 0 else None


class TerminationClass(str, Enum):
    """The closed classification of how a turn ended, before it becomes a Proposal.

    Section 5.3 requires the terminal classification as an output of every adapter, and A08 requires
    a truncated turn to produce no executable batch. Four members, deliberately closed:

      * EXECUTABLE           - the provider ended normally; a tool call may be dispatched
      * OUTPUT_TRUNCATED     - the provider cut the response short (length, max_tokens)
      * REFUSED_BY_PROVIDER  - policy or refusal (content_filter, refusal, failed)
      * STREAM_INTERRUPTED   - no terminal was seen, or the reason is unrecognised

    STREAM_INTERRUPTED is the **default for anything untaught**, which is what makes this table safe
    to extend: a vendor spelling nobody has added yet falls to the conservative member rather than
    through to "executable".
    """

    EXECUTABLE = "EXECUTABLE"
    OUTPUT_TRUNCATED = "OUTPUT_TRUNCATED"
    REFUSED_BY_PROVIDER = "REFUSED_BY_PROVIDER"
    STREAM_INTERRUPTED = "STREAM_INTERRUPTED"


#: The wire spellings, across all three wires, and the class each means. One table because section
#: 5.3 gives each protocol its own spelling for the same meaning, and the neutral classification is
#: what unifies them; the names carry a per-protocol sense that never collides.
TERMINAL_CLASS_BY_FINISH_REASON: dict[str, TerminationClass] = {
    # Chat Completions
    "stop": TerminationClass.EXECUTABLE,
    "tool_calls": TerminationClass.EXECUTABLE,
    "function_call": TerminationClass.EXECUTABLE,
    "length": TerminationClass.OUTPUT_TRUNCATED,
    "max_tokens": TerminationClass.OUTPUT_TRUNCATED,
    "content_filter": TerminationClass.REFUSED_BY_PROVIDER,
    "refusal": TerminationClass.REFUSED_BY_PROVIDER,
    # Anthropic Messages
    "end_turn": TerminationClass.EXECUTABLE,
    "stop_sequence": TerminationClass.EXECUTABLE,
    "tool_use": TerminationClass.EXECUTABLE,
    # OpenAI Responses
    "completed": TerminationClass.EXECUTABLE,
    "incomplete": TerminationClass.OUTPUT_TRUNCATED,
    "failed": TerminationClass.REFUSED_BY_PROVIDER,
}

#: Used when the provider sent no terminal reason at all. A named constant rather than "", because an
#: empty string is indistinguishable from "the field was present and blank" in a report.
FALLBACK_MISSING_TERMINAL_REASON = "NO_TERMINAL_REASON"

#: The SUCCESS spellings -> the neutral name. One class (EXECUTABLE) covers two neutral outcomes:
#: `stop` completed without asking for a tool; `tool_calls`/`tool_use` asked for one.
NEUTRAL_NAME_BY_FINISH_REASON: dict[str, str] = {
    "stop": "STOP",
    "end_turn": "STOP",
    "stop_sequence": "STOP",
    "completed": "STOP",
    "tool_calls": "TOOL_CALL",
    "function_call": "TOOL_CALL",
    "tool_use": "TOOL_CALL",
}

#: A NON-success class -> its neutral name. Success is per-reason above, because one class covers two.
_NEUTRAL_NAME_BY_CLASS: dict[str, str] = {
    TerminationClass.OUTPUT_TRUNCATED.value: "OUTPUT_TRUNCATED",
    TerminationClass.REFUSED_BY_PROVIDER.value: "REFUSED_BY_PROVIDER",
    TerminationClass.STREAM_INTERRUPTED.value: "STREAM_INTERRUPTED",
}


class ProviderTerminalRefusal(ProviderFailure):
    """A turn the provider did not end normally. **Not retryable, and not infrastructure failure.**

    Section 5.3 requires that length, content_filter, a missing terminal and an interrupted stream
    produce no executable batch, and A08 additionally requires the known part to still be shown. So
    the refusal carries three things a caller needs:

      * termination       - the closed class, for deciding what to do next
      * wire_reason       - the provider's own spelling, so truncation is visible not inferred
      * presentation_text - the complete text that did arrive, for a partial answer

    The kind is MALFORMED_RESPONSE, deliberately **absent from RETRYABLE_KINDS**: a cut-off response
    is a semantic provider outcome, not an infrastructure fault. Making it retryable would spend
    calls re-rolling a response the provider already said was cut short.
    """

    def __init__(
        self,
        message: str,
        *,
        termination: TerminationClass,
        wire_reason: str,
        presentation_text: str = "",
        provider_id: str = "",
        secrets: tuple[str, ...] = (),
    ) -> None:
        super().__init__(
            message,
            kind=ProviderFailureKind.MALFORMED_RESPONSE,
            provider_id=provider_id,
            secrets=secrets,
        )
        self.termination = termination
        self.wire_reason = wire_reason
        self.presentation_text = presentation_text


def classify_termination(protocol: Any, wire_reason: Any) -> tuple[str, str]:
    """Classify a wire terminal reason into (NEUTRAL name, raw reason string).

    Returns the neutral name because protocols.py owns the neutral enum and must not import this
    module's types at module scope (section 23 confines the wire vocabulary to this one production
    module). The caller converts back, once, where it owns the enum.

    An unrecognised reason returns STREAM_INTERRUPTED with the reason passed through: a spelling this
    build has never been taught is not evidence that a call is complete.
    """
    if wire_reason is None:
        return TerminationClass.STREAM_INTERRUPTED.value, FALLBACK_MISSING_TERMINAL_REASON
    text = str(wire_reason)
    if not text:
        return TerminationClass.STREAM_INTERRUPTED.value, FALLBACK_MISSING_TERMINAL_REASON
    if text in NEUTRAL_NAME_BY_FINISH_REASON:
        return NEUTRAL_NAME_BY_FINISH_REASON[text], text
    # Every other KNOWN reason is a named refusal, and the class table says which. Deriving the
    # neutral name from the class keeps the two consistent by construction.
    classification = TERMINAL_CLASS_BY_FINISH_REASON.get(text, TerminationClass.STREAM_INTERRUPTED)
    return _NEUTRAL_NAME_BY_CLASS.get(classification.value, "STREAM_INTERRUPTED"), text


def _finish_reason_of(payload: Mapping[str, Any]) -> str | None:
    """The terminal reason from an already-parsed payload, or None when the provider sent none."""
    choices = payload.get("choices")
    if not isinstance(choices, list) or not choices:
        return None
    first = choices[0]
    if not isinstance(first, dict):
        return None
    reason = first.get("finish_reason")
    return str(reason) if reason is not None else None


def _canonical_arguments_digest(arguments: Mapping[str, Any]) -> str:
    """A protocol-independent digest of the decoded arguments.

    Sorted keys and fixed separators, so the same logical call digests identically whichever
    protocol carried it. A digest that varied by protocol would make duplicate detection
    protocol-specific.
    """
    encoded = json.dumps(dict(arguments), sort_keys=True, separators=(",", ":"))
    return "sha256:" + hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _parse_arguments(raw: Any) -> dict[str, Any]:
    """Decode an argument payload, refusing anything that is not already complete JSON.

    **Never repaired.** Trimming a trailing brace would invent a call the model never made, so a
    partial fragment raises ProviderWireError rather than being coerced into an empty dict.
    """
    from .protocols import ProviderWireError

    if isinstance(raw, dict):
        return dict(raw)
    if raw is None or raw == "":
        return {}
    if not isinstance(raw, str):
        raise ProviderWireError(
            "arguments must be a JSON string or object, got %s" % type(raw).__name__
        )
    try:
        decoded = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ProviderWireError("tool arguments are not complete JSON: %s" % exc) from exc
    if not isinstance(decoded, dict):
        raise ProviderWireError("tool arguments must decode to a JSON object")
    return decoded


def _neutral_termination(classification: str, *, has_call: bool) -> str:
    """Resolve a classified name into the neutral Termination name.

    STOP/TOOL_CALL need the decoded calls only to disambiguate a success; refusals map across.
    """
    if classification in ("STOP", "TOOL_CALL"):
        return "TOOL_CALL" if has_call else "STOP"
    return _NEUTRAL_NAME_BY_CLASS.get(classification, classification or "STREAM_INTERRUPTED")


def _termination_for(protocol: str, wire_reason: Any, *, terminal_seen: bool) -> tuple[str, str]:
    """The closed classification for a wire reason, with an unseen terminal ranked above it.

    A stream that never showed its terminal is STREAM_INTERRUPTED regardless of what the last partial
    event said: the absence of a terminal is the fact.
    """
    if not terminal_seen:
        return TerminationClass.STREAM_INTERRUPTED.value, FALLBACK_MISSING_TERMINAL_REASON
    return classify_termination(protocol, wire_reason)


def _neutral_turn(
    protocol: str,
    termination: str,
    *,
    text: str = "",
    prompt_tokens: int = 0,
    completion_tokens: int = 0,
    cached_tokens: int = 0,
    usage_reported: bool = False,
    calls: Sequence[tuple[str, str, Mapping[str, Any]]] = (),
    refusal_reason: str = "",
) -> Any:
    """Assemble a protocols.NeutralTurn without importing protocols at module scope.

    The import happens inside the function because protocols.py imports these decoders at its own
    module scope, after defining the neutral types. A top-level import would be circular.
    """
    from . import protocols as _protocols

    usage = _protocols.UsageFacts(
        prompt_tokens=prompt_tokens,
        completion_tokens=completion_tokens,
        cached_tokens=cached_tokens,
        reported=usage_reported,
    )
    candidates = tuple(
        _protocols.CandidateCall(
            call_id=call_id,
            name=name,
            arguments=dict(arguments),
            arguments_digest=_canonical_arguments_digest(arguments),
        )
        for call_id, name, arguments in calls
    )
    return _protocols.NeutralTurn(
        protocol=_protocols.WireProtocol(protocol),
        termination=_protocols.Termination(termination),
        text=text,
        usage=usage,
        calls=candidates,
        refusal_reason=refusal_reason,
    )


def decode_chat_completions(events: Iterable[Mapping[str, Any]], *, terminal_seen: bool = True) -> Any:
    """Chat Completions: accumulate content, the tool-call index and its streamed argument chunks.

    finish_reason is read from the chunk carrying it and classification is deferred to the end, so a
    truncated turn still yields its presentation text while exposing no executable call.
    """
    text_parts: list[str] = []
    calls: dict[int, dict[str, Any]] = {}
    finish: Any = None
    prompt_tokens = completion_tokens = cached_tokens = 0
    usage_reported = False

    for event in events:
        if not isinstance(event, Mapping):
            continue
        choices = event.get("choices")
        if isinstance(choices, list):
            for choice in choices:
                if not isinstance(choice, Mapping):
                    continue
                delta = choice.get("delta")
                if isinstance(delta, Mapping):
                    content = delta.get("content")
                    if isinstance(content, str):
                        text_parts.append(content)
                    for entry in delta.get("tool_calls") or ():
                        if not isinstance(entry, Mapping):
                            continue
                        index = int(entry.get("index") or 0)
                        slot = calls.setdefault(index, {"id": "", "name": "", "arguments": ""})
                        if entry.get("id"):
                            slot["id"] = str(entry["id"])
                        function = entry.get("function")
                        if isinstance(function, Mapping):
                            if function.get("name"):
                                slot["name"] = str(function["name"])
                            if isinstance(function.get("arguments"), str):
                                slot["arguments"] += function["arguments"]
                if choice.get("finish_reason"):
                    finish = choice["finish_reason"]
        usage = event.get("usage")
        if isinstance(usage, Mapping):
            usage_reported = True
            prompt_tokens = int(usage.get("prompt_tokens") or 0)
            completion_tokens = int(usage.get("completion_tokens") or 0)
            details = usage.get("prompt_tokens_details")
            if isinstance(details, Mapping):
                cached_tokens = int(details.get("cached_tokens") or 0)

    classification, reason = _termination_for("chat_completions", finish, terminal_seen=terminal_seen)
    decoded = [
        (slot["id"] or ("call_%d" % index), slot["name"], _parse_arguments(slot["arguments"]))
        for index, slot in sorted(calls.items())
        if slot["name"]
    ]
    return _neutral_turn(
        "chat_completions",
        _neutral_termination(classification, has_call=bool(decoded)),
        text="".join(text_parts),
        prompt_tokens=prompt_tokens,
        completion_tokens=completion_tokens,
        cached_tokens=cached_tokens,
        usage_reported=usage_reported,
        calls=decoded,
        refusal_reason=reason,
    )


def decode_anthropic_messages(events: Iterable[Mapping[str, Any]], *, terminal_seen: bool = True) -> Any:
    """Anthropic Messages: accumulate text and tool_use content blocks.

    Usage arrives in two places -- message_start reports input tokens and message_delta reports
    output tokens -- so both are **merged** rather than assigned. Overwriting would leave
    prompt_tokens at 0 on every Anthropic turn.

    A tool_use block whose content_block_stop never arrived is refused: an unterminated block is an
    unfinished call, and section 5.3 requires an explicit refusal rather than a guess.
    """
    text_parts: list[str] = []
    blocks: dict[int, dict[str, Any]] = {}
    stopped: set[int] = set()
    stop_reason: Any = None
    prompt_tokens = completion_tokens = 0
    usage_reported = False

    for event in events:
        if not isinstance(event, Mapping):
            continue
        kind = event.get("type")
        if kind == "message_start":
            message = event.get("message")
            usage = message.get("usage") if isinstance(message, Mapping) else None
            if isinstance(usage, Mapping):
                usage_reported = True
                prompt_tokens = int(usage.get("input_tokens") or 0)
                completion_tokens = int(usage.get("output_tokens") or 0)
        elif kind == "content_block_start":
            index = int(event.get("index") or 0)
            block = event.get("content_block")
            if isinstance(block, Mapping) and block.get("type") == "tool_use":
                # `streamed: False` until a partial_json arrives: the seed is what the start event
                # claimed, and it is SUPERSEDED (not extended) by the streamed arguments.
                blocks[index] = {
                    "id": str(block.get("id") or ""),
                    "name": str(block.get("name") or ""),
                    "arguments": json.dumps(block.get("input") or {}),
                    "streamed": False,
                }
        elif kind == "content_block_delta":
            index = int(event.get("index") or 0)
            delta = event.get("delta")
            if isinstance(delta, Mapping):
                if delta.get("type") == "text_delta" and isinstance(delta.get("text"), str):
                    text_parts.append(delta["text"])
                elif delta.get("type") == "input_json_delta" and isinstance(
                    delta.get("partial_json"), str
                ):
                    slot = blocks.setdefault(
                        index, {"id": "", "name": "", "arguments": "", "streamed": False}
                    )
                    if not slot.get("streamed"):
                        # The first partial_json REPLACES the block_start seed. Anthropic sends
                        # `input: {}` on the start event and then streams the real JSON, so
                        # appending would produce "{}..." -- not valid JSON, and every Anthropic
                        # tool call would (correctly) be refused.
                        slot["arguments"] = ""
                        slot["streamed"] = True
                    slot["arguments"] += delta["partial_json"]
        elif kind == "content_block_stop":
            stopped.add(int(event.get("index") or 0))
        elif kind == "message_delta":
            delta = event.get("delta")
            if isinstance(delta, Mapping) and delta.get("stop_reason"):
                stop_reason = delta["stop_reason"]
            usage = event.get("usage")
            if isinstance(usage, Mapping):
                usage_reported = True
                # MERGE, do not overwrite: message_start already reported the input side.
                completion_tokens = int(usage.get("output_tokens") or completion_tokens)

    classification, reason = _termination_for(
        "anthropic_messages", stop_reason, terminal_seen=terminal_seen
    )
    termination = _neutral_termination(classification, has_call=False)
    decoded = []
    for index, block in sorted(blocks.items()):
        if not block["name"]:
            continue
        if index not in stopped:
            termination = "STREAM_INTERRUPTED"
            reason = "unterminated_content_block"
            decoded = []
            break
        decoded.append(
            (block["id"] or ("call_%d" % index), block["name"], _parse_arguments(block["arguments"]))
        )
    if decoded:
        termination = _neutral_termination(classification, has_call=True)
    return _neutral_turn(
        "anthropic_messages",
        termination,
        text="".join(text_parts),
        prompt_tokens=prompt_tokens,
        completion_tokens=completion_tokens,
        usage_reported=usage_reported,
        calls=decoded,
        refusal_reason=reason,
    )


def decode_openai_responses(events: Iterable[Mapping[str, Any]], *, terminal_seen: bool = True) -> Any:
    """OpenAI Responses: accumulate output text and function_call items with argument deltas.

    **arguments.done is not the response's completion.** A call is executable only when its own
    arguments finished *and* the response reported a terminal status; section 5.3 names that hazard.
    The done-event is tracked per item, and an item without one is dropped even when the status says
    completed.
    """
    text_parts: list[str] = []
    items: dict[int, dict[str, Any]] = {}
    done: set[int] = set()
    status: Any = None
    prompt_tokens = completion_tokens = 0
    usage_reported = False

    for event in events:
        if not isinstance(event, Mapping):
            continue
        kind = event.get("type")
        if kind == "response.output_item.added":
            index = int(event.get("output_index") or 0)
            item = event.get("item")
            if isinstance(item, Mapping) and item.get("type") == "function_call":
                items[index] = {
                    "id": str(item.get("call_id") or ""),
                    "name": str(item.get("name") or ""),
                    "arguments": str(item.get("arguments") or ""),
                }
        elif kind == "response.output_text.delta":
            if isinstance(event.get("delta"), str):
                text_parts.append(event["delta"])
        elif kind == "response.function_call_arguments.delta":
            index = int(event.get("output_index") or 0)
            if isinstance(event.get("delta"), str):
                slot = items.setdefault(index, {"id": "", "name": "", "arguments": ""})
                slot["arguments"] += event["delta"]
        elif kind == "response.function_call_arguments.done":
            index = int(event.get("output_index") or 0)
            done.add(index)
            if index in items and isinstance(event.get("arguments"), str) and event["arguments"]:
                items[index]["arguments"] = event["arguments"]
        elif kind == "response.completed":
            response = event.get("response")
            if isinstance(response, Mapping):
                status = response.get("status") or "completed"
                usage = response.get("usage")
                if isinstance(usage, Mapping):
                    usage_reported = True
                    prompt_tokens = int(usage.get("input_tokens") or 0)
                    completion_tokens = int(usage.get("output_tokens") or 0)
        elif kind == "response.incomplete":
            status = "incomplete"
        elif kind == "response.failed":
            status = "failed"

    classification, reason = _termination_for(
        "openai_responses", status, terminal_seen=terminal_seen
    )
    termination = _neutral_termination(classification, has_call=False)
    decoded = []
    for index, item in sorted(items.items()):
        if not item["name"]:
            continue
        if index not in done:
            termination = "OUTPUT_TRUNCATED"
            reason = reason or "arguments_never_completed"
            decoded = []
            break
        decoded.append(
            (item["id"] or ("call_%d" % index), item["name"], _parse_arguments(item["arguments"]))
        )
    if decoded:
        termination = _neutral_termination(classification, has_call=True)
    return _neutral_turn(
        "openai_responses",
        termination,
        text="".join(text_parts),
        prompt_tokens=prompt_tokens,
        completion_tokens=completion_tokens,
        usage_reported=usage_reported,
        calls=decoded,
        refusal_reason=reason,
    )


def _first_message(payload: Mapping[str, Any]) -> dict[str, Any] | None:

    choices = payload.get("choices")
    if not isinstance(choices, list) or not choices:
        return None
    first = choices[0]
    if not isinstance(first, dict):
        return None
    message = first.get("message")
    return message if isinstance(message, dict) else None


def _text_from_parts(content: Any) -> str:
    """Flatten a content-parts list. Non-text parts are skipped, never stringified blindly."""
    if not isinstance(content, list):
        return ""
    parts: list[str] = []
    for part in content:
        if isinstance(part, dict) and isinstance(part.get("text"), str):
            parts.append(part["text"])
    return "".join(parts)


def _resource_of(arguments: Mapping[str, Any], declared: Any) -> str:
    """Which resource a call means, if it names one. Empty is the honest default.

    `Proposal.resource` exists so a `DelegationScope` path rule has something to check; a proposal
    that names no resource is never checked against a path set (and never passes one by being
    unparseable).
    """
    if isinstance(declared, str) and declared:
        return declared
    candidate = arguments.get("resource") or arguments.get("path")
    return candidate if isinstance(candidate, str) else ""


def _usage_payload(usage: UsageTelemetry) -> dict[str, int]:
    """Re-render assembled usage into the wire spelling the normalizer reads back.

    Only fields the provider actually reported are included, so `normalize_usage` round-trips to the
    same `NO_DATA` shape rather than manufacturing zeros.
    """
    out: dict[str, int] = {}
    if usage.input_tokens is not None:
        out["prompt_tokens"] = usage.input_tokens
    if usage.output_tokens is not None:
        out["completion_tokens"] = usage.output_tokens
    if usage.total_tokens is not None:
        out["total_tokens"] = usage.total_tokens
    if usage.cached_input_tokens is not None:
        out["cached_tokens"] = usage.cached_input_tokens
    if usage.reasoning_tokens is not None:
        out["reasoning_tokens"] = usage.reasoning_tokens
    return out


#: §26: a named reminder that reasoning is dropped, referenced by the structural control that asserts
#: no reasoning text is ever stored. Kept as data so the control has one place to read the list.
DROPPED_FIELDS: tuple[str, ...] = REASONING_FIELDS


def iter_stream_lines(chunks: Iterator[bytes]) -> Iterator[bytes]:
    """Test seam: turn a byte iterator into lines without a socket."""
    buffer = b""
    for chunk in chunks:
        buffer += chunk
        while b"\n" in buffer:
            line, _, buffer = buffer.partition(b"\n")
            yield line + b"\n"
    if buffer:
        yield buffer
