"""UPG3 — the tool catalog: the plan's required tool families, declared once.

Plan §9 UPG3 bullet 1 requires the Native Runtime to reach the same behaviours Core's inventory
already provides:

    "文件/搜索/tree、patch/delete/move、command/git/tests、public fetch/search、job、skill、
     delegate 和 run_code；来源与可用状态按配置显示"

**What this module is.** The `ToolDescriptor` set, declared once. It is catalogue DATA, not a
dispatcher: the manifest validates against it, the model schema is generated from it, and the SDK
surface is derived from it, so those three cannot drift apart.

**What it deliberately records.** Availability is per-descriptor and explicit. §9 UPG3's exit
condition is that a disabled or unconfigured tool is genuinely unreachable and that a claimed
capability has real wiring -- so an unconfigured tool is declared with `configured=False` and a
reason, rather than omitted. Omitting it would make "unavailable" indistinguishable from
"forgotten", which is the state the exit condition forbids.

**A cross-check that came out of building this.** Core's own inventory marks `web_fetch` and
`web_search` `concurrent_safe=True` while its effect classifier grades them UNKNOWN, and
`job_list`/`job_output` `concurrent_safe=True` while grading them IDEMPOTENT_COMMAND. This
manifest REFUSES both combinations (only a PURE_READ may be concurrent_safe). The catalog below
therefore declares network and job tools as NOT concurrent-safe. That is not a disagreement about
whether two fetches could overlap -- it is a refusal to let a concurrency claim outrun the effect
classification that has to justify it.
"""

from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass
import json
import re
from typing import Callable
import uuid

from .artifact_readback import artifact_readback_descriptor
from .repair_diagnostics import repair_diagnostic_descriptor
from .task_plan import task_plan_descriptor
from .tool_contracts import (
    ArgumentSpec,
    ToolDescriptor,
    ToolEffectClass,
    ToolManifest,
    Visibility,
    reviewed_catalog_arguments,
)

_S = lambda name, required=False, description="": ArgumentSpec(name, "string", required, description)
_I = lambda name, required=False, description="": ArgumentSpec(name, "integer", required, description)
_B = lambda name, required=False, description="": ArgumentSpec(name, "boolean", required, description)
_O = lambda name, required=False, description="": ArgumentSpec(name, "object", required, description)
_A = lambda name, required=False, description="": ArgumentSpec(name, "array", required, description)


CATALOG_ENVELOPES = (
    ToolDescriptor("tool_search", 1, ToolEffectClass.PURE_READ, (
        _S("query", description="Filter reviewed aliases"), _S("alias", description="Load one exact alias"),
    )),
    ToolDescriptor("call_catalog_tool", 1, ToolEffectClass.PURE_READ, (
        _S("alias", True), _S("descriptor_digest", True), _S("generation", True), _O("arguments", True),
    )),
)
CATALOG_ENVELOPE_IDS = frozenset(item.tool_id for item in CATALOG_ENVELOPES)
_CATALOG_ALIAS = re.compile(r"[A-Za-z0-9_.-]{1,128}")
_CATALOG_DETAIL_MAX_BYTES = 8192


@dataclass(frozen=True)
class CatalogEntry:
    alias: str
    source: str
    capabilities: tuple[str, ...]
    action: str
    descriptor_digest: str
    input_schema: dict
    available: Callable[[], bool]


class ProgressiveToolCatalog:
    """Session-local reviewed catalog and loaded detail generation."""

    def __init__(self):
        self.enabled = False
        self._session = uuid.uuid4().hex
        self._revision = 0
        self._entries = {}
        self._deferred = frozenset()
        self._loaded = set()
        self._availability = {}

    @property
    def generation(self):
        return f"{self._session}.{self._revision}"

    def replace(self, entries, *, enabled, deferred_actions=()):
        index = {}
        entries = tuple(entries)
        if len(entries) > 4096 or type(enabled) is not bool:
            raise ValueError("CATALOG_INDEX_REFUSED")
        for entry in entries:
            if (not _CATALOG_ALIAS.fullmatch(entry.alias) or entry.alias in index
                    or entry.source != "MCP" or not _CATALOG_ALIAS.fullmatch(entry.action)
                    or entry.action in CATALOG_ENVELOPE_IDS
                    or not re.fullmatch(r"(?:sha256:)?[a-f0-9]{64}", entry.descriptor_digest)
                    or any(tag not in ("read", "write", "command", "network") for tag in entry.capabilities)):
                raise ValueError("CATALOG_INDEX_REFUSED")
            index[entry.alias] = entry
        self.enabled = enabled
        self._entries = index
        self._deferred = frozenset(deferred_actions).union(item.action for item in entries)
        self._availability = {}
        self.invalidate()

    def hides(self, action):
        return action in self._deferred

    def invalidate(self):
        self._revision += 1
        self._loaded.clear()

    def _available(self, entry):
        current = entry.available() is True
        if self._availability.get(entry.alias, current) != current:
            self.invalidate()
        self._availability[entry.alias] = current
        return current

    def search(self, *, query=None, alias=None, max_detail_bytes=_CATALOG_DETAIL_MAX_BYTES):
        if not self.enabled:
            return {"status": "CATALOG_OFF"}
        if query is not None and (alias is not None or len(query) > 128):
            return {"status": "CATALOG_QUERY_REFUSED"}
        if alias is not None:
            entry = self._entries.get(alias)
            if entry is None or not self._available(entry):
                return {"status": "CATALOG_TOOL_UNAVAILABLE"}
            detail = {
                "status": "COMPLETE", "provenance": "HOST_REVIEWED_MCP",
                "alias": entry.alias, "generation": self.generation,
                "descriptor_digest": entry.descriptor_digest, "input_schema": deepcopy(entry.input_schema),
            }
            wire = json.dumps(detail, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
            if len(wire.encode("utf-8")) > min(max_detail_bytes, _CATALOG_DETAIL_MAX_BYTES):
                return {"status": "CATALOG_DETAIL_LIMIT"}
            self._loaded.add(entry.alias)
            return detail
        needle = (query or "").casefold()
        hits = []
        for key in sorted(self._entries):
            if needle not in key.casefold():
                continue
            entry = self._entries[key]
            hits.append({"alias": key, "source": entry.source, "capabilities": entry.capabilities,
                         "status": "AVAILABLE" if self._available(entry) else "UNAVAILABLE"})
            if len(hits) == 12:
                break
        return {"status": "INDEX", "hits": hits}

    def resolve(self, envelope):
        if not self.enabled or envelope.get("generation") != self.generation:
            raise ValueError("CATALOG_GENERATION_CHANGED")
        alias = envelope.get("alias")
        if alias not in self._loaded:
            raise ValueError("CATALOG_DETAIL_REQUIRED")
        entry = self._entries[alias]
        if not self._available(entry):
            raise ValueError("CATALOG_TOOL_UNAVAILABLE")
        if envelope.get("descriptor_digest") != entry.descriptor_digest:
            raise ValueError("CATALOG_DESCRIPTOR_CHANGED")
        arguments = envelope.get("arguments")
        if not isinstance(arguments, dict) or not reviewed_catalog_arguments(arguments, entry.input_schema):
            raise ValueError("CATALOG_ARGUMENTS_REFUSED")
        return entry


#: The catalog. One entry per tool the Native Runtime is meant to reach.
CATALOG: tuple[ToolDescriptor, ...] = (
    # -- file / search / tree (pure reads; genuinely concurrent-safe) --------------------
    # Resource declarations are PER-PATH where the tool takes a path. A whole-workspace resource
    # on every read would make concurrency unreachable in practice, which is not the rule: two
    # reads of DIFFERENT paths do not conflict, while two reads of the SAME path do.
    ToolDescriptor(
        tool_id="list_files", schema_version=1, effect_class=ToolEffectClass.PURE_READ,
        arguments=(_S("path", True, "workspace-relative directory to list recursively (default depth 4)"),),
        capabilities=("read",), concurrent_safe=True, resources=("fs:{path}",),
    ),
    ToolDescriptor(
        tool_id="read_file", schema_version=1, effect_class=ToolEffectClass.PURE_READ,
        arguments=(_S("path", True, "workspace-relative file path (no leading slash)"),
                   _I("max_lines", False, "plain mode only: positive maximum LF-delimited lines; preserves CRLF; omit for existing byte-bounded prefix"),
                   _S("mode", False, "plain (default) or page_v1: bounded UTF-8 JSON page with complete-source hash, opaque identity, byte/line ranges and next_offset; no artifact access; failure code E means output budget cannot hold refusal details"),
                   _I("offset", False, "page_v1 only: nonnegative raw byte cursor on a UTF-8 boundary; default 0; source size returns empty EOF"),
                   _I("limit_bytes", False, "page_v1 only: positive maximum source bytes, at most the file cap (default 256 KiB); default 1024; actual page may be smaller to fit complete JSON in wire/output limits"),
                   _S("expected_sha256", False, "page_v1 only: optional lowercase 64-hex SHA256 of the entire bounded source; mismatch refuses"),
                   _S("expected_source_id", False, "page_v1 only: optional opaque source_id from an earlier page; mismatch refuses; never grants path authority")),
        capabilities=("read",), concurrent_safe=True, resources=("fs:{path}",),
    ),
    # `list_dir`/`grep` are the ids the production DD1 catalogue actually registers. The manifest
    # originally called these `list_files`/`search`, which is a *second vocabulary* for the same
    # tools -- precisely the drift §5.1 names. The production ids win because they are the frozen
    # contract; `list_files`/`search` stay declared as aliases so an existing caller keeps working.
    ToolDescriptor(
        tool_id="list_dir", schema_version=1, effect_class=ToolEffectClass.PURE_READ,
        arguments=(_S("path", True, "workspace-relative directory to list (single level; default '.')"),),
        capabilities=("read",), concurrent_safe=True, resources=("fs:{path}",),
    ),
    ToolDescriptor(
        tool_id="grep", schema_version=1, effect_class=ToolEffectClass.PURE_READ,
        arguments=(_S("pattern", True, "Python regular expression to search for"),
                   _S("path", False, "workspace-relative file or directory; default '.'")),
        capabilities=("read",), concurrent_safe=True, resources=("fs:{path}",),
    ),
    ToolDescriptor(
        tool_id="search", schema_version=1, effect_class=ToolEffectClass.PURE_READ,
        arguments=(_S("pattern", True, "Python regular expression to search for"),
                   _S("path", False, "workspace-relative file or directory; default '.'")),
        capabilities=("read",), concurrent_safe=True, resources=("fs:{path}",),
    ),
    ToolDescriptor(
        tool_id="list_tree", schema_version=1, effect_class=ToolEffectClass.PURE_READ,
        arguments=(_S("path", True, "workspace-relative directory to walk (default '.')"),
                   _I("depth", False, "maximum recursion depth, 0..16; default 4")),
        capabilities=("read",), concurrent_safe=True, resources=("fs:{path}",),
    ),
    # git_status/git_diff read the repository's index and history, which every other git-aware
    # call also reads: they are declared against the shared tree resource on purpose.
    ToolDescriptor(
        tool_id="git_status", schema_version=1, effect_class=ToolEffectClass.PURE_READ,
        arguments=(), capabilities=("read", "git"), concurrent_safe=True, resources=("git:index",),
    ),
    ToolDescriptor(
        tool_id="git_diff", schema_version=1, effect_class=ToolEffectClass.PURE_READ,
        arguments=(), capabilities=("read", "git"), concurrent_safe=True, resources=("git:index",),
    ),
    ToolDescriptor(
        tool_id="skill", schema_version=1, effect_class=ToolEffectClass.PURE_READ,
        arguments=(_S("name", True, "skill name from the loaded skill catalogue"),),
        capabilities=("read",), concurrent_safe=True, resources=("fs:skills",),
    ),
    # -- write surface (never concurrent: a write conflicts with itself) ------------------
    ToolDescriptor(
        tool_id="apply_patch", schema_version=1, effect_class=ToolEffectClass.RECONCILABLE_WRITE,
        arguments=(_S("op", True, "one of: create, replace, delete, splice; splice edits one exact UTF-8 byte range in an existing file"),
                   _S("path", True, "workspace-relative file path (no leading slash)"),
                   _S("content", False, "complete new file text for create/replace, replacement range text for splice; omit for delete"),
                   _S("expected_sha256", False, "splice only, required: full lowercase source_sha256 from page_v1; never grants write authority"),
                   _S("expected_source_id", False, "splice only, required: exact page_v1 source_id for the same relative path spelling"),
                   _I("start_byte", False, "splice only, required: nonnegative source byte offset on a UTF-8 boundary"),
                   _I("delete_bytes", False, "splice only, required: nonnegative range length ending on a UTF-8 boundary; unrelated bytes are preserved")),
        capabilities=("write",), timeout_s=60, concurrent_safe=False, resources=("fs:workspace",),
    ),
    ToolDescriptor(
        tool_id="delete_path", schema_version=1, effect_class=ToolEffectClass.RECONCILABLE_WRITE,
        arguments=(_S("path", True, "workspace-relative file to delete"),
                   _S("expected_hash", True, "sha256 prefix of the file's current contents; a mismatch refuses before delete")),
        capabilities=("write",), concurrent_safe=False, resources=("fs:workspace",),
    ),
    ToolDescriptor(
        tool_id="move_path", schema_version=1, effect_class=ToolEffectClass.RECONCILABLE_WRITE,
        arguments=(_S("path", True, "workspace-relative file to move"),
                   _S("new_path", True, "workspace-relative destination path (no leading slash)"),
                   _S("expected_hash", True, "sha256 prefix of the file's current contents; a mismatch refuses before move")),
        capabilities=("write",), concurrent_safe=False, resources=("fs:workspace",),
    ),
    # -- command / tests / run_code --------------------------------------------------------
    # `run_command` is `IDEMPOTENT_COMMAND`, and this is NOT the manifest's own choice: the DD1
    # catalogue (adopted, tested by `test_dd1_tool_family`) declares it so, on the grounds that v1
    # admits only allow-listed command prefixes (DD1 §2.1 and §4.5). Building this catalog first
    # declared it UNKNOWN and that was the *manifest* being wrong -- an independent table quietly
    # classifying a tool more strictly than the contract it was supposed to mirror is the same drift
    # §5.1 forbids, pointing the other way. Aligned to the frozen contract.
    ToolDescriptor(
        tool_id="run_command", schema_version=1, effect_class=ToolEffectClass.IDEMPOTENT_COMMAND,
        arguments=(_A("argv", True, "argument list; argv[0] must be a Host-configured executable alias/path; no shell"),
                   _S("cwd", False, "workspace-relative working directory; default '.'"),
                   _I("timeout_s", False, "seconds; bounded by the Host command timeout")),
        capabilities=("command",), timeout_s=300, concurrent_safe=False, resources=("process:shell",),
    ),
    ToolDescriptor(
        tool_id="run_tests", schema_version=1, effect_class=ToolEffectClass.UNKNOWN,
        arguments=(_A("commands", True, "list containing exactly one argv list, e.g. [['python','-m','pytest','-q']]"),
                   _S("cwd", False, "workspace-relative working directory; default '.'"),
                   _I("timeout_s", False, "seconds; bounded by the Host command timeout")),
        capabilities=("command",), timeout_s=300, concurrent_safe=False, resources=("process:shell",),
    ),
    ToolDescriptor(
        tool_id="run_code", schema_version=1, effect_class=ToolEffectClass.UNKNOWN,
        arguments=(_S("code", True, "Python source passed on stdin; never an argv token or shell string"),
                   _I("timeout_s", False, "seconds; bounded by the Host timeout")),
        capabilities=("command",), timeout_s=120, concurrent_safe=False, resources=("process:shell",),
    ),
    # -- public fetch/search --------------------------------------------------------------
    # Declared NOT concurrent-safe: their effect class is UNKNOWN, and UNKNOWN is a barrier.
    ToolDescriptor(
        tool_id="web_fetch", schema_version=1, effect_class=ToolEffectClass.UNKNOWN,
        arguments=(_S("url", True, "absolute public http(s) URL; private, loopback and link-local targets are refused"),),
        capabilities=("network",), concurrent_safe=False,
        resources=("net:public",),
    ),
    ToolDescriptor(
        tool_id="web_search", schema_version=1, effect_class=ToolEffectClass.UNKNOWN,
        arguments=(_S("query", True),), capabilities=("network",), concurrent_safe=False,
        resources=("net:public",),
        # The search backend is a deployment choice, and §9 UPG3 requires an unconfigured
        # capability to read as unavailable rather than as present-and-empty.
        configured=False, unavailable_reason="no search backend is configured for this deployment",
    ),
    # -- background jobs ------------------------------------------------------------------
    ToolDescriptor(
        tool_id="job_start", schema_version=1, effect_class=ToolEffectClass.NON_IDEMPOTENT_COMMAND,
        arguments=(_A("argv", True, "argument list for one allow-listed background command"),
                   _S("cwd", False, "workspace-relative working directory; default '.'")),
        capabilities=("command", "jobs"),
        concurrent_safe=False, resources=("process:jobs",),
    ),
    ToolDescriptor(
        tool_id="job_kill", schema_version=1, effect_class=ToolEffectClass.NON_IDEMPOTENT_COMMAND,
        arguments=(_S("job_id", True, "the id returned by job_start"),),
        capabilities=("command", "jobs"),
        concurrent_safe=False, resources=("process:jobs",),
    ),
    ToolDescriptor(
        tool_id="job_list", schema_version=1, effect_class=ToolEffectClass.IDEMPOTENT_COMMAND,
        arguments=(), capabilities=("command", "jobs"), concurrent_safe=False, resources=("process:jobs",),
    ),
    ToolDescriptor(
        tool_id="job_output", schema_version=1, effect_class=ToolEffectClass.IDEMPOTENT_COMMAND,
        arguments=(_S("job_id", True, "the id returned by job_start"),
                   _I("max_bytes", False, "maximum trailing stdout bytes to return")),
        capabilities=("command", "jobs"),
        concurrent_safe=False, resources=("process:jobs",),
    ),
    # -- delegation -----------------------------------------------------------------------
    # `brief` is an OBJECT, matching Core's `DelegationRequest.brief` (`dict` with extra="forbid").
    # The manifest first declared it a string, which would have made every real delegation fail at the
    # far end with an argument error the caller could not act on -- so the manifest was corrected to the
    # contract rather than the contract bent to the manifest.
    ToolDescriptor(
        tool_id="delegate_subagent", schema_version=1, effect_class=ToolEffectClass.PURE_READ,
        arguments=(_O("brief", True, "the objective and scope hints; never an authority"),),
        capabilities=("read", "delegate"), timeout_s=300,
        concurrent_safe=False, resources=("session:child",),
    ),
    # WP02 (OPT04): the model-facing artifact readback is DECLARED here -- in the
    # production catalog, as catalogue data -- but gated: configured=False and
    # HIDDEN, so it is structurally unreachable to the model and to the SDK
    # surface. Enabling it (visibility VISIBLE + enabled descriptor + adapter
    # wiring) is the Core-authorization decision WP15 accepts, never a default.
    # Declaring it rather than omitting it follows this module's own rule:
    # "unavailable" must stay distinguishable from "forgotten".
    artifact_readback_descriptor(enabled=False),
    # G01 C2 Task 4: the dedicated failed-check diagnostic page is DECLARED here
    # as catalogue data, default HIDDEN and unconfigured (callable_now is False,
    # so the model schema and the SDK surface never offer it). Registration is
    # the session's own qualified composition decision (DESIGN §9); Core still
    # authorizes every prepare/authorize/issue/settle, and the general
    # `read_artifact` reader stays exactly as it was.
    repair_diagnostic_descriptor(enabled=False),
    # G14: the bounded, non-authoritative plan tool is DECLARED here as catalogue data,
    # default HIDDEN and unconfigured, so the model schema and the SDK surface never
    # offer it and `callable_now` is False. The session's trusted Host gate (a
    # `task-plan.json` sidecar beside host.json) is what registers the enabled
    # descriptor; the tool never reaches Core's authorization surface at all, so
    # "the model declared a step DONE" cannot become Task DONE, budget, turns or
    # permission. Declaring it rather than omitting it follows this module's own
    # rule: "unavailable" must stay distinguishable from "forgotten".
    task_plan_descriptor(enabled=False),
    # G11 note (deliberate non-entry): the persistent-terminal surface is NOT appended to this
    # default catalog. `native_terminal.terminal_io_descriptor()` declares it as catalogue DATA
    # -- default HIDDEN and unconfigured, so `callable_now` is False -- but the default tool set
    # stays exactly the reviewed one. A terminal handle types into a USER's process; that is a
    # user surface (G11.2), not a model tool, and adding a fourth unreachable entry to the
    # frozen "no extra tool" expectation would change a pinned set for no capability gained.
    # A Host that ever wants it registers the enabled descriptor explicitly.
)


def build_catalog() -> ToolManifest:
    """A manifest holding the catalog. The one place the default tool set is assembled."""
    return ToolManifest(CATALOG)


def coding_batch_descriptor():
    """Host opt-in only. The batch returns candidate material scoped by Core."""
    return ToolDescriptor(
        tool_id="delegate_coding_batch", schema_version=1, effect_class=ToolEffectClass.PURE_READ,
        arguments=(_A("children", True,
                      "Two to three {objective, writePaths} objects. Use disjoint workspace-relative paths "
                      "within the confirmed write scope. Core keeps authority and reviews the merged result."),),
        capabilities=("read",), concurrent_safe=False,
    )


class ArtifactRefused(Exception):
    """An artifact read could not be served. Never a silent truncation."""
