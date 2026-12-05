"""Shared harness for the ADR-0040 P4-A authority suites.

One copy on purpose. Two suites need the same "one scripted run to a terminal state"
shape, and the divergence this repository has already been bitten by comes from each
holder keeping its own copy of a recipe.

`Harness.run` closes its store before returning: on Windows the temporary directory is
removed when its `with` block exits, which happens *before* test-level `addCleanup`
runs, so a store closed later leaves an undeletable file behind.
"""

from __future__ import annotations

from pathlib import Path

from veritas.contracts import ActorDecision, Criterion, ProviderResponse, TaskSpec
from veritas.owner_migration import DisposableFixtureScope
from veritas.runner import AgentRunner, ToolRuntime
from veritas.store import StateStore

TASK_ID = "task-supersede"


def make_spec(root: str, description: str = "acted", criterion_id: str = "C1") -> TaskSpec:
    return TaskSpec(
        task_id=TASK_ID,
        repo_root=root,
        request="prove you can read the repo",
        success_conditions=[
            Criterion(criterion_id=criterion_id, description=description, evidence_method="read_file")
        ],
    )


def read(path: str = "README.md") -> ActorDecision:
    return ActorDecision(kind="tool_call", name="read_file", args={"path": path})


def finish(criterion_id: str = "C1", ref: str = "file:README.md") -> ActorDecision:
    return ActorDecision(
        kind="propose_finish", criterion_evidence_refs={criterion_id: [ref]}, rationale="done"
    )


class ScriptedActor:
    provider_id = "fixture"
    model_id = "adr0040-scripted"

    def __init__(self, decisions=None):
        self.decisions = list(decisions) if decisions is not None else [read(), finish()]
        self.calls = 0

    @property
    def manifest(self):
        return {"provider_id": self.provider_id, "model_id": self.model_id, "config_hash": "fixture"}

    def decide_response(self, context):
        decision = self.decisions[min(self.calls, len(self.decisions) - 1)]
        self.calls += 1
        return ProviderResponse(decision=decision)


class Harness:
    """One run per explicitly supplied disposable fixture scope.

    ``reader`` is the seam P4-B fills with ``derive(base_spec, acceptance_events)``; the
    product fills it by re-reading the persisted task spec (see
    ``ProductWiringTests``), so an injected fake here stands in for a real durable
    source rather than for nothing.
    """

    def __init__(self) -> None:
        self.last_report = None
        self.runner = None
        self.store = None
        self.probe_result = None

    def run(
        self,
        fixture_scope: DisposableFixtureScope,
        *,
        reader=None,
        decisions=None,
        long_task=None,
        criterion_id: str = "C1",
        probe=None,
        provider=None,
        spec: TaskSpec | None = None,
        runtime: ToolRuntime | None = None,
        preexisting_paths: set[str] | None = None,
    ):
        """``spec`` and ``runtime`` are for the suites that need a world with more than one
        criterion or a task that writes files (P4-G's dogfood runs). They exist here rather
        than as a second harness because ``make_spec`` plus ``ToolRuntime(root)`` is a
        single-source recipe for the store and teardown order, and a suite that needs a wider
        world has to extend that recipe, not copy it.
        """
        if type(fixture_scope) is not DisposableFixtureScope:
            # G07.2 migration adapter: the pre-contract suites pass a temporary
            # directory. Bind a real DisposableFixtureScope to that test-owned tree
            # instead of weakening the guard; the runner still receives a scope and
            # still passes `permits()` against its workspace/state pair.
            if isinstance(fixture_scope, (str, Path)):
                compatibility_root = Path(fixture_scope).resolve()
                if not compatibility_root.is_dir():
                    raise TypeError("fixture_scope path must be an existing directory")
                compatibility_scope = DisposableFixtureScope()
                compatibility_scope.root = compatibility_root
                fixture_scope = compatibility_scope
            else:
                raise TypeError("fixture_scope must be an explicit DisposableFixtureScope")
        root = fixture_scope.root
        (root / "README.md").write_text("fixture\n", encoding="utf-8")
        spec = spec or make_spec(str(root), criterion_id=criterion_id)
        store = StateStore(root / "state.sqlite3")
        actual_provider = provider if provider is not None else ScriptedActor(decisions)
        try:
            runner = AgentRunner(
                provider=fixture_scope.bind_provider(actual_provider),
                runtime=runtime or ToolRuntime(root),
                store=store,
                fixture_scope=fixture_scope,
                long_task=long_task,
                authority_reader=reader,
                preexisting_paths=preexisting_paths,
            )
            result = runner.run(spec)
            self.last_report = runner._last_report
            # ``probe`` runs while the store is still open, so a suite can read back what
            # the run persisted without every suite re-implementing the teardown order.
            self.probe_result = probe(runner, store) if probe is not None else None
            return result, spec
        finally:
            store.close()
