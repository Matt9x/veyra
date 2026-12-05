"""Owner read sampling controls; dependency failures are explicit fault injection."""
from copy import deepcopy
import hashlib
import json
from types import SimpleNamespace

import pytest

from zonghe_runtime.desktop.facade import IntegratedDesktopFacade
from zonghe_runtime.runtime.session import SessionRefused


def fixture_facade(tmp_path):
    authority = dict(schema_version=3, task_id="task", authority_revision=1, engine_generation=1,
        execution_metadata={"tool_effects": {"read_file": "PURE_READ"}},
        spec=dict(task_id="task", repo_root=str(tmp_path), success_conditions=[]))
    host = tmp_path / "host.json"
    host.write_text(json.dumps(dict(task_id="task", workspace_id="workspace")), encoding="utf-8")
    calls = []
    class Core:
        task_id="task"; _run_id="run"; holder="holder"; owner_epoch=1
        authority_revision=1; engine_generation=1
        def verify_owner(self):
            calls.append("owner"); return SimpleNamespace(valid=True, epoch=self.owner_epoch)
        def budget_view(self):
            calls.append("budget")
            return dict(task_id=self.task_id, authority_revision=self.authority_revision,
                engine_generation=self.engine_generation, authority=deepcopy(authority))
        def list_human_reviews(self): calls.append("list"); return ()
        def acceptance_status(self): calls.append("acceptance"); raise RuntimeError("injected offline")
    facade = object.__new__(IntegratedDesktopFacade)
    facade._session = SimpleNamespace(core=Core(), run_id="run", workspace=tmp_path,
        native_host_config=host, _require_owner_thread=lambda: calls.append("thread"))
    return facade, authority, calls


def test_independent_full_authority_includes_execution_metadata(tmp_path):
    facade, authority, calls = fixture_facade(tmp_path)
    result = facade.native_review_sample()
    expected = hashlib.sha256(json.dumps(authority, sort_keys=True, separators=(",", ":"),
        ensure_ascii=False).encode()).hexdigest()
    assert result["verified"] is True
    assert result["identity"]["authorityDigest"] == expected
    assert result["acceptance"] is None and result["acceptanceReasonCode"]
    assert calls == ["thread", "owner", "budget", "list", "acceptance", "budget", "owner"]


@pytest.mark.parametrize("change", ["authority", "epoch", "generation", "run", "holder", "workspace", "session"])
def test_sampling_identity_change_fails_closed(tmp_path, change):
    facade, authority, calls = fixture_facade(tmp_path)
    core = facade._session.core
    original = core.list_human_reviews
    def changed():
        if change == "authority": authority["execution_metadata"]["changed"] = True
        elif change == "epoch": core.owner_epoch += 1
        elif change == "generation": core.engine_generation += 1
        elif change == "run": core._run_id = "other"
        elif change == "workspace": facade._session.workspace = tmp_path / "other"
        elif change == "session": facade._session = SimpleNamespace(**vars(facade._session))
        else: core.holder = "other"
        return original()
    core.list_human_reviews = changed
    result = facade.native_review_sample()
    assert result["verified"] is False
    assert "REVIEW_IDENTITY_CHANGED" in result["reasonCodes"]


@pytest.mark.parametrize("bad", [None, "review-digest", True])
def test_authority_missing_or_not_document_never_reuses_review_digest(tmp_path, bad):
    facade, _, _ = fixture_facade(tmp_path)
    facade._session.core.budget_view = lambda: dict(authority=bad)
    result = facade.native_review_sample()
    assert result["verified"] is False
    assert result["identity"]["authorityDigest"] is None


def test_equivalent_facade_accept_entry_is_closed(tmp_path):
    facade, _, _ = fixture_facade(tmp_path)
    with pytest.raises(SessionRefused, match="REVIEW_DISPLAY_BINDING_REQUIRED"):
        facade.native_decide_output(request_id="request", review_id="review", decision="accept")
