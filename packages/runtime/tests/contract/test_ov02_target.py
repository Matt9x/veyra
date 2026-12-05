"""OV02 target projection: isolated paths, no Desktop writes or admissions."""
import importlib
import importlib.util
import os
from pathlib import Path

import pytest


def _module():
    assert importlib.util.find_spec("zonghe_runtime.desktop.task_drafts") is not None, (
        "OV02 requires an explicit target projection before dispatch")
    return importlib.import_module("zonghe_runtime.desktop.task_drafts")


def _project(tmp_path, prompt="在桌面上新建一个py文件，输出helloworld", **kwargs):
    workspace = tmp_path / "workspace"
    workspace.mkdir(exist_ok=True)
    desktop = tmp_path / "redirected-desktop"
    desktop.mkdir(exist_ok=True)
    values = dict(selected_workspace=workspace, workspace_allowlist=(workspace,),
                  desktop_resolver=lambda: desktop)
    values.update(kwargs)
    return _module().project_target(prompt, **values)


def test_original_uat_target_is_preserved_and_blocked_before_admission(tmp_path):
    target = _project(tmp_path)
    assert set(target) == {"kind", "sourceText", "displayPath", "selectedWorkspacePath",
                           "admittedWorkspacePath", "status", "reasonCodes", "decisionRequired"}
    assert target["kind"] == "WINDOWS_DESKTOP"
    assert target["sourceText"] == "桌面"
    assert target["displayPath"] == str(tmp_path / "redirected-desktop")
    assert target["selectedWorkspacePath"] == str(tmp_path / "workspace")
    assert target["admittedWorkspacePath"] is None
    assert target["status"] == "NEEDS_USER_DECISION"
    assert "TARGET_OUTSIDE_WORKSPACE" in target["reasonCodes"]
    assert target["decisionRequired"] is True
    assert _module().target_blocks_dispatch(target)
    assert list((tmp_path / "redirected-desktop").iterdir()) == []


@pytest.mark.parametrize("prompt,source", [
    ("Create a Python file on the Desktop", "Desktop"),
    ("Save hello.py to Windows Desktop", "Windows Desktop"),
    ("请将文件写到桌面目录", "桌面"),
    ("桌面上创建 hello.py", "桌面"),
])
def test_explicit_known_folder_variants_use_trusted_resolver(tmp_path, prompt, source):
    target = _project(tmp_path, prompt)
    assert target["kind"] == "WINDOWS_DESKTOP"
    assert target["sourceText"] == source
    assert target["displayPath"] == str(tmp_path / "redirected-desktop")
    assert target["status"] == "NEEDS_USER_DECISION"


@pytest.mark.parametrize("prompt", ["修复桌面应用的布局", "Read DesktopService code", "介绍桌面端产品"])
def test_desktop_product_mentions_do_not_become_file_targets(tmp_path, prompt):
    def forbidden_resolve():
        pytest.fail("non-target mention must not call Known Folder resolver")
    target = _project(tmp_path, prompt, desktop_resolver=forbidden_resolve)
    assert target["kind"] == "WORKSPACE"
    assert target["sourceText"] is None
    assert target["displayPath"] == str(tmp_path / "workspace")


@pytest.mark.parametrize("prompt", [
    "Create desktop.py in the workspace", "Create Desktop.txt in the workspace",
    "Create my-desktop.py in the workspace", "Create 桌面.py in the workspace",
    "Create notes/Desktop/hello.py", "Create `Desktop/hello.py`", "Create `桌面/hello.py`",
])
def test_filename_and_relative_path_components_are_not_known_folder_targets(tmp_path, prompt):
    def forbidden_resolve():
        pytest.fail("filename/path component is not a Known Folder target")
    target = _project(tmp_path, prompt, desktop_resolver=forbidden_resolve)
    assert target["kind"] == "WORKSPACE"
    assert not _module().preflight_blocked(target)


def test_input_file_and_explicit_desktop_destination_remain_distinct(tmp_path):
    target = _project(tmp_path, "read source.txt and create on Desktop.")
    assert target["kind"] == "WINDOWS_DESKTOP"
    assert _module().preflight_blocked(target)


def test_known_folder_resolution_failure_never_guesses_user_profile(tmp_path, monkeypatch):
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "guessed-profile"))
    def unavailable():
        raise OSError("provider body must not enter the projection")
    target = _project(tmp_path, desktop_resolver=unavailable)
    assert target["kind"] == "WINDOWS_DESKTOP"
    assert target["displayPath"] is None
    assert target["status"] == "UNRESOLVED"
    assert target["reasonCodes"] == ["KNOWN_FOLDER_UNAVAILABLE"]
    assert _module().target_blocks_dispatch(target)


def test_picker_and_host_allowlist_never_forge_core_admission(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    target = _project(tmp_path, desktop_resolver=lambda: workspace)
    assert target["admittedWorkspacePath"] is None
    assert target["status"] == "UNRESOLVED"
    assert "CORE_ADMISSION_REQUIRED" in target["reasonCodes"]
    assert _module().target_blocks_dispatch(target)
    assert not _module().preflight_blocked(target)


def test_core_admitted_path_and_scopes_are_checked_separately(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    authorized = _project(tmp_path, desktop_resolver=lambda: workspace,
                          admitted_workspace=workspace, write_scopes=(".",))
    assert authorized["status"] == "AUTHORIZED"
    assert authorized["admittedWorkspacePath"] == str(workspace)
    assert authorized["decisionRequired"] is False
    assert not _module().target_blocks_dispatch(authorized)
    no_scope = _project(tmp_path, desktop_resolver=lambda: workspace,
                        admitted_workspace=workspace, write_scopes=())
    assert no_scope["status"] == "OUTSIDE_SCOPE"
    assert "CORE_WRITE_SCOPE_REQUIRED" in no_scope["reasonCodes"]
    wrong_core = _project(tmp_path, desktop_resolver=lambda: workspace,
                          admitted_workspace=tmp_path / "other", write_scopes=(".",))
    assert wrong_core["status"] == "OUTSIDE_SCOPE"
    assert "CORE_WORKSPACE_MISMATCH" in wrong_core["reasonCodes"]


def test_host_allowlist_remains_required_with_core_admission(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    target = _project(tmp_path, desktop_resolver=lambda: workspace,
                      workspace_allowlist=(tmp_path / "different",),
                      admitted_workspace=workspace, write_scopes=(".",))
    assert target["status"] == "OUTSIDE_SCOPE"
    assert "WORKSPACE_NOT_AUTHORIZED" in target["reasonCodes"]
    assert _module().target_blocks_dispatch(target)


@pytest.mark.parametrize("protection,expected", [
    (dict(must_not_modify=(".",)), "MUST_NOT_MODIFY"),
    (dict(host_private_paths=(".",)), "PRIVATE_HOST_PATH"),
])
def test_core_scope_cannot_override_existing_protection(tmp_path, protection, expected):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    target = _project(tmp_path, desktop_resolver=lambda: workspace,
                      admitted_workspace=workspace, write_scopes=(".",), **protection)
    assert target["status"] == "OUTSIDE_SCOPE"
    assert expected in target["reasonCodes"]


def test_sensitive_target_is_refused_without_exposing_secret_content(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    sensitive = workspace / ".ssh"
    sensitive.mkdir()
    target = _project(tmp_path, desktop_resolver=lambda: sensitive,
                      admitted_workspace=workspace, write_scopes=(".",))
    assert target["status"] == "OUTSIDE_SCOPE"
    assert "SENSITIVE_PATH" in target["reasonCodes"]


def test_reparse_guard_is_used_before_normalization(tmp_path, monkeypatch):
    from zonghe_runtime.runtime.native_paths import NativePathRefused
    module = _module()
    original = module.reject_reparse_segments
    redirected = tmp_path / "redirected-desktop"
    observed = []
    def refuse_reparse(path):
        observed.append(Path(path))
        if Path(path) == redirected:
            raise NativePathRefused("REPARSE_PATH")
        return original(path)
    monkeypatch.setattr(module, "reject_reparse_segments", refuse_reparse)
    target = _project(tmp_path)
    assert redirected in observed
    assert "REPARSE_PATH" in target["reasonCodes"]
    assert target["status"] == "NEEDS_USER_DECISION"
    assert _module().target_blocks_dispatch(target)


def test_explicit_absolute_path_is_preserved_without_fallback(tmp_path):
    outside = tmp_path / "elsewhere" / "hello.py"
    target = _project(tmp_path, f"在 `{outside}` 新建一个py文件")
    assert target["kind"] == "EXPLICIT_PATH"
    assert target["sourceText"] == str(outside)
    assert target["displayPath"] == str(outside)
    assert target["status"] == "NEEDS_USER_DECISION"
    assert "TARGET_OUTSIDE_WORKSPACE" in target["reasonCodes"]


def test_quoted_input_path_does_not_hide_standalone_desktop_target(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    prompt = f"在桌面上新建 hello.py，先读取 `{workspace / 'guide.txt'}`"
    target = _project(tmp_path, prompt)
    assert target["kind"] == "WINDOWS_DESKTOP"
    assert target["sourceText"] == "桌面"
    assert target["displayPath"] == str(tmp_path / "redirected-desktop")
    assert _module().preflight_blocked(target)


def test_literal_desktop_path_remains_explicit_user_path(tmp_path):
    outside = tmp_path / "Desktop" / "hello.py"
    def forbidden_resolve():
        pytest.fail("literal path must not be replaced by Known Folder")
    target = _project(tmp_path, f"在 `{outside}` 新建 hello.py", desktop_resolver=forbidden_resolve)
    assert target["kind"] == "EXPLICIT_PATH"
    assert target["sourceText"] == str(outside)
    assert target["displayPath"] == str(outside)


def test_explicit_malformed_path_is_projected_as_unresolved(tmp_path):
    path = tmp_path / "workspace" / ".." / "elsewhere"
    target = _project(tmp_path, f"在 `{path}` 新建 hello.py")
    assert target["kind"] == "EXPLICIT_PATH"
    assert target["sourceText"] == str(path)
    assert target["displayPath"] is None
    assert target["status"] == "UNRESOLVED"
    assert target["reasonCodes"] == ["PATH_INVALID"]
    assert _module().preflight_blocked(target)


def test_specific_core_file_scope_does_not_authorize_desktop_directory(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    target = _project(tmp_path, desktop_resolver=lambda: workspace,
                      admitted_workspace=workspace, write_scopes=("hello.py",))
    assert target["status"] == "OUTSIDE_SCOPE"
    assert target["reasonCodes"] == ["CORE_WRITE_SCOPE_REQUIRED"]
    assert _module().target_blocks_dispatch(target)


def test_nonexplicit_workspace_projection_does_not_add_a_new_gate(tmp_path):
    target = _project(tmp_path, "读取当前项目的 README")
    assert target["kind"] == "WORKSPACE"
    assert not _module().preflight_blocked(target)
    assert not _module().target_blocks_dispatch(target)


def test_unresolved_location_does_not_fallback_to_workspace(tmp_path):
    target = _project(tmp_path, "请在那个目录新建一个py文件")
    assert target["kind"] == "UNRESOLVED"
    assert target["sourceText"] == "那个目录"
    assert target["displayPath"] is None
    assert target["status"] == "UNRESOLVED"
    assert target["reasonCodes"] == ["TARGET_LOCATION_UNRESOLVED"]


@pytest.mark.skipif(os.name != "nt", reason="Windows Known Folder platform API")
def test_real_known_folder_lookup_is_read_only_and_absolute():
    desktop = _module().resolve_windows_desktop()
    assert isinstance(desktop, Path)
    assert desktop.is_absolute()
    assert "USERPROFILE" not in str(desktop)
