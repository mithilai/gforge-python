from __future__ import annotations

import json
import os
import sys

import pytest

from gforge.environment import Environment, GitInfo, HomeInfo, PlatformInfo, ShellInfo
from gforge.git_config import GitCommandError
from gforge.hooks import (
    PRE_COMMIT_FILE_NAME,
    SCANNER_FILE_NAME,
    get_scanner_content,
    resolve_hooks_directory,
    resolve_state_path,
    resolve_update_cache_path,
)
from gforge.installer import (
    format_install_result,
    install_managed_hooks,
    uninstall_managed_hooks,
    update_managed_hooks,
    verify_managed_hooks,
)


class FakeGit:
    """An in-memory stand-in for the global git config."""

    def __init__(self, global_hooks_path=None, local_hooks_path=None):
        self.global_hooks_path = global_hooks_path
        self.local_hooks_path = local_hooks_path
        self.calls = []

    def __call__(self, args):
        self.calls.append(list(args))

        if args[:3] == ["config", "--global", "--get"] and args[3] == "core.hooksPath":
            if self.global_hooks_path is None:
                raise GitCommandError(args, 1)
            return self.global_hooks_path + "\n"

        if args[:2] == ["config", "--get"] and args[2] == "core.hooksPath":
            effective = self.local_hooks_path or self.global_hooks_path
            if effective is None:
                raise GitCommandError(args, 1)
            return effective + "\n"

        if args[:3] == ["config", "--global", "--unset"]:
            if self.global_hooks_path is None:
                raise GitCommandError(args, 5)
            self.global_hooks_path = None
            return ""

        if args[:2] == ["config", "--global"] and args[2] == "core.hooksPath":
            self.global_hooks_path = args[3]
            return ""

        raise AssertionError(f"unexpected git call: {args}")


def make_environment(home, platform_name=None, git_available=True):
    platform_name = platform_name or sys.platform
    return Environment(
        platform=PlatformInfo(name=platform_name, arch="x86_64", supported=True, is_wsl=False),
        home=HomeInfo(path=str(home), present=True),
        shell=ShellInfo(path="/bin/bash", name="bash", supported=True),
        git=GitInfo(available=git_available, version="2.45.1", raw_version="git version 2.45.1"),
    )


@pytest.fixture
def home(tmp_path):
    return tmp_path / "home"


# --- install -----------------------------------------------------------------


def test_install_writes_the_managed_files_and_points_git_at_them(home):
    git = FakeGit()
    result = install_managed_hooks(environment=make_environment(home), runner=git)

    assert result.ok and result.exit_code == 0
    hooks_directory = resolve_hooks_directory(str(home))
    assert git.global_hooks_path == str(hooks_directory)

    scanner = hooks_directory / SCANNER_FILE_NAME
    hook = hooks_directory / PRE_COMMIT_FILE_NAME
    assert scanner.read_text(encoding="utf-8") == get_scanner_content()
    assert SCANNER_FILE_NAME in hook.read_text(encoding="utf-8")
    # No temp files left behind by the atomic write.
    assert not list(hooks_directory.glob("*.gforge-tmp"))


def test_install_records_a_previous_hooks_path_for_uninstall(home):
    git = FakeGit(global_hooks_path="/existing/hooks")
    install_managed_hooks(environment=make_environment(home), runner=git)

    state = json.loads(resolve_state_path(str(home)).read_text(encoding="utf-8"))
    assert state["previousCoreHooksPath"] == "/existing/hooks"
    assert state["managedBy"] == "gforge"
    assert state["gforgeFlavor"] == "python"


def test_install_is_idempotent_and_never_overwrites_the_original_backup(home):
    git = FakeGit(global_hooks_path="/existing/hooks")
    environment = make_environment(home)

    install_managed_hooks(environment=environment, runner=git)
    # A second run now sees GForge's own path as current; the backup must survive.
    install_managed_hooks(environment=environment, runner=git)
    install_managed_hooks(environment=environment, runner=git)

    state = json.loads(resolve_state_path(str(home)).read_text(encoding="utf-8"))
    assert state["previousCoreHooksPath"] == "/existing/hooks"


def test_install_preserves_a_corrupt_state_file_instead_of_discarding_it(home):
    state_path = resolve_state_path(str(home))
    state_path.parent.mkdir(parents=True, exist_ok=True)
    state_path.write_text("{not json", encoding="utf-8")

    install_managed_hooks(environment=make_environment(home), runner=FakeGit())

    assert state_path.with_name(state_path.name + ".corrupt").exists()
    assert json.loads(state_path.read_text(encoding="utf-8"))["managedBy"] == "gforge"


def test_install_fails_preflight_without_git(home):
    environment = make_environment(home, git_available=False)
    result = install_managed_hooks(environment=environment, runner=FakeGit())

    assert not result.ok and result.exit_code == 1
    assert "Git is required but was not found." in result.messages
    assert not resolve_hooks_directory(str(home)).exists()


def test_install_fails_preflight_on_an_unsupported_platform(home):
    environment = Environment(
        platform=PlatformInfo(name="aix", arch="ppc64", supported=False, is_wsl=False),
        home=HomeInfo(path=str(home), present=True),
        shell=ShellInfo(path=None, name=None, supported=False),
        git=GitInfo(available=True, version="2.45.1", raw_version="git version 2.45.1"),
    )
    result = install_managed_hooks(environment=environment, runner=FakeGit())

    assert not result.ok
    assert "Unsupported platform: aix" in result.messages


@pytest.mark.skipif(os.name == "nt", reason="POSIX file modes are not enforced on Windows")
def test_install_marks_the_hook_executable(home):
    install_managed_hooks(environment=make_environment(home), runner=FakeGit())
    mode = (resolve_hooks_directory(str(home)) / PRE_COMMIT_FILE_NAME).stat().st_mode
    assert mode & 0o111


# --- update ------------------------------------------------------------------


def test_update_refreshes_a_stale_engine(home):
    git = FakeGit()
    environment = make_environment(home)
    install_managed_hooks(environment=environment, runner=git)

    scanner = resolve_hooks_directory(str(home)) / SCANNER_FILE_NAME
    scanner.write_text("# tampered\n", encoding="utf-8")

    result = update_managed_hooks(environment=environment, runner=git)

    assert result.ok and result.command == "update"
    assert scanner.read_text(encoding="utf-8") == get_scanner_content()
    assert "Updated managed hooks" in format_install_result(result)


# --- uninstall ---------------------------------------------------------------


def test_uninstall_restores_the_previous_hooks_path_and_removes_owned_files(home):
    git = FakeGit(global_hooks_path="/existing/hooks")
    environment = make_environment(home)
    install_managed_hooks(environment=environment, runner=git)

    result = uninstall_managed_hooks(environment=environment, runner=git)

    assert result.ok
    assert git.global_hooks_path == "/existing/hooks"
    assert not resolve_hooks_directory(str(home)).exists()
    assert not resolve_state_path(str(home)).exists()


def test_uninstall_unsets_the_hooks_path_when_there_was_none_before(home):
    git = FakeGit()
    environment = make_environment(home)
    install_managed_hooks(environment=environment, runner=git)

    result = uninstall_managed_hooks(environment=environment, runner=git)

    assert git.global_hooks_path is None
    assert any("Removed global core.hooksPath" in message for message in result.messages)


def test_uninstall_leaves_a_foreign_hooks_path_alone(home):
    git = FakeGit()
    environment = make_environment(home)
    install_managed_hooks(environment=environment, runner=git)
    git.global_hooks_path = "/someone/elses/hooks"

    result = uninstall_managed_hooks(environment=environment, runner=git)

    assert git.global_hooks_path == "/someone/elses/hooks"
    assert any("Skipped core.hooksPath restore" in message for message in result.messages)


def test_uninstall_keeps_files_it_does_not_own(home):
    git = FakeGit()
    environment = make_environment(home)
    install_managed_hooks(environment=environment, runner=git)

    stray = resolve_hooks_directory(str(home)) / "commit-msg"
    stray.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")

    result = uninstall_managed_hooks(environment=environment, runner=git)

    assert stray.exists()
    assert any("Left non-empty GForge directories" in message for message in result.messages)


def test_uninstall_is_safe_to_run_twice(home):
    git = FakeGit()
    environment = make_environment(home)
    install_managed_hooks(environment=environment, runner=git)

    assert uninstall_managed_hooks(environment=environment, runner=git).ok
    assert uninstall_managed_hooks(environment=environment, runner=git).ok


# --- verify ------------------------------------------------------------------


def test_verify_passes_on_a_healthy_installation(home):
    git = FakeGit()
    environment = make_environment(home)
    install_managed_hooks(environment=environment, runner=git)

    report = verify_managed_hooks(environment=environment, runner=git)
    statuses = {check.label: check.status for check in report.checks}

    assert statuses["hooks-path"] == "PASS"
    assert statuses["hooks-directory"] == "PASS"
    assert statuses[f"{SCANNER_FILE_NAME}-content"] == "PASS"
    assert statuses[f"{PRE_COMMIT_FILE_NAME}-content"] == "PASS"
    assert "FAIL" not in statuses.values()


def test_verify_reports_a_stale_engine(home):
    git = FakeGit()
    environment = make_environment(home)
    install_managed_hooks(environment=environment, runner=git)
    (resolve_hooks_directory(str(home)) / SCANNER_FILE_NAME).write_text("# old", encoding="utf-8")

    report = verify_managed_hooks(environment=environment, runner=git)
    check = next(c for c in report.checks if c.label == f"{SCANNER_FILE_NAME}-content")

    assert check.status == "FAIL"
    assert "gforge update" in check.detail


def test_verify_warns_when_a_repo_local_hooks_path_shadows_gforge(home):
    git = FakeGit()
    environment = make_environment(home)
    install_managed_hooks(environment=environment, runner=git)
    git.local_hooks_path = "/repo/.husky"

    report = verify_managed_hooks(environment=environment, runner=git)
    warning = next(c for c in report.checks if c.label == "effective-hooks-path")

    assert warning.status == "WARN"
    assert "/repo/.husky" in warning.detail


def test_verify_reports_a_missing_installation(home):
    report = verify_managed_hooks(environment=make_environment(home), runner=FakeGit())
    statuses = {check.label: check.status for check in report.checks}

    assert statuses["hooks-path"] == "FAIL"
    assert statuses["hooks-directory"] == "FAIL"


def test_verify_never_writes_anything(home):
    report = verify_managed_hooks(environment=make_environment(home), runner=FakeGit())
    assert report.hooks_directory is not None
    assert not (home / ".gforge").exists()


def test_verify_survives_a_broken_git(home):
    def broken(args):
        raise GitCommandError(args, 128, "fatal: not a git repository")

    report = verify_managed_hooks(environment=make_environment(home), runner=broken)
    assert any(check.label == "hooks-path" for check in report.checks)


def test_uninstall_also_removes_the_update_check_cache(home):
    """The version-check cache is GForge-owned, so uninstall must clear it too."""
    git = FakeGit()
    environment = make_environment(home)
    install_managed_hooks(environment=environment, runner=git)

    cache = resolve_update_cache_path(str(home))
    cache.write_text('{"checkedAt": 0, "latest": "9.9.9"}', encoding="utf-8")

    uninstall_managed_hooks(environment=environment, runner=git)

    assert not cache.exists()
    assert not (home / ".gforge").exists()
