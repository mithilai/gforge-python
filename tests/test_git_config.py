from __future__ import annotations

import pytest

from gforge.git_config import (
    GitCommandError,
    get_effective_hooks_path,
    get_global_hooks_path,
    set_global_hooks_path,
    unset_global_hooks_path,
)


def test_reads_a_configured_global_hooks_path():
    def runner(args):
        assert args == ["config", "--global", "--get", "core.hooksPath"]
        return "/home/dev/.gforge/hooks\n"

    assert get_global_hooks_path(runner) == "/home/dev/.gforge/hooks"


def test_an_unset_key_reads_as_none_not_an_error():
    """git exits 1 for a missing key; that is 'unset', not a failure."""

    def runner(args):
        raise GitCommandError(args, 1)

    assert get_global_hooks_path(runner) is None
    assert get_effective_hooks_path(runner) is None


def test_an_empty_value_reads_as_none():
    assert get_global_hooks_path(lambda args: "   \n") is None


def test_a_real_git_failure_still_propagates():
    def runner(args):
        raise GitCommandError(args, 128, "fatal: not in a git directory")

    with pytest.raises(GitCommandError):
        get_global_hooks_path(runner)


def test_effective_path_reads_the_repository_scoped_value():
    def runner(args):
        assert args == ["config", "--get", "core.hooksPath"]
        return "/repo/.husky\n"

    assert get_effective_hooks_path(runner) == "/repo/.husky"


def test_setting_the_hooks_path_writes_the_global_scope():
    calls = []
    set_global_hooks_path("/home/dev/.gforge/hooks", lambda args: calls.append(args) or "")
    assert calls == [["config", "--global", "core.hooksPath", "/home/dev/.gforge/hooks"]]


@pytest.mark.parametrize("returncode", [1, 5])
def test_unsetting_tolerates_an_already_absent_key(returncode):
    """1 = key not set, 5 = section missing. Neither is an error for uninstall."""

    def runner(args):
        raise GitCommandError(args, returncode)

    unset_global_hooks_path(runner)  # must not raise


def test_unsetting_propagates_a_genuine_failure():
    def runner(args):
        raise GitCommandError(args, 128, "fatal: could not lock config file")

    with pytest.raises(GitCommandError):
        unset_global_hooks_path(runner)
