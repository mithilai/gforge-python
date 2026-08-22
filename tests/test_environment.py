from __future__ import annotations

import subprocess

import pytest

from gforge.environment import detect_environment


def fake_git(version: str = "git version 2.45.1"):
    def runner(args):
        assert args[0] == "git"
        return version + "\n"

    return runner


def missing_git(args):
    raise FileNotFoundError("git")


def test_detects_a_supported_platform_home_shell_and_git(tmp_path):
    environment = detect_environment(
        env={"SHELL": "/bin/zsh"},
        platform_name="darwin",
        arch="arm64",
        home_directory=str(tmp_path),
        runner=fake_git(),
    )

    assert environment.platform.supported
    assert environment.platform.arch == "arm64"
    assert not environment.platform.is_wsl
    assert environment.home.present and environment.home.path == str(tmp_path)
    assert environment.shell.name == "zsh"
    assert environment.shell.supported
    assert environment.git.available
    assert environment.git.version == "2.45.1"


def test_marks_an_unsupported_platform():
    environment = detect_environment(
        env={}, platform_name="aix", arch="ppc64", home_directory="/home/x", runner=fake_git()
    )
    assert not environment.platform.supported


def test_flags_wsl_only_on_linux():
    linux = detect_environment(
        env={"WSL_DISTRO_NAME": "Ubuntu", "SHELL": "/bin/bash"},
        platform_name="linux",
        home_directory="/home/x",
        runner=fake_git(),
    )
    assert linux.platform.is_wsl

    windows = detect_environment(
        env={"WSL_DISTRO_NAME": "Ubuntu"},
        platform_name="win32",
        home_directory="C:/Users/x",
        runner=fake_git(),
    )
    assert not windows.platform.is_wsl


def test_reports_missing_git_without_raising():
    environment = detect_environment(
        env={}, platform_name="linux", home_directory="/home/x", runner=missing_git
    )
    assert not environment.git.available
    assert environment.git.version is None
    assert environment.git.error == "FileNotFoundError"


def test_reports_a_failing_git_invocation_as_unavailable():
    def failing(args):
        raise subprocess.CalledProcessError(1, args)

    environment = detect_environment(
        env={}, platform_name="linux", home_directory="/home/x", runner=failing
    )
    assert not environment.git.available


@pytest.mark.parametrize(
    ("env", "expected_name", "supported"),
    [
        ({"SHELL": "C:/Program Files/Git/usr/bin/bash.exe"}, "bash", True),
        ({"POWERSHELL_DISTRIBUTION_CHANNEL": "MSI"}, "pwsh", True),
        ({"ComSpec": "C:\\Windows\\System32\\cmd.exe"}, "cmd", False),
        ({}, None, False),
    ],
)
def test_windows_shell_detection_prefers_a_real_shell_hint(env, expected_name, supported):
    """PSModulePath is inherited everywhere on Windows, so it cannot be trusted."""
    environment = detect_environment(
        env=env, platform_name="win32", home_directory="C:/Users/x", runner=fake_git()
    )
    assert environment.shell.name == expected_name
    assert environment.shell.supported is supported


def test_home_falls_back_through_environment_variables():
    environment = detect_environment(
        env={"USERPROFILE": "C:/Users/dev"},
        platform_name="win32",
        home_directory=None,
        runner=fake_git(),
    )
    assert environment.home.present
    assert "dev" in (environment.home.path or "")
