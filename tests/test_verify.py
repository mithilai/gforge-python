from __future__ import annotations

from gforge.environment import Environment, GitInfo, HomeInfo, PlatformInfo, ShellInfo
from gforge.verify import (
    Check,
    ManagedHooksReport,
    create_verification_report,
    format_verification_report,
)


def environment(*, platform_ok=True, home_ok=True, shell_ok=True, git_ok=True):
    return Environment(
        platform=PlatformInfo(
            name="linux" if platform_ok else "aix",
            arch="x86_64",
            supported=platform_ok,
            is_wsl=False,
        ),
        home=HomeInfo(path="/home/dev" if home_ok else None, present=home_ok),
        shell=ShellInfo(
            path="/bin/bash" if shell_ok else None,
            name="bash" if shell_ok else None,
            supported=shell_ok,
        ),
        git=GitInfo(
            available=git_ok,
            version="2.45.1" if git_ok else None,
            raw_version="git version 2.45.1" if git_ok else None,
        ),
    )


def test_a_healthy_environment_passes_every_check():
    report = create_verification_report(environment())
    assert report.exit_code == 0
    assert {check.status for check in report.checks} == {"PASS"}


def test_an_unsupported_shell_warns_without_failing():
    report = create_verification_report(environment(shell_ok=False))
    assert report.exit_code == 0
    shell = next(check for check in report.checks if check.label == "shell")
    assert shell.status == "WARN"
    assert shell.detail == "not detected"


def test_missing_git_fails_the_report():
    report = create_verification_report(environment(git_ok=False))
    assert report.exit_code == 1
    git = next(check for check in report.checks if check.label == "git")
    assert git.status == "FAIL"
    assert git.detail == "git not found"


def test_an_unsupported_platform_fails_the_report():
    report = create_verification_report(environment(platform_ok=False))
    assert report.exit_code == 1


def test_managed_hook_checks_are_appended_and_can_fail_the_report():
    hooks = ManagedHooksReport(
        hooks_directory="/home/dev/.gforge/hooks",
        checks=[Check("FAIL", "hooks-path", "core.hooksPath is not configured")],
    )
    report = create_verification_report(environment(), hooks)

    assert report.exit_code == 1
    assert report.checks[-1].label == "hooks-path"
    assert len(report.checks) == 5


def test_formatting_is_one_labelled_line_per_check():
    hooks = ManagedHooksReport(
        hooks_directory="/home/dev/.gforge/hooks",
        checks=[Check("PASS", "hooks-path", "core.hooksPath is /home/dev/.gforge/hooks")],
    )
    text = format_verification_report(create_verification_report(environment(), hooks))
    lines = text.splitlines()

    assert lines[0] == "GForge read-only verification"
    assert lines[1] == ""
    assert lines[2] == "PASS platform: linux x86_64"
    assert lines[3] == "PASS home: /home/dev"
    assert text.endswith("\n")
    assert len(lines) == 2 + len(create_verification_report(environment(), hooks).checks)


def test_shell_detail_shows_the_path_when_it_differs_from_the_name():
    text = format_verification_report(create_verification_report(environment()))
    assert "PASS shell: bash (/bin/bash)" in text
