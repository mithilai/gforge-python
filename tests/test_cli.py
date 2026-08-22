from __future__ import annotations

import io

import pytest

from gforge.cli import CliDeps, run_cli
from gforge.environment import Environment, GitInfo, HomeInfo, PlatformInfo, ShellInfo
from gforge.installer import InstallResult
from gforge.metadata import VERSION
from gforge.pypi_update import UpgradeResult
from gforge.verify import Check, ManagedHooksReport

HEALTHY_ENVIRONMENT = Environment(
    platform=PlatformInfo(name="linux", arch="x86_64", supported=True, is_wsl=False),
    home=HomeInfo(path="/home/dev", present=True),
    shell=ShellInfo(path="/bin/bash", name="bash", supported=True),
    git=GitInfo(available=True, version="2.45.1", raw_version="git version 2.45.1"),
)


def ok_result(command="install"):
    return InstallResult(
        ok=True,
        command=command,
        exit_code=0,
        hooks_directory="/home/dev/.gforge/hooks",
        messages=[f"{command} done"],
    )


def base_deps(**overrides):
    deps = CliDeps(
        detect_environment=lambda **_: HEALTHY_ENVIRONMENT,
        install_managed_hooks=lambda **_: ok_result("install"),
        update_managed_hooks=lambda **_: ok_result("update"),
        uninstall_managed_hooks=lambda **_: ok_result("uninstall"),
        verify_managed_hooks=lambda **_: ManagedHooksReport(
            hooks_directory="/home/dev/.gforge/hooks",
            checks=[Check("PASS", "hooks-path", "core.hooksPath is /home/dev/.gforge/hooks")],
        ),
        get_latest_version=lambda **_: None,
        perform_self_upgrade=lambda *a, **k: UpgradeResult(ok=True, reexeced=True),
        read_cached_update_notice=lambda *a, **k: None,
        skip_self_update=True,
    )
    for key, value in overrides.items():
        setattr(deps, key, value)
    return deps


def invoke(args, deps=None):
    stdout, stderr = io.StringIO(), io.StringIO()
    result = run_cli(args, stdout, stderr, deps if deps is not None else base_deps())
    return result.exit_code, stdout.getvalue(), stderr.getvalue()


# --- help / version ----------------------------------------------------------


@pytest.mark.parametrize("args", [[], ["help"], ["--help"], ["-h"]])
def test_help_is_the_default_and_lists_every_command(args):
    code, out, _ = invoke(args)
    assert code == 0
    for command in ("install", "verify", "update", "uninstall", "version", "help"):
        assert command in out
    assert "GFORGE_PYTHON" in out


@pytest.mark.parametrize("args", [["version"], ["--version"], ["-v"]])
def test_version_prints_the_installed_version(args):
    code, out, _ = invoke(args)
    assert code == 0
    assert out.strip() == f"gforge {VERSION}"


def test_an_unknown_command_exits_non_zero_and_explains():
    code, out, err = invoke(["frobnicate"])
    assert code == 1
    assert out == ""
    assert "Unknown command: frobnicate" in err
    assert "Usage:" in err


def test_output_is_plain_when_the_stream_is_not_a_terminal():
    _, out, _ = invoke(["help"])
    assert "\x1b[" not in out  # StringIO is never a TTY


# --- verify ------------------------------------------------------------------


def test_verify_reports_every_check_and_exits_zero_when_healthy():
    code, out, _ = invoke(["verify"])
    assert code == 0
    assert "GForge read-only verification" in out
    assert "PASS platform: linux x86_64" in out
    assert "PASS git: git version 2.45.1" in out
    assert "PASS hooks-path" in out


def test_verify_exits_non_zero_when_a_check_fails():
    deps = base_deps(
        verify_managed_hooks=lambda **_: ManagedHooksReport(
            hooks_directory=None,
            checks=[Check("FAIL", "hooks-path", "core.hooksPath is not configured")],
        )
    )
    code, out, _ = invoke(["verify"], deps)
    assert code == 1
    assert "FAIL hooks-path" in out


def test_verify_appends_an_update_notice_when_one_is_cached():
    deps = base_deps(read_cached_update_notice=lambda *a, **k: "gforge v9.9.9 is available")
    code, out, _ = invoke(["verify"], deps)
    assert code == 0
    assert "gforge v9.9.9 is available" in out


def test_verify_warns_but_still_passes_on_an_unrecognised_shell():
    environment = Environment(
        platform=HEALTHY_ENVIRONMENT.platform,
        home=HEALTHY_ENVIRONMENT.home,
        shell=ShellInfo(path="/usr/bin/fish", name="fish", supported=False),
        git=HEALTHY_ENVIRONMENT.git,
    )
    deps = base_deps(detect_environment=lambda **_: environment)
    code, out, _ = invoke(["verify"], deps)
    assert code == 0
    assert "WARN shell: fish" in out


# --- install / update / uninstall -------------------------------------------


@pytest.mark.parametrize("command", ["install", "update", "uninstall"])
def test_mutations_report_success_on_stdout(command):
    code, out, err = invoke([command])
    assert code == 0
    assert f"GForge {command} complete" in out
    assert err == ""


def test_a_failed_mutation_reports_on_stderr():
    deps = base_deps(
        install_managed_hooks=lambda **_: InstallResult(
            ok=False,
            command="install",
            exit_code=1,
            messages=["Git is required but was not found."],
        )
    )
    code, out, err = invoke(["install"], deps)
    assert code == 1
    assert out == ""
    assert "GForge install failed" in err
    assert "Git is required" in err


def test_an_unexpected_exception_becomes_a_friendly_message():
    def boom(**_):
        raise PermissionError("global .gitconfig is read-only")

    code, _, err = invoke(["install"], base_deps(install_managed_hooks=boom))
    assert code == 1
    assert "GForge install failed" in err
    assert "read-only" in err
    assert "Traceback" not in err


# --- self-update -------------------------------------------------------------


def test_install_upgrades_first_when_a_newer_version_is_published():
    calls = {}

    def upgrade(command, version, **_):
        calls["command"] = command
        calls["version"] = version
        return UpgradeResult(ok=True, reexeced=True)

    deps = base_deps(
        skip_self_update=False,
        get_latest_version=lambda **_: "99.0.0",
        perform_self_upgrade=upgrade,
    )
    code, out, _ = invoke(["install"], deps)

    assert code == 0
    assert calls == {"command": "install", "version": "99.0.0"}
    assert f"upgrading {VERSION} -> 99.0.0" in out
    # The re-exec ran the command, so hooks were not installed twice.
    assert "GForge install complete" not in out


def test_install_continues_with_the_current_version_when_the_upgrade_fails():
    deps = base_deps(
        skip_self_update=False,
        get_latest_version=lambda **_: "99.0.0",
        perform_self_upgrade=lambda *a, **k: UpgradeResult(ok=False, error="network unreachable"),
    )
    code, out, err = invoke(["install"], deps)

    assert code == 0
    assert "network unreachable" in err
    assert f"continuing with {VERSION}" in err
    assert "GForge install complete" in out  # hooks still installed


def test_install_says_so_when_already_current():
    deps = base_deps(skip_self_update=False, get_latest_version=lambda **_: "0.0.1")
    code, out, _ = invoke(["install"], deps)
    assert code == 0
    assert f"already on the latest version ({VERSION})" in out


def test_install_never_downgrades_below_the_installed_version():
    upgraded = []
    deps = base_deps(
        skip_self_update=False,
        get_latest_version=lambda **_: "0.0.1",
        perform_self_upgrade=lambda *a, **k: upgraded.append(a) or UpgradeResult(ok=True),
    )
    code, out, _ = invoke(["install", "--force"], deps)

    assert code == 0
    assert upgraded == []
    assert "not downgrading" in out


def test_force_reinstalls_the_latest_even_when_current():
    deps = base_deps(
        skip_self_update=False,
        get_latest_version=lambda **_: VERSION,
        perform_self_upgrade=lambda *a, **k: UpgradeResult(ok=True, reexeced=True),
    )
    code, out, _ = invoke(["install", "--force"], deps)

    assert code == 0
    assert f"reinstalling gforge=={VERSION} (forced)" in out


def test_offline_install_skips_the_upgrade_and_still_installs_hooks():
    deps = base_deps(skip_self_update=False, get_latest_version=lambda **_: None)
    code, out, _ = invoke(["install"], deps)

    assert code == 0
    assert "GForge install complete" in out


def test_gforge_no_self_update_env_var_skips_the_upgrade(monkeypatch):
    monkeypatch.setenv("GFORGE_NO_SELF_UPDATE", "1")

    def should_not_run(**_):
        raise AssertionError("the registry must not be queried")

    deps = base_deps(skip_self_update=False, get_latest_version=should_not_run)
    code, out, _ = invoke(["update"], deps)

    assert code == 0
    assert "GForge update complete" in out
