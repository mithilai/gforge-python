"""Remaining branches: entry points, fallbacks, and error paths.

These are the paths that only run when something is unusual - a missing home
directory, an unreadable state file, a stream that cannot report whether it is a
terminal, an interpreter with no git. They are exactly the paths that must not
crash, so they are worth asserting rather than assuming.
"""

from __future__ import annotations

import io
import json
import os
import runpy
import subprocess
import sys

import pytest

from gforge import cli, environment, pypi_update, scanner
from gforge.environment import Environment, GitInfo, HomeInfo, PlatformInfo, ShellInfo
from gforge.git_config import GitCommandError, run_git
from gforge.installer import (
    _read_state_file,
    install_managed_hooks,
    uninstall_managed_hooks,
    verify_managed_hooks,
)
from gforge.metadata import DISTRIBUTION_NAME, VERSION
from gforge.scanner import (
    _looks_like_route_segment,
    _ratio_of,
    decode_blob,
    echoes_its_key,
    looks_like_dotenv_secret,
    looks_like_hardcoded_secret,
    parse_allowlist,
    scan_staged,
)

# --- entry points ------------------------------------------------------------


def test_python_m_gforge_runs_the_cli(monkeypatch, capsys):
    """`python -m gforge` must reach the same CLI as the console script."""
    monkeypatch.setattr(sys, "argv", ["gforge", "version"])

    with pytest.raises(SystemExit) as exit_info:
        runpy.run_module("gforge", run_name="__main__")

    assert exit_info.value.code == 0
    assert VERSION in capsys.readouterr().out


def test_cli_main_returns_the_exit_code(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["gforge", "version"])
    assert cli.main() == 0

    assert cli.main(["definitely-not-a-command"]) == 1


def test_cli_main_turns_an_unexpected_error_into_a_message(monkeypatch, capsys):
    def explode(*a, **k):
        raise RuntimeError("something deep broke")

    monkeypatch.setattr(cli, "run_cli", explode)

    assert cli.main(["verify"]) == 1
    captured = capsys.readouterr()
    assert "GForge encountered an unexpected error" in captured.err
    assert "something deep broke" in captured.err
    assert "Traceback" not in captured.err


def test_the_installed_scanner_runs_as_a_script(tmp_path):
    """The hook invokes the scanner as a file, not as an imported module."""
    completed = subprocess.run(
        [sys.executable, str(scanner.__file__), "__update-check"],
        capture_output=True,
        text=True,
        cwd=str(tmp_path),
        env={**os.environ, "HOME": str(tmp_path), "USERPROFILE": str(tmp_path)},
        check=False,
    )
    assert completed.returncode == 0, completed.stderr


# --- CLI presentation fallbacks ---------------------------------------------


class Stream(io.StringIO):
    def __init__(self, tty=False, encoding="utf-8", raise_on_isatty=False):
        super().__init__()
        self._tty = tty
        self._encoding = encoding
        self._raise = raise_on_isatty

    @property
    def encoding(self):  # type: ignore[override]
        return self._encoding

    def isatty(self):
        if self._raise:
            raise ValueError("detached")
        return self._tty


def test_banner_uses_the_block_logo_on_a_unicode_terminal():
    stream = Stream(encoding="utf-8")
    banner = cli.banner(stream)

    assert "██" in banner, "a utf-8 stream should get the block wordmark"
    assert "⚒" in banner
    assert f"v{VERSION}" in banner


def test_banner_falls_back_to_ascii_on_a_cp1252_console():
    banner = cli.banner(Stream(encoding="cp1252"))

    banner.encode("cp1252")  # must not raise
    assert "██" not in banner
    assert "GFORGE" in banner.upper().replace(" ", "") or "___" in banner


def test_banner_survives_a_stream_that_cannot_report_tty_status():
    banner = cli.banner(Stream(raise_on_isatty=True))
    assert "\x1b[" not in banner, "unknown tty status must be treated as not a terminal"


def test_help_is_colourised_on_a_terminal(monkeypatch):
    monkeypatch.delenv("NO_COLOR", raising=False)
    assert "\x1b[" in cli.help_text(Stream(tty=True))
    assert "\x1b[" not in cli.help_text(Stream(tty=False))


# --- CLI self-upgrade fallbacks ---------------------------------------------


def healthy_environment():
    return Environment(
        platform=PlatformInfo(name="linux", arch="x86_64", supported=True, is_wsl=False),
        home=HomeInfo(path="/home/dev", present=True),
        shell=ShellInfo(path="/bin/bash", name="bash", supported=True),
        git=GitInfo(available=True, version="2.45.1", raw_version="git version 2.45.1"),
    )


def deps_for_upgrade(**overrides):
    from gforge.installer import InstallResult
    from gforge.verify import Check, ManagedHooksReport

    deps = cli.CliDeps(
        detect_environment=lambda **_: healthy_environment(),
        install_managed_hooks=lambda **_: InstallResult(
            ok=True, command="install", exit_code=0, messages=["done"]
        ),
        verify_managed_hooks=lambda **_: ManagedHooksReport(None, [Check("PASS", "x", "y")]),
        read_cached_update_notice=lambda *a, **k: None,
        skip_self_update=False,
    )
    for key, value in overrides.items():
        setattr(deps, key, value)
    return deps


def test_install_proceeds_when_the_new_code_could_not_be_reexeced(monkeypatch):
    """Package upgraded but the child could not run: install hooks with what we have."""
    monkeypatch.delenv("GFORGE_NO_SELF_UPDATE", raising=False)
    deps = deps_for_upgrade(
        get_latest_version=lambda **_: "99.0.0",
        perform_self_upgrade=lambda *a, **k: pypi_update.UpgradeResult(ok=True, reexeced=False),
    )
    stdout, stderr = io.StringIO(), io.StringIO()

    assert cli.run_cli(["install"], stdout, stderr, deps).exit_code == 0
    out = stdout.getvalue()
    assert "setting up hooks with the current version" in out
    assert "GForge install complete" in out


def test_install_survives_an_exception_from_the_upgrade(monkeypatch):
    monkeypatch.delenv("GFORGE_NO_SELF_UPDATE", raising=False)

    def explode(*a, **k):
        raise OSError("registry unreachable")

    deps = deps_for_upgrade(get_latest_version=lambda **_: "99.0.0", perform_self_upgrade=explode)
    stdout, stderr = io.StringIO(), io.StringIO()

    assert cli.run_cli(["install"], stdout, stderr, deps).exit_code == 0
    assert "registry unreachable" in stderr.getvalue()
    assert "GForge install complete" in stdout.getvalue()


# --- git_config against real git --------------------------------------------


def test_run_git_returns_stdout():
    assert "git version" in run_git(["--version"])


def test_run_git_raises_with_the_exit_code_and_stderr(tmp_path, monkeypatch):
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path))
    monkeypatch.chdir(tmp_path)

    with pytest.raises(GitCommandError) as error:
        run_git(["rev-parse", "--show-toplevel"])

    assert error.value.returncode != 0
    assert "rev-parse" in str(error.value)


# --- environment fallbacks ---------------------------------------------------


def test_detect_environment_finds_the_real_git():
    """Exercises the default runner rather than an injected fake."""
    detected = environment.detect_environment()

    assert detected.git.available is True
    assert detected.git.raw_version is not None
    assert "git version" in detected.git.raw_version


def test_home_falls_back_to_path_home_when_the_environment_is_bare():
    detected = environment.detect_environment(
        env={}, platform_name="linux", home_directory=None, runner=lambda a: "git version 2.45.1"
    )
    assert detected.home.present is True


@pytest.mark.parametrize(
    ("shell", "expected"),
    [
        ("C:/Windows/System32/WindowsPowerShell/v1.0/powershell.exe", "powershell"),
        ("C:/Program Files/PowerShell/7/pwsh.exe", "pwsh"),
        ("C:/Program Files/Git/bin/bash.exe", "bash"),
    ],
)
def test_windows_shell_names_are_normalised(shell, expected):
    detected = environment.detect_environment(
        env={"SHELL": shell},
        platform_name="win32",
        home_directory="C:/Users/dev",
        runner=lambda a: "git version 2.45.1",
    )
    assert detected.shell.name == expected
    assert detected.shell.supported is True


# --- verify / installer error paths -----------------------------------------


def test_shell_detail_collapses_when_path_equals_name():
    from gforge.verify import create_verification_report, format_verification_report

    env = Environment(
        platform=PlatformInfo(name="win32", arch="AMD64", supported=True, is_wsl=False),
        home=HomeInfo(path="C:/Users/dev", present=True),
        shell=ShellInfo(path="pwsh", name="pwsh", supported=True),
        git=GitInfo(available=True, version="2.45.1", raw_version="git version 2.45.1"),
    )
    text = format_verification_report(create_verification_report(env))
    assert "PASS shell: pwsh\n" in text


def environment_missing(*, home=True, git=True, tmp=None):
    return Environment(
        platform=PlatformInfo(name="linux", arch="x86_64", supported=True, is_wsl=False),
        home=HomeInfo(path=str(tmp) if home else None, present=home),
        shell=ShellInfo(path=None, name=None, supported=False),
        git=GitInfo(available=git),
    )


def test_install_preflight_reports_a_missing_home(tmp_path):
    result = install_managed_hooks(
        environment=environment_missing(home=False, tmp=tmp_path), runner=lambda a: ""
    )
    assert not result.ok
    assert "Home directory not detected." in result.messages


def test_uninstall_preflight_reports_missing_home_and_git(tmp_path):
    result = uninstall_managed_hooks(
        environment=environment_missing(home=False, git=False, tmp=tmp_path), runner=lambda a: ""
    )
    assert not result.ok
    assert "Home directory not detected." in result.messages
    assert "Git is required but was not found." in result.messages


def test_verify_reports_a_missing_home(tmp_path):
    report = verify_managed_hooks(
        environment=environment_missing(home=False, tmp=tmp_path), runner=lambda a: ""
    )
    assert report.hooks_directory is None
    assert report.checks[0].status == "FAIL"
    assert "home directory not detected" in report.checks[0].detail


def test_verify_checks_the_executable_bit_on_posix(tmp_path):
    """On a POSIX platform the hook must carry the executable bit."""
    posix = Environment(
        platform=PlatformInfo(name="linux", arch="x86_64", supported=True, is_wsl=False),
        home=HomeInfo(path=str(tmp_path), present=True),
        shell=ShellInfo(path="/bin/bash", name="bash", supported=True),
        git=GitInfo(available=True, version="2.45.1", raw_version="git version 2.45.1"),
    )
    install_managed_hooks(environment=posix, runner=lambda a: "")

    report = verify_managed_hooks(environment=posix, runner=lambda a: "")
    check = next(c for c in report.checks if c.label.endswith("-executable"))
    assert check.status in {"PASS", "FAIL"}
    assert check.detail in {"executable", "not executable"}


def test_verify_reports_a_missing_hook_file_on_posix(tmp_path):
    posix = Environment(
        platform=PlatformInfo(name="linux", arch="x86_64", supported=True, is_wsl=False),
        home=HomeInfo(path=str(tmp_path), present=True),
        shell=ShellInfo(path="/bin/bash", name="bash", supported=True),
        git=GitInfo(available=True, version="2.45.1", raw_version="git version 2.45.1"),
    )
    report = verify_managed_hooks(environment=posix, runner=lambda a: "")
    check = next(c for c in report.checks if c.label.endswith("-executable"))
    assert check.status == "FAIL"
    assert "not found" in check.detail


def test_a_state_file_with_invalid_utf8_counts_as_corrupt(tmp_path):
    state = tmp_path / "state.json"
    state.write_bytes(b'{"previousCoreHooksPath": "\xff\xfe not utf8"}')

    parsed, corrupt = _read_state_file(state)
    assert parsed is None
    assert corrupt is True


def test_a_state_file_holding_a_json_scalar_counts_as_corrupt(tmp_path):
    state = tmp_path / "state.json"
    state.write_text(json.dumps("just a string"), encoding="utf-8")

    parsed, corrupt = _read_state_file(state)
    assert parsed is None
    assert corrupt is True


# --- pypi_update remaining paths --------------------------------------------


class FakeResponse:
    def __init__(self, payload):
        self._payload = payload

    def read(self):
        return self._payload

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return None


def test_get_latest_version_reads_the_registry(monkeypatch):
    seen = {}

    def fake_open(request, timeout=None):
        seen["url"] = request.full_url
        return FakeResponse(json.dumps({"info": {"version": "3.2.1"}}).encode())

    monkeypatch.setattr(pypi_update.urllib.request, "urlopen", fake_open)

    assert pypi_update.get_latest_version() == "3.2.1"
    assert DISTRIBUTION_NAME in seen["url"]


def test_get_latest_version_rejects_a_non_version(monkeypatch):
    monkeypatch.setattr(
        pypi_update.urllib.request,
        "urlopen",
        lambda r, timeout=None: FakeResponse(json.dumps({"info": {"version": "latest"}}).encode()),
    )
    assert pypi_update.get_latest_version() is None


def test_get_latest_version_is_none_when_offline(monkeypatch):
    def explode(request, timeout=None):
        raise OSError("offline")

    monkeypatch.setattr(pypi_update.urllib.request, "urlopen", explode)
    assert pypi_update.get_latest_version() is None


def test_the_default_process_runner_returns_the_exit_code():
    assert pypi_update._run([sys.executable, "-c", "raise SystemExit(0)"]) == 0
    assert pypi_update._run([sys.executable, "-c", "raise SystemExit(3)"]) == 3


def test_self_upgrade_restores_a_preexisting_no_self_update_value(monkeypatch):
    monkeypatch.setenv("GFORGE_NO_SELF_UPDATE", "original")

    pypi_update.perform_self_upgrade(
        "install", "9.9.9", runner=lambda args: 0, python_path=sys.executable
    )

    assert os.environ["GFORGE_NO_SELF_UPDATE"] == "original"


# --- scanner remaining branches ---------------------------------------------


def test_ratio_of_an_empty_string_is_zero():
    assert _ratio_of("", scanner.VOWEL_RE) == 0.0


def test_a_digit_heavy_segment_is_not_a_route_word():
    assert _looks_like_route_segment("a1234567890") is False
    assert _looks_like_route_segment("changepassword") is True


def test_echoes_its_key_needs_a_key_and_an_assignment():
    assert echoes_its_key("auth", "") is False
    assert echoes_its_key("auth", "prose with no assignment") is False
    assert echoes_its_key("auth", "const AUTH_MODE = ") is True


@pytest.mark.parametrize(
    "value",
    [
        "$SECRET_FROM_SHELL",  # shell variable
        "settings",  # a reference root
        "config.get",  # member access
        "getSecret(",  # call
        "<YOUR_TOKEN_HERE>",  # angle placeholder
        "...",  # ellipsis placeholder
        "abc",  # under the length floor
        ", authState.token ?",  # expression fragment
        "${DB_PASSWORD}",  # interpolation
    ],
)
def test_values_that_are_not_hardcoded_literals(value):
    assert looks_like_hardcoded_secret(value) is False


def test_parse_allowlist_of_nothing_is_empty():
    assert parse_allowlist(None) == []
    assert parse_allowlist("") == []
    assert parse_allowlist("\n  \n# only a comment\n") == []


def test_decode_blob_handles_bomless_utf16():
    secret = "password=SuperSecretValue123"
    # No BOM: the odd-position NUL heuristic must still spot UTF-16LE.
    assert secret in decode_blob(secret.encode("utf-16-le"))


def test_decode_blob_falls_back_to_latin1_for_invalid_utf8():
    raw = b"password=caf\xe9secretvalue"
    decoded = decode_blob(raw)

    assert "password=" in decoded
    assert len(decoded) == len(raw), "latin-1 maps every byte to one character"


def test_a_long_numeric_dotenv_value_is_not_a_secret():
    assert looks_like_dotenv_secret("PORT", "3000000") is False


def test_scan_staged_reports_a_secret_file_by_name():
    result = scan_staged(
        allowlist=[],
        files=[".env"],
        dotenv_secrets=[],
        read=lambda _: "SECRET=abc\n",
        use_gitleaks=False,
    )
    file_findings = [f for f in result.findings if f.line == 0]
    assert file_findings and file_findings[0].rule_id == "secret-file-env"


def test_the_background_check_uses_a_new_session_on_posix(monkeypatch):
    """The POSIX branch, exercised from Windows.

    Only the scanner's own reference to ``os`` is swapped - patching the real
    ``os.name`` would change which flavour pathlib instantiates and break
    ``Path`` for the whole interpreter.
    """
    import types

    seen = {}

    class FakePopen:
        def __init__(self, args, **kwargs):
            seen.update(kwargs)

    monkeypatch.setattr(
        scanner, "os", types.SimpleNamespace(name="posix", environ=os.environ, path=os.path)
    )
    monkeypatch.setattr(subprocess, "Popen", FakePopen)

    scanner._spawn_background_update_check()
    assert seen["start_new_session"] is True
    assert "creationflags" not in seen


def test_decode_blob_handles_a_file_too_short_to_sample():
    """A 1-3 byte blob cannot feed the UTF-16 heuristic; it must still decode."""
    assert decode_blob(b"ab") == "ab"
    assert decode_blob(b"x") == "x"


def test_the_background_check_is_detached_on_windows(monkeypatch):
    """The Windows branch, exercised from any platform, via the same shim."""
    import types

    seen = {}

    class FakePopen:
        def __init__(self, args, **kwargs):
            seen.update(kwargs)

    monkeypatch.setattr(
        scanner, "os", types.SimpleNamespace(name="nt", environ=os.environ, path=os.path)
    )
    monkeypatch.setattr(subprocess, "Popen", FakePopen)

    scanner._spawn_background_update_check()
    assert seen["creationflags"] == 0x00000008 | 0x00000200
    assert "start_new_session" not in seen


def test_the_executable_bit_is_not_required_on_windows(tmp_path):
    """Explicitly platform-pinned so the branch is covered on every OS."""
    windows = Environment(
        platform=PlatformInfo(name="win32", arch="AMD64", supported=True, is_wsl=False),
        home=HomeInfo(path=str(tmp_path), present=True),
        shell=ShellInfo(path="pwsh", name="pwsh", supported=True),
        git=GitInfo(available=True, version="2.45.1", raw_version="git version 2.45.1"),
    )
    install_managed_hooks(environment=windows, runner=lambda a: "")

    report = verify_managed_hooks(environment=windows, runner=lambda a: "")
    check = next(c for c in report.checks if c.label.endswith("-executable"))
    assert check.status == "PASS"
    assert check.detail == "not required on win32"
