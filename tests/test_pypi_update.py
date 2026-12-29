from __future__ import annotations

import json

import pytest

from gforge.metadata import DISTRIBUTION_NAME, PACKAGE_NAME
from gforge.pypi_update import (
    compare_versions,
    is_newer,
    perform_self_upgrade,
    read_cached_update_notice,
)


@pytest.mark.parametrize(
    ("a", "b", "expected"),
    [
        ("1.0.0", "1.0.0", 0),
        ("1.2.0", "1.1.9", 1),
        ("1.1.9", "1.2.0", -1),
        ("2.0.0", "10.0.0", -1),
        ("0.3.6", "0.3.10", -1),
        ("1.0.0", "1.0", 0),
        ("1.2.3rc1", "1.2.3", 0),  # prerelease metadata is ignored
    ],
)
def test_compare_versions_is_numeric_not_lexical(a, b, expected):
    assert compare_versions(a, b) == expected


def test_is_newer():
    assert is_newer("1.1.0", "1.0.9")
    assert not is_newer("1.0.0", "1.0.0")
    assert not is_newer("0.9.0", "1.0.0")


def test_read_cached_update_notice_returns_a_notice_for_a_newer_release(tmp_path):
    cache = tmp_path / "update-check.json"
    cache.write_text(json.dumps({"checkedAt": 0, "latest": "9.9.9"}), encoding="utf-8")

    notice = read_cached_update_notice("1.0.0", cache_path=cache)

    assert notice is not None
    assert "9.9.9" in notice and "1.0.0" in notice
    assert "gforge update" in notice


def test_read_cached_update_notice_is_silent_when_current(tmp_path):
    cache = tmp_path / "update-check.json"
    cache.write_text(json.dumps({"checkedAt": 0, "latest": "1.0.0"}), encoding="utf-8")
    assert read_cached_update_notice("1.0.0", cache_path=cache) is None


@pytest.mark.parametrize("body", ["not json", "[]", json.dumps({"latest": None})])
def test_read_cached_update_notice_never_raises_on_a_bad_cache(tmp_path, body):
    cache = tmp_path / "update-check.json"
    cache.write_text(body, encoding="utf-8")
    assert read_cached_update_notice("1.0.0", cache_path=cache) is None


def test_read_cached_update_notice_tolerates_a_missing_cache(tmp_path):
    assert read_cached_update_notice("1.0.0", cache_path=tmp_path / "absent.json") is None


def test_self_upgrade_installs_then_reruns_the_command_with_the_new_code():
    calls = []

    def runner(args):
        calls.append(list(args))
        return 0

    result = perform_self_upgrade("install", "9.9.9", runner=runner, python_path="/usr/bin/python3")

    assert result.ok and result.reexeced
    assert calls[0] == [
        "/usr/bin/python3",
        "-m",
        "pip",
        "install",
        "--upgrade",
        "--disable-pip-version-check",
        DISTRIBUTION_NAME,
    ]
    assert calls[1] == ["/usr/bin/python3", "-m", PACKAGE_NAME, "install"]


def test_self_upgrade_never_interpolates_a_registry_supplied_string():
    """The install target is a constant; `version` only decides whether to run."""
    calls = []
    result = perform_self_upgrade(
        "install",
        "9.9.9; rm -rf /",
        runner=lambda args: calls.append(list(args)) or 0,
        python_path="/usr/bin/python3",
    )

    assert not result.ok
    assert result.error is not None and "unexpected version" in result.error
    assert calls == []


def test_self_upgrade_reports_a_failing_pip():
    result = perform_self_upgrade(
        "install", "9.9.9", runner=lambda args: 1, python_path="/usr/bin/python3"
    )
    assert not result.ok
    assert result.error is not None and "status 1" in result.error


def test_self_upgrade_guards_the_child_against_recursing(monkeypatch):
    monkeypatch.delenv("GFORGE_NO_SELF_UPDATE", raising=False)
    seen = {}

    def runner(args):
        import os

        seen[tuple(args)] = os.environ.get("GFORGE_NO_SELF_UPDATE")
        return 0

    perform_self_upgrade("update", "9.9.9", runner=runner, python_path="/usr/bin/python3")

    child = ("/usr/bin/python3", "-m", PACKAGE_NAME, "update")
    assert seen[child] == "1"
    # The variable is restored so the parent process is not left mutated.
    import os

    assert "GFORGE_NO_SELF_UPDATE" not in os.environ


@pytest.fixture
def launcher(tmp_path, monkeypatch):
    """A stand-in for the ``gforge.exe`` that Windows starts GForge through."""
    path = tmp_path / "gforge.exe"
    path.write_text("old")
    monkeypatch.setattr("sys.argv", [str(tmp_path / "gforge"), "update"])
    return path


def test_self_upgrade_moves_the_running_launcher_out_of_pips_way(launcher):
    """Windows refuses to replace a running .exe, but does allow renaming it."""

    def runner(args):
        if "pip" in args:
            assert not launcher.exists()
            launcher.write_text("new")
        return 0

    assert perform_self_upgrade("update", "9.9.9", runner=runner).ok
    assert launcher.read_text() == "new"


@pytest.mark.parametrize("status", [0, 1])
def test_self_upgrade_puts_the_launcher_back_when_pip_did_not_replace_it(launcher, status):
    perform_self_upgrade("update", "9.9.9", runner=lambda args: status)
    assert launcher.read_text() == "old"


def test_self_upgrade_puts_the_launcher_back_when_interrupted(launcher):
    def runner(args):
        raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        perform_self_upgrade("update", "9.9.9", runner=runner)
    assert launcher.read_text() == "old"


def test_self_upgrade_does_not_start_pip_when_the_launcher_cannot_be_moved(launcher, monkeypatch):
    def refuse(source, target):
        raise PermissionError("in use")

    monkeypatch.setattr("os.replace", refuse)
    calls = []
    result = perform_self_upgrade(
        "update",
        "9.9.9",
        runner=lambda args: calls.append(args) or 0,
        python_path="C:/py/python.exe",
    )

    assert not result.ok
    assert result.error is not None and '"C:/py/python.exe" -m gforge update' in result.error
    assert calls == []
    assert launcher.read_text() == "old"
