"""Tests for the scanner's version-check and self-upgrade paths.

None of this may ever affect a commit, so the emphasis is on the guard rails:
the commit path only reads a cache, the background worker is the only thing that
touches the network, and every failure is swallowed. No test here reaches the
network or runs pip.
"""

from __future__ import annotations

import io
import json
import os
import subprocess
import time

import pytest

from gforge import scanner
from gforge.scanner import (
    DISTRIBUTION_NAME,
    _running_interpreter_has_gforge,
    _update_cache_path,
    _version_is_baked,
    fetch_latest_version,
    main,
    maybe_update_notice,
    run_update_check,
    version_is_newer,
)


@pytest.fixture
def cache(tmp_path, monkeypatch):
    """Redirect the update cache into tmp_path, as if GForge were installed."""
    path = tmp_path / ".gforge" / "update-check.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(scanner, "_update_cache_path", lambda: path)
    return path


@pytest.fixture
def spawns(monkeypatch):
    """Record background-check spawns instead of starting processes."""
    calls: list[int] = []
    monkeypatch.setattr(scanner, "_spawn_background_update_check", lambda: calls.append(1))
    return calls


@pytest.fixture
def baked(monkeypatch):
    """Pretend the installed-version placeholder was substituted at install time."""
    monkeypatch.setattr(scanner, "RUNNING_VERSION", "1.0.0")
    return "1.0.0"


# --- version comparison ------------------------------------------------------


@pytest.mark.parametrize(
    ("latest", "current", "expected"),
    [
        ("1.0.1", "1.0.0", True),
        ("1.1.0", "1.0.9", True),
        ("2.0.0", "1.9.9", True),
        ("1.0.0", "1.0.0", False),
        ("0.9.9", "1.0.0", False),
        ("1.0.0", "10.0.0", False),  # numeric, not lexical
        ("0.3.10", "0.3.6", True),
        ("1.2.3rc1", "1.2.3", False),  # suffix on a component is ignored
        ("1.2", "1.2.0", False),  # missing components read as zero
        ("nonsense", "1.0.0", False),
    ],
)
def test_version_is_newer(latest, current, expected):
    assert version_is_newer(latest, current) is expected


def test_version_is_baked_is_false_in_a_source_tree():
    """The placeholder is only substituted when the scanner is installed."""
    assert _version_is_baked() is False


def test_version_is_baked_is_true_once_substituted(baked):
    assert _version_is_baked() is True


def test_update_cache_path_sits_under_the_home_gforge_directory(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))

    path = _update_cache_path()
    assert path.name == "update-check.json"
    assert path.parent.name == ".gforge"


# --- the commit path: read the cache, never the network ----------------------


def test_notice_is_printed_when_a_newer_version_is_cached(cache, spawns, baked):
    cache.write_text(json.dumps({"checkedAt": time.time(), "latest": "9.9.9"}), encoding="utf-8")
    written: list[str] = []

    maybe_update_notice(written.append)

    notice = "".join(written)
    assert "9.9.9" in notice and "1.0.0" in notice
    assert "gforge update" in notice
    assert spawns == [], "a fresh cache must not trigger a background check"


def test_no_notice_when_already_current(cache, spawns, baked):
    cache.write_text(json.dumps({"checkedAt": time.time(), "latest": "1.0.0"}), encoding="utf-8")
    written: list[str] = []

    maybe_update_notice(written.append)
    assert written == []


def test_no_notice_from_a_source_tree_even_with_a_cache(cache, spawns):
    """An unsubstituted placeholder cannot be compared, so stay quiet."""
    cache.write_text(json.dumps({"checkedAt": time.time(), "latest": "9.9.9"}), encoding="utf-8")
    written: list[str] = []

    maybe_update_notice(written.append)
    assert written == []


def test_a_missing_cache_triggers_one_background_check(cache, spawns):
    written: list[str] = []
    maybe_update_notice(written.append)

    assert written == []
    assert spawns == [1]


def test_a_stale_cache_triggers_a_background_check(cache, spawns, baked):
    stale = time.time() - (scanner.UPDATE_CACHE_TTL_SECONDS + 60)
    cache.write_text(json.dumps({"checkedAt": stale, "latest": "1.0.0"}), encoding="utf-8")

    maybe_update_notice(lambda _: None)
    assert spawns == [1]


@pytest.mark.parametrize("body", ["not json at all", "[]", '"a string"', ""])
def test_a_corrupt_cache_never_raises(cache, spawns, baked, body):
    cache.write_text(body, encoding="utf-8")
    written: list[str] = []

    maybe_update_notice(written.append)  # must not raise

    assert written == []
    assert spawns == [1], "an unreadable cache is treated as absent"


def test_notice_swallows_an_unexpected_failure(cache, monkeypatch):
    """Nothing in the update path may ever surface on the commit path."""

    def boom() -> None:
        raise RuntimeError("disk on fire")

    monkeypatch.setattr(scanner, "_spawn_background_update_check", boom)
    maybe_update_notice(lambda _: None)  # must not raise


# --- the background spawn ----------------------------------------------------


def test_background_check_is_detached_from_the_commit(monkeypatch):
    seen: dict[str, object] = {}

    class FakePopen:
        def __init__(self, args, **kwargs):
            seen["args"] = args
            seen["kwargs"] = kwargs

    monkeypatch.setattr(subprocess, "Popen", FakePopen)
    scanner._spawn_background_update_check()

    args = seen["args"]
    assert isinstance(args, list)
    assert args[-1] == "__update-check"
    assert args[1].endswith("scanner.py")

    kwargs = seen["kwargs"]
    assert kwargs["stdout"] is subprocess.DEVNULL
    assert kwargs["stderr"] is subprocess.DEVNULL
    assert kwargs["stdin"] is subprocess.DEVNULL
    if os.name == "nt":
        # DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP
        assert kwargs["creationflags"] == 0x00000008 | 0x00000200
    else:
        assert kwargs["start_new_session"] is True


# --- fetching the published version -----------------------------------------


class FakeResponse:
    def __init__(self, payload: bytes):
        self._payload = payload

    def read(self) -> bytes:
        return self._payload

    def __enter__(self) -> FakeResponse:
        return self

    def __exit__(self, *exc: object) -> None:
        return None


def fake_urlopen(payload, recorder=None):
    def _open(request, timeout=None):
        if recorder is not None:
            recorder["url"] = request.full_url
            recorder["headers"] = request.headers
            recorder["timeout"] = timeout
        return FakeResponse(payload)

    return _open


def test_fetch_latest_version_reads_the_pypi_json_api(monkeypatch):
    recorder: dict[str, object] = {}
    payload = json.dumps({"info": {"version": "2.3.4"}}).encode()
    monkeypatch.setattr(
        scanner.urllib.request, "urlopen", fake_urlopen(payload, recorder), raising=True
    )

    assert fetch_latest_version() == "2.3.4"
    assert DISTRIBUTION_NAME in str(recorder["url"])
    assert recorder["timeout"] == 6.0


@pytest.mark.parametrize(
    "payload",
    [
        json.dumps({"info": {"version": "not-a-version"}}).encode(),
        json.dumps({"info": {}}).encode(),
        json.dumps({}).encode(),
        b"<html>not json</html>",
    ],
)
def test_fetch_latest_version_rejects_anything_unexpected(monkeypatch, payload):
    monkeypatch.setattr(scanner.urllib.request, "urlopen", fake_urlopen(payload))
    assert fetch_latest_version() is None


def test_fetch_latest_version_is_none_when_offline(monkeypatch):
    def explode(request, timeout=None):
        raise OSError("name resolution failed")

    monkeypatch.setattr(scanner.urllib.request, "urlopen", explode)
    assert fetch_latest_version() is None


# --- the background worker ---------------------------------------------------


@pytest.fixture
def pip_calls(monkeypatch):
    """Record subprocess.run invocations instead of installing anything."""
    calls: list[list[str]] = []

    def fake_run(args, **kwargs):
        calls.append(list(args))
        return subprocess.CompletedProcess(args, 0)

    monkeypatch.setattr(subprocess, "run", fake_run)
    return calls


def test_update_check_always_stamps_the_cache(cache, monkeypatch, pip_calls):
    monkeypatch.setattr(scanner, "fetch_latest_version", lambda: None)

    run_update_check()

    stored = json.loads(cache.read_text(encoding="utf-8"))
    assert stored["latest"] is None
    assert stored["checkedAt"] > 0, "a failed check must still wait a day before retrying"
    assert pip_calls == []


def test_update_check_upgrades_when_a_newer_version_exists(cache, monkeypatch, baked, pip_calls):
    monkeypatch.setattr(scanner, "fetch_latest_version", lambda: "9.9.9")
    monkeypatch.setattr(scanner, "_running_interpreter_has_gforge", lambda: True)
    monkeypatch.delenv("GFORGE_AUTO_UPDATE", raising=False)

    run_update_check()

    assert len(pip_calls) == 1
    assert pip_calls[0][1:] == [
        "-m",
        "pip",
        "install",
        "--upgrade",
        "--disable-pip-version-check",
        DISTRIBUTION_NAME,
    ]
    assert json.loads(cache.read_text(encoding="utf-8"))["latest"] == "9.9.9"


@pytest.mark.parametrize("value", ["0", "false", "off", "no", "FALSE", "Off"])
def test_gforge_auto_update_opt_out_blocks_the_upgrade(cache, monkeypatch, baked, pip_calls, value):
    monkeypatch.setenv("GFORGE_AUTO_UPDATE", value)
    monkeypatch.setattr(scanner, "fetch_latest_version", lambda: "9.9.9")
    monkeypatch.setattr(scanner, "_running_interpreter_has_gforge", lambda: True)

    run_update_check()

    assert pip_calls == []
    # The cache is still refreshed, so `gforge verify` can print a notice.
    assert json.loads(cache.read_text(encoding="utf-8"))["latest"] == "9.9.9"


def test_no_upgrade_when_already_current(cache, monkeypatch, baked, pip_calls):
    monkeypatch.setattr(scanner, "fetch_latest_version", lambda: "1.0.0")
    monkeypatch.setattr(scanner, "_running_interpreter_has_gforge", lambda: True)
    monkeypatch.delenv("GFORGE_AUTO_UPDATE", raising=False)

    run_update_check()
    assert pip_calls == []


def test_no_upgrade_from_an_unsubstituted_source_tree(cache, monkeypatch, pip_calls):
    monkeypatch.setattr(scanner, "fetch_latest_version", lambda: "9.9.9")
    monkeypatch.setattr(scanner, "_running_interpreter_has_gforge", lambda: True)
    monkeypatch.delenv("GFORGE_AUTO_UPDATE", raising=False)

    run_update_check()
    assert pip_calls == []


def test_no_upgrade_when_this_interpreter_does_not_own_gforge(cache, monkeypatch, baked, pip_calls):
    """The shim may have fallen back to a PATH python; never install into it."""
    monkeypatch.setattr(scanner, "fetch_latest_version", lambda: "9.9.9")
    monkeypatch.setattr(scanner, "_running_interpreter_has_gforge", lambda: False)
    monkeypatch.delenv("GFORGE_AUTO_UPDATE", raising=False)

    run_update_check()
    assert pip_calls == []


def test_update_check_survives_an_unwritable_cache(tmp_path, monkeypatch, pip_calls):
    """The managed directory exists, but the cache path itself cannot be opened."""
    managed = tmp_path / ".gforge"
    managed.mkdir()
    # A directory sitting where the cache file belongs: opening it for writing
    # raises, and that must be swallowed like any other cache failure.
    blocked = managed / "update-check.json"
    blocked.mkdir()
    monkeypatch.setattr(scanner, "_update_cache_path", lambda: blocked)
    monkeypatch.setattr(scanner, "fetch_latest_version", lambda: None)

    run_update_check()  # must not raise


def test_update_check_survives_a_failing_pip(cache, monkeypatch, baked):
    monkeypatch.setattr(scanner, "fetch_latest_version", lambda: "9.9.9")
    monkeypatch.setattr(scanner, "_running_interpreter_has_gforge", lambda: True)
    monkeypatch.delenv("GFORGE_AUTO_UPDATE", raising=False)

    def explode(args, **kwargs):
        raise OSError("pip is missing")

    monkeypatch.setattr(subprocess, "run", explode)
    run_update_check()  # must not raise


def test_running_interpreter_has_gforge_is_true_here():
    assert _running_interpreter_has_gforge() is True


def test_running_interpreter_has_gforge_is_false_when_lookup_fails(monkeypatch):
    import importlib.util

    def explode(name):
        raise ValueError("broken import system")

    monkeypatch.setattr(importlib.util, "find_spec", explode)
    assert _running_interpreter_has_gforge() is False


# --- the module entry point --------------------------------------------------


def test_main_routes_the_update_check_subcommand(monkeypatch):
    ran: list[int] = []
    monkeypatch.setattr(scanner, "run_update_check", lambda: ran.append(1))

    assert main(["__update-check"]) == 0
    assert ran == [1]


def test_main_runs_the_pre_commit_scan_and_the_notice(monkeypatch):
    order: list[str] = []
    monkeypatch.setattr(scanner, "run_pre_commit", lambda: order.append("scan") or 0)
    monkeypatch.setattr(scanner, "maybe_update_notice", lambda w: order.append("notice"))

    assert main([]) == 0
    assert order == ["scan", "notice"]


def test_main_propagates_a_blocking_verdict(monkeypatch):
    monkeypatch.setattr(scanner, "run_pre_commit", lambda: 1)
    monkeypatch.setattr(scanner, "maybe_update_notice", lambda w: None)

    assert main([]) == 1


def test_main_fails_closed_when_the_scan_cannot_run(monkeypatch):
    """A scanner that crashes must block the commit, never allow it through."""

    def explode():
        raise RuntimeError("index unreadable")

    monkeypatch.setattr(scanner, "run_pre_commit", explode)
    stderr = io.StringIO()
    monkeypatch.setattr(scanner.sys, "stderr", stderr)

    assert main([]) == 1
    message = stderr.getvalue()
    assert "blocking commit for safety" in message
    assert "index unreadable" in message


def test_main_reads_sys_argv_when_no_arguments_are_given(monkeypatch):
    ran: list[int] = []
    monkeypatch.setattr(scanner, "run_update_check", lambda: ran.append(1))
    monkeypatch.setattr(scanner.sys, "argv", ["gforge_scan.py", "__update-check"])

    assert main() == 0
    assert ran == [1]


def test_the_background_check_writes_nothing_after_an_uninstall(tmp_path, monkeypatch, pip_calls):
    """The worker is detached, so an uninstall can land while it is in flight.

    Recreating ~/.gforge here would leave a file behind after an uninstall that
    already reported success, so a missing managed directory means "stop".
    """
    removed = tmp_path / ".gforge" / "update-check.json"  # parent never created
    monkeypatch.setattr(scanner, "_update_cache_path", lambda: removed)
    monkeypatch.setattr(scanner, "fetch_latest_version", lambda: "9.9.9")

    run_update_check()

    assert not removed.exists()
    assert not removed.parent.exists(), "the managed directory must not be recreated"
    assert pip_calls == []
