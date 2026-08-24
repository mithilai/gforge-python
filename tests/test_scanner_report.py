"""Tests for reporting, terminal capability detection, and the gitleaks pass.

The report is the only thing a developer sees when a commit is blocked, so the
rules it must never break are: no matched value appears in it, and producing it
can never itself raise - an unencodable glyph would crash the scanner, which
fails closed and would block the commit with a baffling error.
"""

from __future__ import annotations

import subprocess

import pytest

from gforge import scanner
from gforge.scanner import (
    Finding,
    GitleaksResult,
    ScanResult,
    color_enabled,
    format_report,
    looks_binary,
    run_gitleaks,
    scan_staged,
    unicode_enabled,
)


@pytest.fixture(autouse=True)
def no_colour_env(monkeypatch):
    monkeypatch.delenv("NO_COLOR", raising=False)
    monkeypatch.delenv("FORCE_COLOR", raising=False)


class Stream:
    """A stand-in for a text stream with controllable capabilities."""

    def __init__(self, tty=False, encoding="utf-8", raise_on_isatty=False):
        self._tty = tty
        self.encoding = encoding
        self._raise = raise_on_isatty

    def isatty(self):
        if self._raise:
            raise ValueError("stream is detached")
        return self._tty


# --- colour detection --------------------------------------------------------


def test_colour_follows_the_terminal():
    assert color_enabled(Stream(tty=True)) is True
    assert color_enabled(Stream(tty=False)) is False


def test_no_color_wins_over_a_terminal(monkeypatch):
    monkeypatch.setenv("NO_COLOR", "1")
    assert color_enabled(Stream(tty=True)) is False


def test_force_color_wins_over_a_pipe(monkeypatch):
    monkeypatch.setenv("FORCE_COLOR", "1")
    assert color_enabled(Stream(tty=False)) is True


def test_no_color_beats_force_color(monkeypatch):
    monkeypatch.setenv("NO_COLOR", "1")
    monkeypatch.setenv("FORCE_COLOR", "1")
    assert color_enabled(Stream(tty=True)) is False


def test_colour_is_off_for_an_object_that_is_not_a_stream():
    assert color_enabled(object()) is False
    assert color_enabled(None) is False


def test_colour_detection_survives_a_detached_stream():
    assert color_enabled(Stream(raise_on_isatty=True)) is False


# --- unicode capability ------------------------------------------------------


@pytest.mark.parametrize(
    ("encoding", "expected"),
    [
        ("utf-8", True),
        ("utf-16", True),
        ("cp1252", False),  # the common Windows console/locale case
        ("ascii", False),
        ("latin-1", False),
        ("not-a-real-codec", False),
    ],
)
def test_unicode_capability_follows_the_stream_encoding(encoding, expected):
    assert unicode_enabled(Stream(encoding=encoding)) is expected


def test_unicode_capability_defaults_to_ascii_when_unknown():
    assert unicode_enabled(Stream(encoding=None)) is False
    assert unicode_enabled(object()) is False


# --- report formatting -------------------------------------------------------


def result_with(*findings, leaks=False):
    return ScanResult(
        findings=list(findings),
        gitleaks=GitleaksResult(available=leaks, leaks=leaks),
    )


def test_report_groups_findings_by_file_and_labels_locations():
    report = format_report(
        result_with(
            Finding("a.py", 3, "generic-secret-assignment", "hardcoded value"),
            Finding("a.py", 9, "high-entropy-string", "high entropy"),
            Finding(".env", 0, "secret-file-env", "env file"),
        )
    )

    assert report.count("a.py") == 1, "one heading per file"
    assert "line 3" in report and "line 9" in report
    assert "(file)" in report, "line 0 means the whole file, not line zero"


def test_report_mentions_gitleaks_only_when_it_found_something():
    finding = Finding("a.py", 1, "jwt", "token")
    assert "gitleaks" not in format_report(result_with(finding))
    assert "gitleaks" in format_report(result_with(finding, leaks=True))


def test_report_lists_every_escape_hatch():
    report = format_report(result_with(Finding("a.py", 1, "jwt", "token")))
    for hatch in ("gforge:allow", ".gforgeignore", "--no-verify"):
        assert hatch in report


def test_report_emits_ansi_only_when_colour_is_requested():
    finding = Finding("a.py", 1, "jwt", "token")
    assert "\x1b[" in format_report(result_with(finding), color=True)
    assert "\x1b[" not in format_report(result_with(finding), color=False)


def test_ascii_report_is_encodable_on_a_cp1252_console():
    finding = Finding("a.py", 1, "jwt", "token")
    ascii_report = format_report(result_with(finding), unicode_ok=False)

    ascii_report.encode("cp1252")  # must not raise
    assert "⚒" not in ascii_report and "✗" not in ascii_report
    assert "COMMIT BLOCKED" in ascii_report


def test_unicode_report_still_carries_the_glyphs():
    report = format_report(result_with(Finding("a.py", 1, "jwt", "token")), unicode_ok=True)
    assert "⚒" in report and "✗" in report


# --- binary detection --------------------------------------------------------


def test_looks_binary():
    assert looks_binary("text\x00with a NUL") is True
    assert looks_binary("".join(chr(1) for _ in range(100))) is True
    assert looks_binary("ordinary source code\nwith newlines\tand tabs\n") is False
    assert looks_binary("") is False


# --- the optional gitleaks pass ---------------------------------------------


def gitleaks_stub(monkeypatch, *, installed=True, protect_exit=0):
    """Fake the two gitleaks invocations run_gitleaks makes."""

    def fake_run(args, **kwargs):
        if args[:2] == ["gitleaks", "version"]:
            if not installed:
                raise FileNotFoundError("gitleaks")
            return subprocess.CompletedProcess(args, 0)
        if protect_exit != 0:
            raise subprocess.CalledProcessError(protect_exit, args)
        return subprocess.CompletedProcess(args, 0)

    monkeypatch.setattr(subprocess, "run", fake_run)


def test_gitleaks_absent_is_not_an_error(monkeypatch):
    gitleaks_stub(monkeypatch, installed=False)
    assert run_gitleaks() == GitleaksResult(available=False, leaks=False)


def test_gitleaks_clean_run(monkeypatch):
    gitleaks_stub(monkeypatch, protect_exit=0)
    assert run_gitleaks() == GitleaksResult(available=True, leaks=False)


def test_gitleaks_exit_1_means_it_found_leaks(monkeypatch):
    gitleaks_stub(monkeypatch, protect_exit=1)
    assert run_gitleaks() == GitleaksResult(available=True, leaks=True)


def test_an_unexpected_gitleaks_exit_does_not_block(monkeypatch):
    """A gitleaks version without `protect` must not fail the commit itself."""
    gitleaks_stub(monkeypatch, protect_exit=2)
    result = run_gitleaks()

    assert result.leaks is False
    assert result.errored is True


def test_scan_staged_merges_a_gitleaks_verdict(monkeypatch):
    monkeypatch.setattr(scanner, "run_gitleaks", lambda: GitleaksResult(available=True, leaks=True))
    result = scan_staged(
        allowlist=[], files=["clean.py"], dotenv_secrets=[], read=lambda _: "answer = 42\n"
    )

    # No native findings, but gitleaks flagged something: the commit still blocks.
    assert result.findings == []
    assert result.gitleaks.leaks is True
    assert "gitleaks" in format_report(result)


def test_scan_staged_can_skip_gitleaks_entirely(monkeypatch):
    def fail(*a, **k):
        raise AssertionError("gitleaks must not be probed")

    monkeypatch.setattr(scanner, "run_gitleaks", fail)
    result = scan_staged(
        allowlist=[],
        files=["clean.py"],
        dotenv_secrets=[],
        read=lambda _: "answer = 42\n",
        use_gitleaks=False,
    )
    assert result.gitleaks.available is False
