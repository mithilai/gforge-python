"""Shared fixtures.

The ``git_repo`` fixture builds a real, fully isolated repository. Isolation
matters twice over here: the tests must not read the developer's global git
config, and they must not pick up a GForge hook that the developer has actually
installed on their own machine.
"""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Callable, List

import pytest


def run_git(args: List[str], cwd: Path) -> str:
    completed = subprocess.run(
        ["git", *args], cwd=str(cwd), capture_output=True, text=True, check=True
    )
    return completed.stdout


@pytest.fixture
def git_repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A real git repository, with global/system config and HOME redirected."""
    home = tmp_path / "home"
    home.mkdir()
    repo = tmp_path / "repo"
    repo.mkdir()

    # Nothing outside tmp_path may influence git: no user config, no system
    # config, and therefore no inherited core.hooksPath.
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(home / ".gitconfig"))
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    monkeypatch.delenv("GIT_DIR", raising=False)
    monkeypatch.delenv("GIT_WORK_TREE", raising=False)

    run_git(["init", "-q", "-b", "main", "."], cwd=repo)
    run_git(["config", "user.email", "tester@example.com"], cwd=repo)
    run_git(["config", "user.name", "Tester"], cwd=repo)

    monkeypatch.chdir(repo)
    return repo


@pytest.fixture
def stage(git_repo: Path) -> Callable[..., Path]:
    """Write a file into the repo and stage it. Returns the path."""

    def _stage(relative_path: str, content: str = "", *, data: bytes = b"") -> Path:
        path = git_repo / relative_path
        path.parent.mkdir(parents=True, exist_ok=True)
        if data:
            path.write_bytes(data)
        else:
            # Path.write_text() only grew a `newline` parameter in 3.10, and the
            # supported floor is 3.9.
            with path.open("w", encoding="utf-8", newline="\n") as handle:
                handle.write(content)
        run_git(["add", "-f", "--", relative_path], cwd=git_repo)
        return path

    return _stage


@pytest.fixture
def no_gitleaks(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep the optional gitleaks pass out of tests that do not target it.

    Otherwise every scan_staged call pays for a subprocess probe, and the result
    depends on whether the machine happens to have gitleaks installed.
    """
    from gforge import scanner

    monkeypatch.setattr(
        scanner, "run_gitleaks", lambda: scanner.GitleaksResult(available=False, leaks=False)
    )
