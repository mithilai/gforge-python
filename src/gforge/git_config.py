"""Thin, injectable wrapper around the ``git config`` calls GForge needs.

Every function accepts a ``runner`` so the installer can be unit-tested without
touching the real global git configuration.
"""

from __future__ import annotations

import subprocess
from typing import Callable, List, Optional

#: A runner takes git's argument list and returns its stdout.
GitRunner = Callable[[List[str]], str]


class GitCommandError(RuntimeError):
    """A ``git`` invocation exited non-zero."""

    def __init__(self, args: List[str], returncode: int, stderr: str = "") -> None:
        super().__init__(f"git {' '.join(args)} exited with status {returncode}: {stderr.strip()}")
        self.args_list = args
        self.returncode = returncode
        self.stderr = stderr


def run_git(args: List[str]) -> str:
    """Run ``git`` and return stdout, raising :class:`GitCommandError` on failure."""
    try:
        completed = subprocess.run(
            ["git", *args],
            capture_output=True,
            text=True,
            check=False,
        )
    except FileNotFoundError as error:  # pragma: no cover - preflight rejects this first
        raise GitCommandError(args, 127, "git executable not found") from error

    if completed.returncode != 0:
        raise GitCommandError(args, completed.returncode, completed.stderr)

    return completed.stdout


def _resolve(runner: Optional[GitRunner]) -> GitRunner:
    return runner if runner is not None else run_git


def _read_config(args: List[str], runner: Optional[GitRunner]) -> Optional[str]:
    """Return a config value, or ``None`` when git reports it is unset (exit 1)."""
    try:
        value = _resolve(runner)(args).strip()
    except GitCommandError as error:
        if error.returncode == 1:
            return None
        raise

    return value or None


def get_global_hooks_path(runner: Optional[GitRunner] = None) -> Optional[str]:
    """The value of the *global* ``core.hooksPath``, or ``None`` if unset."""
    return _read_config(["config", "--global", "--get", "core.hooksPath"], runner)


def get_effective_hooks_path(runner: Optional[GitRunner] = None) -> Optional[str]:
    """Resolve ``core.hooksPath`` the way git would in the current directory.

    A repository-local or system value overrides the global one. ``verify`` uses
    this to warn when a repo-local hooks setup (Husky, lefthook, pre-commit)
    shadows GForge.
    """
    return _read_config(["config", "--get", "core.hooksPath"], runner)


def set_global_hooks_path(hooks_path: str, runner: Optional[GitRunner] = None) -> None:
    """Point the global ``core.hooksPath`` at ``hooks_path``."""
    _resolve(runner)(["config", "--global", "core.hooksPath", hooks_path])


def unset_global_hooks_path(runner: Optional[GitRunner] = None) -> None:
    """Remove the global ``core.hooksPath``, tolerating it already being absent."""
    try:
        _resolve(runner)(["config", "--global", "--unset", "core.hooksPath"])
    except GitCommandError as error:
        # 1: the key is not set. 5: the section does not exist.
        if error.returncode in (1, 5):
            return
        raise


__all__ = [
    "GitCommandError",
    "GitRunner",
    "get_effective_hooks_path",
    "get_global_hooks_path",
    "run_git",
    "set_global_hooks_path",
    "unset_global_hooks_path",
]
