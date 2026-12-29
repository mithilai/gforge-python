"""Detect the workstation facts GForge needs before touching anything.

Every input is injectable so the detection logic can be exercised without a real
platform, home directory, or git installation.
"""

from __future__ import annotations

import os
import platform as _platform
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path, PureWindowsPath
from typing import Callable, List, Mapping, Optional

SUPPORTED_PLATFORMS = frozenset({"darwin", "linux", "win32"})
SUPPORTED_SHELLS = frozenset({"bash", "zsh", "pwsh", "powershell"})

_GIT_VERSION_RE = re.compile(r"git version\s+(.+)", re.IGNORECASE)

#: Runs a command and returns its stdout; raises on failure.
CommandRunner = Callable[[List[str]], str]


@dataclass(frozen=True)
class PlatformInfo:
    name: str
    arch: str
    supported: bool
    is_wsl: bool


@dataclass(frozen=True)
class HomeInfo:
    path: Optional[str]
    present: bool


@dataclass(frozen=True)
class ShellInfo:
    path: Optional[str]
    name: Optional[str]
    supported: bool


@dataclass(frozen=True)
class GitInfo:
    available: bool
    version: Optional[str] = None
    raw_version: Optional[str] = None
    error: Optional[str] = None


@dataclass(frozen=True)
class Environment:
    platform: PlatformInfo
    home: HomeInfo
    shell: ShellInfo
    git: GitInfo


def _run_command(args: List[str]) -> str:
    completed = subprocess.run(args, capture_output=True, text=True, check=True)
    return completed.stdout


def detect_environment(
    env: Optional[Mapping[str, str]] = None,
    platform_name: Optional[str] = None,
    arch: Optional[str] = None,
    home_directory: Optional[str] = None,
    runner: Optional[CommandRunner] = None,
) -> Environment:
    """Inspect platform, home directory, shell, and git availability."""
    env = env if env is not None else os.environ
    platform_name = platform_name if platform_name is not None else sys.platform
    arch = arch if arch is not None else _platform.machine()
    if home_directory is None:
        home_directory = _detect_home(env)
    runner = runner if runner is not None else _run_command

    shell_path = _detect_shell_path(env, platform_name)
    shell_name = _normalize_shell_name(shell_path) if shell_path else None

    return Environment(
        platform=PlatformInfo(
            name=platform_name,
            arch=arch,
            supported=platform_name in SUPPORTED_PLATFORMS,
            is_wsl=platform_name == "linux" and bool(env.get("WSL_DISTRO_NAME")),
        ),
        home=HomeInfo(path=home_directory or None, present=bool(home_directory)),
        shell=ShellInfo(
            path=shell_path,
            name=shell_name,
            supported=shell_name in SUPPORTED_SHELLS if shell_name else False,
        ),
        git=_detect_git(runner),
    )


def _detect_home(env: Mapping[str, str]) -> Optional[str]:
    """Resolve the home directory, preferring an explicit override in ``env``."""
    for key in ("HOME", "USERPROFILE"):
        value = env.get(key)
        if value:
            return str(Path(value))

    try:
        return str(Path.home())
    except (RuntimeError, OSError):  # pragma: no cover - no resolvable home
        return None


def _detect_git(runner: CommandRunner) -> GitInfo:
    try:
        raw_version = runner(["git", "--version"]).strip()
    except (OSError, subprocess.SubprocessError) as error:
        return GitInfo(available=False, error=type(error).__name__)

    match = _GIT_VERSION_RE.search(raw_version)
    return GitInfo(
        available=True,
        version=match.group(1) if match else (raw_version or None),
        raw_version=raw_version,
    )


def _detect_shell_path(env: Mapping[str, str], platform_name: str) -> Optional[str]:
    """Best-effort identification of the interactive shell.

    On Windows, ``PSModulePath`` is inherited by virtually every process, so it
    cannot signal a live PowerShell session. Prefer a real shell hint: ``SHELL``
    (set by Git Bash and WSL), then the pwsh session marker, then ``ComSpec``.
    The shell is informational only - hooks run through git's bundled ``sh``
    regardless.
    """
    if platform_name == "win32":
        if env.get("SHELL"):
            return env["SHELL"]
        if env.get("POWERSHELL_DISTRIBUTION_CHANNEL"):
            return "pwsh"
        return env.get("ComSpec") or None

    return env.get("SHELL") or None


def _normalize_shell_name(shell_path: str) -> str:
    name = PureWindowsPath(shell_path).name.lower()  # splits on "/" and "\" on every OS
    if name == "powershell.exe":
        return "powershell"
    if name == "pwsh.exe":
        return "pwsh"
    if name.endswith(".exe"):
        return name[: -len(".exe")]
    return name


__all__ = [
    "SUPPORTED_PLATFORMS",
    "SUPPORTED_SHELLS",
    "CommandRunner",
    "Environment",
    "GitInfo",
    "HomeInfo",
    "PlatformInfo",
    "ShellInfo",
    "detect_environment",
]
