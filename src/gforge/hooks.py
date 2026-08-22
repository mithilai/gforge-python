"""The files GForge owns in ``~/.gforge`` and how their contents are built."""

from __future__ import annotations

import sys
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional

from gforge.metadata import VERSION

MANAGED_DIRECTORY_NAME = ".gforge"
HOOKS_DIRECTORY_NAME = "hooks"
STATE_FILE_NAME = "state.json"
UPDATE_CACHE_FILE_NAME = "update-check.json"

SCANNER_FILE_NAME = "gforge_scan.py"
PRE_COMMIT_FILE_NAME = "pre-commit"

#: Replaced with the real version when the scanner is written into the hooks
#: directory. Left as a literal in the source so the module stays importable.
VERSION_PLACEHOLDER = "__GFORGE_VERSION__"


@dataclass(frozen=True)
class ManagedFile:
    name: str
    content: str
    mode: int


def get_scanner_content() -> str:
    """The scanner source, with the running version baked in.

    ``scanner.py`` is the single source of truth. A copy is installed into the
    hooks directory so the hook keeps working even if the Python environment
    GForge was installed into is later moved or removed.
    """
    source = Path(__file__).with_name("scanner.py").read_text(encoding="utf-8")
    return source.replace(VERSION_PLACEHOLDER, VERSION)


def build_pre_commit_hook(python_path: Optional[str] = None) -> str:
    """A POSIX ``sh`` shim that runs the managed scanner under a real Python.

    Unlike the Node original - where any ``node`` on ``PATH`` is as good as the
    next - the interpreter recorded at install time is tried *first* here,
    because that is the one GForge is installed into (so ``gforge update`` and
    the background version check target the right environment). A ``python3``
    from ``PATH`` is the fallback: the scanner is stdlib-only, so it still runs
    correctly anywhere.

    Fails closed - blocking the commit - if no interpreter can be found.
    """
    raw = str(python_path if python_path is not None else sys.executable)
    forward = _escape_double_quoted(raw.replace("\\", "/"))  # friendlier under Git Bash
    escaped_raw = _escape_double_quoted(raw)

    return f"""#!/usr/bin/env sh
# GForge managed pre-commit hook. Delegates secret scanning to the Python engine.
set -u

HOOK_DIR=$(cd "$(dirname "$0")" && pwd)
SCANNER="$HOOK_DIR/{SCANNER_FILE_NAME}"

# On Git for Windows the hook runs under MSYS sh; translate the scanner path to a
# native Windows path so a native python.exe can resolve the file. No-op elsewhere.
if command -v cygpath >/dev/null 2>&1; then
  SCANNER=$(cygpath -w "$SCANNER" 2>/dev/null || printf '%s' "$SCANNER")
fi

# Resolve a Python runtime. Prefer the interpreter recorded at install time (the
# one GForge itself lives in), then anything on PATH - git may run this hook from
# a GUI client whose PATH is minimal.
PY="${{GFORGE_PYTHON:-}}"
if [ -z "$PY" ]; then
  for candidate in "{forward}" "{escaped_raw}"; do
    if [ -n "$candidate" ] && [ -x "$candidate" ]; then PY="$candidate"; break; fi
  done
fi
if [ -z "$PY" ]; then
  for candidate in python3 python python3.exe python.exe; do
    if command -v "$candidate" >/dev/null 2>&1; then PY="$candidate"; break; fi
  done
fi

if [ -z "$PY" ]; then
  echo "GForge: no Python runtime found to scan for secrets; blocking commit for safety." >&2
  echo "Set GFORGE_PYTHON to your python path, or run: gforge install" >&2
  exit 1
fi

exec "$PY" "$SCANNER" pre-commit
"""


def _escape_double_quoted(value: str) -> str:
    """Escape a value for safe interpolation inside a double-quoted sh string."""
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("$", "\\$").replace("`", "\\`")


def get_managed_files(python_path: Optional[str] = None) -> List[ManagedFile]:
    """Every file GForge writes into the hooks directory."""
    return [
        ManagedFile(name=SCANNER_FILE_NAME, content=get_scanner_content(), mode=0o644),
        ManagedFile(
            name=PRE_COMMIT_FILE_NAME,
            content=build_pre_commit_hook(python_path),
            mode=0o755,
        ),
    ]


MANAGED_FILE_NAMES = (SCANNER_FILE_NAME, PRE_COMMIT_FILE_NAME)


def resolve_managed_directory(home_path: str) -> Path:
    return Path(home_path) / MANAGED_DIRECTORY_NAME


def resolve_hooks_directory(home_path: str) -> Path:
    return resolve_managed_directory(home_path) / HOOKS_DIRECTORY_NAME


def resolve_state_path(home_path: str) -> Path:
    return resolve_managed_directory(home_path) / STATE_FILE_NAME


def resolve_update_cache_path(home_path: str) -> Path:
    return resolve_managed_directory(home_path) / UPDATE_CACHE_FILE_NAME


def resolve_scanner_path(home_path: str) -> Path:
    return resolve_hooks_directory(home_path) / SCANNER_FILE_NAME


def resolve_pre_commit_path(home_path: str) -> Path:
    return resolve_hooks_directory(home_path) / PRE_COMMIT_FILE_NAME


__all__ = [
    "HOOKS_DIRECTORY_NAME",
    "MANAGED_DIRECTORY_NAME",
    "MANAGED_FILE_NAMES",
    "PRE_COMMIT_FILE_NAME",
    "SCANNER_FILE_NAME",
    "STATE_FILE_NAME",
    "UPDATE_CACHE_FILE_NAME",
    "VERSION_PLACEHOLDER",
    "ManagedFile",
    "build_pre_commit_hook",
    "get_managed_files",
    "get_scanner_content",
    "resolve_hooks_directory",
    "resolve_managed_directory",
    "resolve_pre_commit_path",
    "resolve_scanner_path",
    "resolve_state_path",
    "resolve_update_cache_path",
]
