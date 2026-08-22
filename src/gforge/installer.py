"""Install, refresh, verify, and remove the managed global git hooks.

Install is idempotent, verify is strictly read-only, and uninstall touches only
files and configuration GForge itself created.
"""

from __future__ import annotations

import json
import os
import stat
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from gforge.environment import Environment, detect_environment
from gforge.git_config import (
    GitRunner,
    get_effective_hooks_path,
    get_global_hooks_path,
    set_global_hooks_path,
    unset_global_hooks_path,
)
from gforge.hooks import (
    MANAGED_FILE_NAMES,
    PRE_COMMIT_FILE_NAME,
    SCANNER_FILE_NAME,
    get_managed_files,
    get_scanner_content,
    resolve_hooks_directory,
    resolve_managed_directory,
    resolve_pre_commit_path,
    resolve_scanner_path,
    resolve_state_path,
    resolve_update_cache_path,
)
from gforge.metadata import VERSION
from gforge.verify import Check, ManagedHooksReport

STATE_VERSION = 2


@dataclass(frozen=True)
class InstallResult:
    ok: bool
    command: str
    exit_code: int
    hooks_directory: Optional[str] = None
    managed_directory: Optional[str] = None
    messages: List[str] = field(default_factory=list)


def install_managed_hooks(
    environment: Optional[Environment] = None,
    runner: Optional[GitRunner] = None,
    python_path: Optional[str] = None,
    command: str = "install",
) -> InstallResult:
    """Write the managed hooks and point the global ``core.hooksPath`` at them."""
    environment = environment if environment is not None else detect_environment()
    preflight = _validate_install_preflight(environment)
    if preflight:
        return InstallResult(ok=False, command=command, exit_code=1, messages=preflight)

    home_path = environment.home.path
    if home_path is None:  # pragma: no cover - the preflight above guarantees this
        raise RuntimeError("home directory not detected")
    python_path = python_path if python_path is not None else sys.executable

    managed_directory = resolve_managed_directory(home_path)
    hooks_directory = resolve_hooks_directory(home_path)
    state_path = resolve_state_path(home_path)
    previous_hooks_path = get_global_hooks_path(runner)

    hooks_directory.mkdir(parents=True, exist_ok=True)
    _restrict_directory(managed_directory)
    _restrict_directory(hooks_directory)
    _write_managed_files(hooks_directory, python_path)
    _write_install_state(state_path, hooks_directory, previous_hooks_path, python_path)
    set_global_hooks_path(str(hooks_directory), runner)

    verb = "Installed" if command == "install" else "Updated"
    messages = [
        f"{verb} managed hooks in {hooks_directory}",
        f"Configured global core.hooksPath to {hooks_directory}",
    ]
    if previous_hooks_path and previous_hooks_path != str(hooks_directory):
        messages.append(
            f"Recorded your previous core.hooksPath ({previous_hooks_path}); "
            "`gforge uninstall` restores it"
        )

    return InstallResult(
        ok=True,
        command=command,
        exit_code=0,
        hooks_directory=str(hooks_directory),
        managed_directory=str(managed_directory),
        messages=messages,
    )


def update_managed_hooks(
    environment: Optional[Environment] = None,
    runner: Optional[GitRunner] = None,
    python_path: Optional[str] = None,
) -> InstallResult:
    """Refresh the managed hooks to the currently installed version."""
    return install_managed_hooks(
        environment=environment, runner=runner, python_path=python_path, command="update"
    )


def uninstall_managed_hooks(
    environment: Optional[Environment] = None,
    runner: Optional[GitRunner] = None,
) -> InstallResult:
    """Remove GForge-owned files and restore the previous git configuration."""
    environment = environment if environment is not None else detect_environment()
    preflight = _validate_uninstall_preflight(environment)
    if preflight:
        return InstallResult(ok=False, command="uninstall", exit_code=1, messages=preflight)

    home_path = environment.home.path
    if home_path is None:  # pragma: no cover - the preflight above guarantees this
        raise RuntimeError("home directory not detected")

    managed_directory = resolve_managed_directory(home_path)
    hooks_directory = resolve_hooks_directory(home_path)
    state_path = resolve_state_path(home_path)
    state, corrupt = _read_state_file(state_path)
    configured_hooks_path = _safe_get_global_hooks_path(runner)
    messages: List[str] = []

    if configured_hooks_path == str(hooks_directory):
        previous = state.get("previousCoreHooksPath") if state else None
        if previous:
            set_global_hooks_path(str(previous), runner)
            messages.append(f"Restored global core.hooksPath to {previous}")
        else:
            unset_global_hooks_path(runner)
            messages.append(
                "Unset global core.hooksPath; GForge state file was unreadable so no prior "
                "value could be restored"
                if corrupt
                else "Removed global core.hooksPath managed by GForge"
            )
    else:
        messages.append(
            f"Skipped core.hooksPath restore because it points to {configured_hooks_path}"
            if configured_hooks_path
            else "Skipped core.hooksPath restore because it is not configured"
        )

    _remove_managed_files(hooks_directory, state_path, resolve_update_cache_path(home_path))
    removed_hooks_directory = _remove_empty_directory(hooks_directory)
    removed_managed_directory = _remove_empty_directory(managed_directory)

    messages.append("Removed GForge-owned hook and state files")
    if not removed_hooks_directory or not removed_managed_directory:
        messages.append("Left non-empty GForge directories in place")

    return InstallResult(
        ok=True,
        command="uninstall",
        exit_code=0,
        hooks_directory=str(hooks_directory),
        managed_directory=str(managed_directory),
        messages=messages,
    )


def verify_managed_hooks(
    environment: Optional[Environment] = None,
    runner: Optional[GitRunner] = None,
) -> ManagedHooksReport:
    """Read-only inspection of the installed hooks. Never writes anything."""
    environment = environment if environment is not None else detect_environment()

    if not environment.home.present or environment.home.path is None:
        return ManagedHooksReport(
            hooks_directory=None,
            checks=[Check("FAIL", "hooks-directory", "home directory not detected")],
        )

    home_path = environment.home.path
    hooks_directory = resolve_hooks_directory(home_path)
    configured_hooks_path = _safe_get_global_hooks_path(runner)

    checks: List[Check] = [
        Check(
            status="PASS" if configured_hooks_path == str(hooks_directory) else "FAIL",
            label="hooks-path",
            detail=(
                f"core.hooksPath is {configured_hooks_path}"
                if configured_hooks_path
                else "core.hooksPath is not configured"
            ),
        )
    ]

    effective_hooks_path = _safe_get_effective_hooks_path(runner)
    if effective_hooks_path and effective_hooks_path != str(hooks_directory):
        checks.append(
            Check(
                status="WARN",
                label="effective-hooks-path",
                detail=(
                    f"core.hooksPath resolves to {effective_hooks_path} here; a repository-local "
                    "or system override shadows the managed hooks, so GForge will not run in "
                    "this repository"
                ),
            )
        )

    pre_commit_path = resolve_pre_commit_path(home_path)
    checks.append(_check_directory(hooks_directory))
    checks.append(_check_scanner_content(resolve_scanner_path(home_path)))
    checks.append(_check_pre_commit_shim(pre_commit_path))
    checks.append(
        _check_hook_executable(PRE_COMMIT_FILE_NAME, pre_commit_path, environment.platform.name)
    )

    return ManagedHooksReport(hooks_directory=str(hooks_directory), checks=checks)


def format_install_result(result: InstallResult) -> str:
    header = f"GForge {result.command} complete" if result.ok else f"GForge {result.command} failed"
    return "\n".join([header, "", *result.messages]) + "\n"


# --- checks ------------------------------------------------------------------


def _check_scanner_content(scanner_path: Path) -> Check:
    """Compare the installed engine against this package's engine.

    A mismatch almost always means the package was upgraded but the hook was not
    refreshed, so the message points straight at the fix.
    """
    label = f"{SCANNER_FILE_NAME}-content"
    try:
        actual = scanner_path.read_text(encoding="utf-8")
    except OSError:
        return Check("FAIL", label, "engine not found - run `gforge update`")

    if actual == get_scanner_content():
        return Check("PASS", label, "managed content matches")
    return Check("FAIL", label, "installed engine is stale or modified - run `gforge update`")


def _check_pre_commit_shim(pre_commit_path: Path) -> Check:
    """The shim embeds a machine-specific interpreter path, so check structure."""
    label = f"{PRE_COMMIT_FILE_NAME}-content"
    try:
        content = pre_commit_path.read_text(encoding="utf-8")
    except OSError:
        return Check("FAIL", label, f"{pre_commit_path} not found")

    wired = SCANNER_FILE_NAME in content and "exec" in content
    return Check(
        "PASS" if wired else "FAIL",
        label,
        "delegates to managed scanner" if wired else "does not delegate to managed scanner",
    )


def _check_directory(hooks_directory: Path) -> Check:
    if hooks_directory.is_dir():
        return Check("PASS", "hooks-directory", str(hooks_directory))
    return Check("FAIL", "hooks-directory", f"{hooks_directory} not found")


def _check_hook_executable(name: str, hook_path: Path, platform_name: str) -> Check:
    label = f"{name}-executable"
    if platform_name == "win32":
        return Check("PASS", label, "not required on win32")

    try:
        mode = hook_path.stat().st_mode
    except OSError:
        return Check("FAIL", label, f"{hook_path} not found")

    executable = bool(mode & 0o111)
    return Check(
        "PASS" if executable else "FAIL",
        label,
        "executable" if executable else "not executable",
    )


# --- preflight ---------------------------------------------------------------


def _validate_install_preflight(environment: Environment) -> List[str]:
    messages: List[str] = []
    if not environment.platform.supported:
        messages.append(f"Unsupported platform: {environment.platform.name}")
    if not environment.home.present:
        messages.append("Home directory not detected.")
    if not environment.git.available:
        messages.append("Git is required but was not found.")
    return messages


def _validate_uninstall_preflight(environment: Environment) -> List[str]:
    messages: List[str] = []
    if not environment.home.present:
        messages.append("Home directory not detected.")
    if not environment.git.available:
        messages.append("Git is required but was not found.")
    return messages


# --- filesystem --------------------------------------------------------------


def _write_managed_files(hooks_directory: Path, python_path: str) -> None:
    for managed in get_managed_files(python_path):
        _write_file_atomic(hooks_directory / managed.name, managed.content, managed.mode)


def _write_file_atomic(file_path: Path, content: str, mode: int) -> None:
    """Write via a sibling temp file and rename into place.

    Readers - a concurrent ``git commit``, or a crash mid-write - must never
    observe a truncated or empty hook.
    """
    temp_path = file_path.with_name(file_path.name + ".gforge-tmp")
    with temp_path.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(content)
    _chmod(temp_path, mode)
    os.replace(temp_path, file_path)  # atomic on POSIX and Windows


def _chmod(path: Path, mode: int) -> None:
    try:
        path.chmod(mode)
    except (OSError, NotImplementedError):  # pragma: no cover - Windows / odd filesystems
        pass


def _restrict_directory(path: Path) -> None:
    _chmod(path, stat.S_IRWXU)  # 0o700


def _remove_managed_files(hooks_directory: Path, *owned_files: Path) -> None:
    for name in MANAGED_FILE_NAMES:
        _remove_file(hooks_directory / name)
    for path in owned_files:
        _remove_file(path)


def _remove_file(file_path: Path) -> None:
    try:
        file_path.unlink()
    except FileNotFoundError:
        pass


def _remove_empty_directory(directory_path: Path) -> bool:
    """Remove the directory if empty. Returns ``True`` when it is gone."""
    try:
        directory_path.rmdir()
        return True
    except FileNotFoundError:
        return True
    except OSError:
        # Not empty (or not removable): leave whatever the user put there alone.
        return False


# --- state -------------------------------------------------------------------


def _write_install_state(
    state_path: Path,
    hooks_directory: Path,
    current_hooks_path: Optional[str],
    python_path: str,
) -> None:
    existing_state, corrupt = _read_state_file(state_path)

    if corrupt:
        # Never silently discard an unreadable backup; preserve it for recovery
        # rather than overwriting the only record of the original hooks path.
        _preserve_corrupt_state(state_path)

    previous_core_hooks_path: Optional[str]
    if existing_state is not None and "previousCoreHooksPath" in existing_state:
        # A prior install already recorded the original config (including a
        # deliberate null meaning "was unset"); never overwrite that backup.
        previous_core_hooks_path = existing_state["previousCoreHooksPath"]
    elif current_hooks_path and current_hooks_path != str(hooks_directory):
        previous_core_hooks_path = current_hooks_path
    else:
        previous_core_hooks_path = None

    state = {
        "version": STATE_VERSION,
        "managedBy": "gforge",
        "gforgeVersion": VERSION,
        "gforgeFlavor": "python",
        "hooksDirectory": str(hooks_directory),
        "pythonPath": python_path,
        "previousCoreHooksPath": previous_core_hooks_path,
    }

    state_path.parent.mkdir(parents=True, exist_ok=True)
    _write_file_atomic(state_path, json.dumps(state, indent=2) + "\n", 0o600)


def _read_state_file(state_path: Path) -> Tuple[Optional[Dict[str, Any]], bool]:
    """Return ``(state, corrupt)``.

    Distinguishes a genuinely absent state file (fresh install) from a present
    but unparseable one, so a corrupt file is not mistaken for "no prior state".
    """
    try:
        raw = state_path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None, False
    except (OSError, UnicodeDecodeError):
        return None, True

    try:
        parsed = json.loads(raw)
    except ValueError:
        return None, True

    return (parsed, False) if isinstance(parsed, dict) else (None, True)


def _preserve_corrupt_state(state_path: Path) -> None:
    try:
        os.replace(state_path, state_path.with_name(state_path.name + ".corrupt"))
    except OSError:  # pragma: no cover - best effort only
        pass


def _safe_get_global_hooks_path(runner: Optional[GitRunner]) -> Optional[str]:
    try:
        return get_global_hooks_path(runner)
    except Exception:
        return None


def _safe_get_effective_hooks_path(runner: Optional[GitRunner]) -> Optional[str]:
    try:
        return get_effective_hooks_path(runner)
    except Exception:
        return None


__all__ = [
    "InstallResult",
    "format_install_result",
    "install_managed_hooks",
    "uninstall_managed_hooks",
    "update_managed_hooks",
    "verify_managed_hooks",
]
