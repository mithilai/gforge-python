"""Self-update helpers: query PyPI for the latest release and upgrade in place.

Every network and subprocess call is injectable so the CLI logic can be unit
tested without touching the network or pip.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, List, Optional, Sequence

from gforge.metadata import DISTRIBUTION_NAME, PACKAGE_NAME

REGISTRY_URL = f"https://pypi.org/pypi/{DISTRIBUTION_NAME}/json"
SEMVER_RE = re.compile(r"^\d+\.\d+(?:\.\d+)?(?:[-+.][0-9A-Za-z.-]+)?$")

VersionFetcher = Callable[[], Optional[str]]
ProcessRunner = Callable[[Sequence[str]], int]


@dataclass(frozen=True)
class UpgradeResult:
    ok: bool
    reexeced: bool = False
    status: Optional[int] = None
    error: Optional[str] = None


def compare_versions(a: str, b: str) -> int:
    """Numeric compare of X.Y.Z (prerelease/build metadata ignored)."""
    parsed_a = _numeric_parts(a)
    parsed_b = _numeric_parts(b)
    if parsed_a > parsed_b:
        return 1
    if parsed_a < parsed_b:
        return -1
    return 0


_LEADING_INT_RE = re.compile(r"\d+")


def _numeric_parts(value: str) -> List[int]:
    """Split X.Y.Z into three integers, ignoring any suffix on a component.

    Matches the upstream implementation's ``parseInt`` semantics, so "1.2.3rc1"
    and "1.2.3" compare equal rather than treating the prerelease as 0.
    """
    numbers: List[int] = []
    for chunk in str(value).split(".")[:3]:
        match = _LEADING_INT_RE.match(chunk.strip())
        numbers.append(int(match.group()) if match else 0)
    return numbers + [0] * (3 - len(numbers))


def is_newer(latest: str, current: str) -> bool:
    return compare_versions(latest, current) > 0


def read_cached_update_notice(
    current_version: str, cache_path: Optional[Path] = None
) -> Optional[str]:
    """A one-line notice if the cache written by the hook shows a newer release.

    Never raises: an absent or unreadable cache simply means "no notice".
    """
    path = cache_path if cache_path is not None else Path.home() / ".gforge" / "update-check.json"
    try:
        with path.open(encoding="utf-8") as handle:
            cache = json.load(handle)
    except (OSError, ValueError):
        return None

    if not isinstance(cache, dict):
        return None

    latest = cache.get("latest")
    if latest and is_newer(str(latest), current_version):
        return f"gforge v{latest} is available (you have v{current_version}). Run: gforge update"
    return None


def get_latest_version(timeout: float = 8.0) -> Optional[str]:
    """The latest published version, or ``None`` if offline or unavailable."""
    try:
        request = urllib.request.Request(
            REGISTRY_URL,
            headers={"Accept": "application/json", "User-Agent": f"{DISTRIBUTION_NAME}-cli"},
        )
        with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
            payload = json.loads(response.read().decode("utf-8"))
    except Exception:
        return None

    version = str(payload.get("info", {}).get("version", ""))
    return version if SEMVER_RE.match(version) else None


def _run(args: Sequence[str]) -> int:
    completed = subprocess.run(list(args), check=False)
    return completed.returncode


def perform_self_upgrade(
    command: str,
    version: str,
    runner: Optional[ProcessRunner] = None,
    python_path: Optional[str] = None,
) -> UpgradeResult:
    """Upgrade the installed package, then re-run ``command`` with the new code.

    The upgrade target is the constant package name - nothing registry-derived is
    ever interpolated into the command - and ``version`` only decides *whether*
    to upgrade and what to report. Re-execution is guarded against recursion via
    ``GFORGE_NO_SELF_UPDATE``.
    """
    if not SEMVER_RE.match(str(version)):
        return UpgradeResult(
            ok=False, error=f'refusing to upgrade to unexpected version "{version}"'
        )

    run = runner if runner is not None else _run
    python = python_path if python_path is not None else sys.executable

    # Windows locks the gforge.exe this process was started from, so pip fails to
    # replace it after already deleting the package. Renaming it is allowed. The
    # file exists only on Windows, and not next to argv[0] for `python -m gforge`.
    launcher = Path(sys.argv[0]).parent / f"{PACKAGE_NAME}.exe"
    set_aside = launcher.with_name(f"{launcher.name}.old")
    has_launcher = launcher.is_file()
    if has_launcher:
        try:
            os.replace(launcher, set_aside)
        except OSError as error:
            return UpgradeResult(
                ok=False,
                error=f"cannot replace {launcher}: {error}. "
                f'Run: "{python}" -m {PACKAGE_NAME} {command}',
            )

    try:
        status = run(
            [
                python,
                "-m",
                "pip",
                "install",
                "--upgrade",
                "--disable-pip-version-check",
                DISTRIBUTION_NAME,
            ]
        )
    finally:
        if has_launcher and not launcher.exists():
            os.replace(set_aside, launcher)
    if status != 0:
        return UpgradeResult(
            ok=False,
            error=f"pip install --upgrade {DISTRIBUTION_NAME} exited with status {status}",
        )

    previous = os.environ.get("GFORGE_NO_SELF_UPDATE")
    os.environ["GFORGE_NO_SELF_UPDATE"] = "1"
    try:
        child_status = run([python, "-m", PACKAGE_NAME, command])
    finally:
        if previous is None:
            os.environ.pop("GFORGE_NO_SELF_UPDATE", None)
        else:
            os.environ["GFORGE_NO_SELF_UPDATE"] = previous

    return UpgradeResult(ok=child_status == 0, reexeced=True, status=child_status)


__all__ = [
    "DISTRIBUTION_NAME",
    "PACKAGE_NAME",
    "REGISTRY_URL",
    "UpgradeResult",
    "compare_versions",
    "get_latest_version",
    "is_newer",
    "perform_self_upgrade",
    "read_cached_update_notice",
]
