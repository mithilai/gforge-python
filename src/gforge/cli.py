"""The ``gforge`` command-line interface."""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass
from typing import Callable, List, Optional, Sequence, TextIO

from gforge.environment import Environment, detect_environment
from gforge.installer import (
    InstallResult,
    format_install_result,
    install_managed_hooks,
    uninstall_managed_hooks,
    update_managed_hooks,
    verify_managed_hooks,
)
from gforge.metadata import VERSION
from gforge.pypi_update import (
    UpgradeResult,
    get_latest_version,
    is_newer,
    perform_self_upgrade,
    read_cached_update_notice,
)
from gforge.verify import (
    ManagedHooksReport,
    create_verification_report,
    format_verification_report,
)


@dataclass(frozen=True)
class CliResult:
    exit_code: int


@dataclass
class CliDeps:
    """Injection seams for tests; each defaults to the real implementation."""

    detect_environment: Callable[..., Environment] = detect_environment
    install_managed_hooks: Callable[..., InstallResult] = install_managed_hooks
    update_managed_hooks: Callable[..., InstallResult] = update_managed_hooks
    uninstall_managed_hooks: Callable[..., InstallResult] = uninstall_managed_hooks
    verify_managed_hooks: Callable[..., ManagedHooksReport] = verify_managed_hooks
    get_latest_version: Callable[..., Optional[str]] = get_latest_version
    perform_self_upgrade: Callable[..., UpgradeResult] = perform_self_upgrade
    read_cached_update_notice: Callable[..., Optional[str]] = read_cached_update_notice
    skip_self_update: bool = False


HELP_ALIASES = frozenset({"help", "--help", "-h"})
VERSION_ALIASES = frozenset({"version", "--version", "-v"})


def run_cli(
    args: Sequence[str],
    stdout: TextIO,
    stderr: TextIO,
    deps: Optional[CliDeps] = None,
) -> CliResult:
    """Dispatch one command. Returns the process exit code."""
    deps = deps if deps is not None else CliDeps()
    argv = list(args)
    command = argv[0] if argv else "help"

    if command in HELP_ALIASES:
        stdout.write(banner(stdout) + help_text(stdout))
        return CliResult(0)

    if command in VERSION_ALIASES:
        stdout.write(f"gforge {VERSION}\n")
        return CliResult(0)

    if command in ("install", "update"):
        return _run_install_or_update(command, argv, deps, stdout, stderr)

    if command == "uninstall":
        return _run_mutation("uninstall", deps.uninstall_managed_hooks, stdout, stderr)

    if command == "verify":
        return _run_verify(deps, stdout)

    stderr.write(f"{banner(stderr)}Unknown command: {command}\n\n{help_text(stderr)}")
    return CliResult(1)


def _run_verify(deps: CliDeps, stdout: TextIO) -> CliResult:
    environment = deps.detect_environment()
    managed_hooks_report = deps.verify_managed_hooks(environment=environment)
    report = create_verification_report(environment, managed_hooks_report)

    stdout.write(format_verification_report(report))

    notice = deps.read_cached_update_notice(VERSION)
    if notice:
        stdout.write(f"\n{notice}\n")

    return CliResult(report.exit_code)


def _run_install_or_update(
    command: str,
    argv: List[str],
    deps: CliDeps,
    stdout: TextIO,
    stderr: TextIO,
) -> CliResult:
    """Upgrade the installed package first (unless disabled), then apply hooks.

    With ``--force``, reinstall the latest even when already current. GForge
    never downgrades below the version already installed.
    """
    force = "--force" in argv or "-f" in argv
    self_update_disabled = bool(os.environ.get("GFORGE_NO_SELF_UPDATE")) or deps.skip_self_update

    if not self_update_disabled:
        latest = deps.get_latest_version()
        should_upgrade = bool(
            latest and (is_newer(latest, VERSION) or (force and not is_newer(VERSION, latest)))
        )

        if latest and should_upgrade:
            stdout.write(
                f"GForge: upgrading {VERSION} -> {latest}...\n"
                if is_newer(latest, VERSION)
                else f"GForge: reinstalling gforge=={latest} (forced)...\n"
            )
            try:
                result = deps.perform_self_upgrade(command, latest)
                if result.ok and result.reexeced:
                    # The freshly installed code already ran the command.
                    return CliResult(0)
                if result.ok:
                    stdout.write(
                        f"GForge: upgraded to {latest}; setting up hooks with the current "
                        "version...\n"
                    )
                else:
                    stderr.write(
                        f"GForge: upgrade failed ({result.error or 'unknown'}); "
                        f"continuing with {VERSION}.\n"
                    )
            except Exception as error:
                stderr.write(f"GForge: upgrade failed ({error}); continuing with {VERSION}.\n")
            # Fall through: set up/refresh hooks with the currently installed version.
        elif latest and force and is_newer(VERSION, latest):
            stdout.write(
                f"GForge: installed version ({VERSION}) is ahead of the latest published "
                f"({latest}); not downgrading. Refreshing hooks.\n"
            )
        elif latest and not is_newer(latest, VERSION):
            stdout.write(f"GForge: already on the latest version ({VERSION}).\n")

    operation = deps.install_managed_hooks if command == "install" else deps.update_managed_hooks
    return _run_mutation(command, operation, stdout, stderr)


def _run_mutation(
    command: str,
    operation: Callable[..., InstallResult],
    stdout: TextIO,
    stderr: TextIO,
) -> CliResult:
    """Run a state-mutating command, turning failures into a friendly message.

    Permission errors, an unwritable global gitconfig, and the like become a
    non-zero exit code instead of a raw traceback.
    """
    try:
        result = operation()
    except Exception as error:
        stderr.write(f"GForge {command} failed\n\n{error}\n")
        return CliResult(1)

    output = format_install_result(result)
    (stdout if result.ok else stderr).write(output)
    return CliResult(result.exit_code)


# --- presentation ------------------------------------------------------------

LOGO = "\n".join(
    [
        " ██████╗ ███████╗ ██████╗ ██████╗  ██████╗ ███████╗",
        "██╔════╝ ██╔════╝██╔═══██╗██╔══██╗██╔════╝ ██╔════╝",
        "██║  ███╗█████╗  ██║   ██║██████╔╝██║  ███╗█████╗  ",
        "██║   ██║██╔══╝  ██║   ██║██╔══██╗██║   ██║██╔══╝  ",
        "╚██████╔╝██║     ╚██████╔╝██║  ██║╚██████╔╝███████╗",
        " ╚═════╝ ╚═╝      ╚═════╝ ╚═╝  ╚═╝ ╚═════╝ ╚══════╝",
    ]
)
ASCII_LOGO = "\n".join(
    [
        "  ____ _____ ___  ____   ____ _____ ",
        " / ___|  ___/ _ \\|  _ \\ / ___| ____|",
        "| |  _| |_ | | | | |_) | |  _|  _|  ",
        "| |_| |  _|| |_| |  _ <| |_| | |___ ",
        " \\____|_|   \\___/|_| \\_\\\\____|_____|",
    ]
)
PILLARS = "Secure - Standardize - Govern - Scale"
TAGLINE = "Governance Forge - The secret firewall behind every commit."


def _make_paint(stream: TextIO) -> Callable[[str, str], str]:
    """Colour only when the target stream is an interactive terminal."""
    enabled = not os.environ.get("NO_COLOR") and _isatty(stream)

    def paint(code: str, text: str) -> str:
        return f"\x1b[{code}m{text}\x1b[0m" if enabled else text

    return paint


def _isatty(stream: TextIO) -> bool:
    try:
        return bool(stream.isatty())
    except (OSError, ValueError, AttributeError):
        return False


def _supports_unicode(stream: TextIO) -> bool:
    encoding = getattr(stream, "encoding", None) or "ascii"
    try:
        (LOGO + "⚒").encode(encoding)
    except (LookupError, UnicodeEncodeError):
        return False
    return True


def banner(stream: TextIO) -> str:
    """The GForge wordmark: logo, version, and pillars as one cohesive mark."""
    paint = _make_paint(stream)
    unicode_ok = _supports_unicode(stream)
    logo = LOGO if unicode_ok else ASCII_LOGO
    hammer = "⚒" if unicode_ok else "*"

    width = len(logo.split("\n")[0])
    version = f"v{VERSION}".rjust(width)  # bottom-right, aligned to the logo's right edge
    pillars = " " * max(0, (width - len(PILLARS)) // 2) + PILLARS  # centered under the logo

    return "\n".join(
        [
            paint("1;3;38;5;141", logo),  # bold italic purple
            paint("38;5;141", version),
            paint("1;38;5;141", pillars),  # bold purple: reads as part of the logo
            "",
            paint("2;3", f"  {hammer}  {TAGLINE}"),  # dim italic
            "",
            "",
        ]
    )


def help_text(stream: TextIO) -> str:
    paint = _make_paint(stream)

    def header(text: str) -> str:
        return paint("1;38;5;141", text)  # bold purple section headers, matching the logo

    def row(name: str, description: str, pad: int = 14) -> str:
        return f"  {name.ljust(pad)}  {description}"

    return "\n".join(
        [
            header("Usage:"),
            "  gforge <command> [options]",
            "",
            header("Options:"),
            row("-h, --help", "Display this help"),
            row("-v, --version", "Display the version"),
            row("--force", "With install / update, reinstall the latest even if current"),
            "",
            header("Commands:"),
            row("install", "Upgrade to the latest version (if any) and install the hooks"),
            row("verify", "Verify the environment and installed hooks (read-only)"),
            row("update", "Upgrade to the latest version (if any) and refresh the hooks"),
            row("uninstall", "Remove GForge-owned hooks and restore your Git config"),
            row("version", "Display the version"),
            row("help", "Display this help"),
            "",
            header("Environment:"),
            row(
                "GFORGE_AUTO_UPDATE=0", "Disable automatic background upgrades (on by default)", 26
            ),
            row("GFORGE_NO_SELF_UPDATE=1", "Skip the pip self-upgrade in install / update", 26),
            row("GFORGE_PYTHON=<path>", "Pin the Python runtime the hook uses", 26),
            "",
        ]
    )


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Console-script entry point."""
    args = list(sys.argv[1:] if argv is None else argv)
    try:
        return run_cli(args, sys.stdout, sys.stderr).exit_code
    except Exception as error:
        sys.stderr.write(f"GForge encountered an unexpected error: {error}\n")
        return 1


__all__ = ["CliDeps", "CliResult", "banner", "help_text", "main", "run_cli"]
