"""Read-only health report for the workstation and the installed hooks."""

from __future__ import annotations

from dataclasses import dataclass
from typing import List, Optional

from gforge.environment import Environment, ShellInfo


@dataclass(frozen=True)
class Check:
    status: str  # "PASS" | "WARN" | "FAIL"
    label: str
    detail: str


@dataclass(frozen=True)
class VerificationReport:
    checks: List[Check]
    exit_code: int


@dataclass(frozen=True)
class ManagedHooksReport:
    hooks_directory: Optional[str]
    checks: List[Check]


def create_verification_report(
    environment: Environment,
    managed_hooks_report: Optional[ManagedHooksReport] = None,
) -> VerificationReport:
    """Combine environment checks with the managed-hook checks."""
    checks = [
        Check(
            status="PASS" if environment.platform.supported else "FAIL",
            label="platform",
            detail=f"{environment.platform.name} {environment.platform.arch}".strip(),
        ),
        Check(
            status="PASS" if environment.home.present else "FAIL",
            label="home",
            detail=environment.home.path or "not detected",
        ),
        Check(
            status="PASS" if environment.shell.supported else "WARN",
            label="shell",
            detail=_format_shell(environment.shell),
        ),
        Check(
            status="PASS" if environment.git.available else "FAIL",
            label="git",
            detail=(environment.git.raw_version or "git detected")
            if environment.git.available
            else "git not found",
        ),
    ]

    if managed_hooks_report is not None:
        all_checks = [*checks, *managed_hooks_report.checks]
    else:
        all_checks = checks

    return VerificationReport(
        checks=all_checks,
        exit_code=1 if any(check.status == "FAIL" for check in all_checks) else 0,
    )


def format_verification_report(report: VerificationReport) -> str:
    lines = ["GForge read-only verification", ""]
    lines.extend(f"{check.status} {check.label}: {check.detail}" for check in report.checks)
    return "\n".join(lines) + "\n"


def _format_shell(shell: ShellInfo) -> str:
    if not shell.name:
        return "not detected"
    if shell.path and shell.path != shell.name:
        return f"{shell.name} ({shell.path})"
    return shell.name


__all__ = [
    "Check",
    "ManagedHooksReport",
    "VerificationReport",
    "create_verification_report",
    "format_verification_report",
]
