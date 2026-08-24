"""GForge - Governance Forge.

A git firewall: a managed global ``pre-commit`` hook that blocks commits
containing secrets, on every repository on the machine.

This is the Python port of GForge, originally created in Node.js by
Gaurang Joshi, Shrey Tandel, and Dwij Acharya
(https://github.com/psspl-gaurang/gforge). See ``NOTICE``.

Licensed under the Apache License, Version 2.0.
"""

from __future__ import annotations

from gforge.cli import run_cli
from gforge.metadata import VERSION

__all__ = ["VERSION", "run_cli"]
