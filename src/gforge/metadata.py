"""Single source of truth for the installed version.

Read from the installed distribution metadata so ``gforge version`` can never
drift from what is actually installed; falls back to the literal below when the
package is run from a source tree that was never installed.
"""

from __future__ import annotations

from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as _distribution_version

PACKAGE_NAME = "gforge"

#: Kept in sync with ``project.version`` in ``pyproject.toml``; used only when
#: distribution metadata is unavailable (e.g. running straight from a checkout).
_FALLBACK_VERSION = "0.1.0"

try:
    VERSION: str = _distribution_version(PACKAGE_NAME)
except PackageNotFoundError:  # pragma: no cover - only hit in a bare checkout
    VERSION = _FALLBACK_VERSION

__all__ = ["PACKAGE_NAME", "VERSION"]
