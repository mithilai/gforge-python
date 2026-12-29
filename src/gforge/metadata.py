"""Single source of truth for the package's identity and version.

Two names matter here and they are deliberately different:

* :data:`DISTRIBUTION_NAME` - the PyPI project (``pip install gforge-python``).
* :data:`PACKAGE_NAME` - the import package and the CLI command (``gforge``).

The version is read from the installed distribution metadata so ``gforge
version`` can never drift from what is actually installed; it falls back to the
literal below when the package is run from a source tree that was never
installed.
"""

from __future__ import annotations

import sys
from importlib.metadata import distributions

#: The PyPI project name. Used for the registry lookup and the pip upgrade target.
DISTRIBUTION_NAME = "gforge-python"

#: The import package and the console-script name.
PACKAGE_NAME = "gforge"

#: Kept in sync with ``project.version`` in ``pyproject.toml``; used only when
#: distribution metadata is unavailable (e.g. running straight from a checkout).
_FALLBACK_VERSION = "0.1.3"

# On Windows the running gforge.exe is itself on sys.path. Python 3.10+ keeps every
# archive it searches open, and an open gforge.exe cannot be replaced by an update.
_SEARCH_PATH = [entry for entry in sys.path if not entry.lower().endswith(".exe")]

try:
    VERSION: str = next(iter(distributions(name=DISTRIBUTION_NAME, path=_SEARCH_PATH))).version
except StopIteration:  # pragma: no cover - only hit in a bare checkout
    VERSION = _FALLBACK_VERSION

__all__ = ["DISTRIBUTION_NAME", "PACKAGE_NAME", "VERSION"]
