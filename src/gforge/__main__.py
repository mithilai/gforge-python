"""``python -m gforge`` entry point."""

from __future__ import annotations

import sys

from gforge.cli import main

if __name__ == "__main__":
    sys.exit(main())
