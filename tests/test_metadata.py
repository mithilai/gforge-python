from __future__ import annotations

import re
from pathlib import Path

import tomllib

import gforge
from gforge.metadata import PACKAGE_NAME, VERSION

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def test_version_is_a_semantic_version():
    assert re.match(r"^\d+\.\d+\.\d+", VERSION), VERSION


def test_version_matches_pyproject():
    """The distribution metadata must never drift from the declared version."""
    with (PROJECT_ROOT / "pyproject.toml").open("rb") as handle:
        pyproject = tomllib.load(handle)

    assert pyproject["project"]["version"] == VERSION
    assert pyproject["project"]["name"] == PACKAGE_NAME


def test_the_fallback_version_matches_pyproject():
    """The bare-checkout fallback is a literal; keep it in sync."""
    from gforge.metadata import _FALLBACK_VERSION

    with (PROJECT_ROOT / "pyproject.toml").open("rb") as handle:
        pyproject = tomllib.load(handle)

    assert pyproject["project"]["version"] == _FALLBACK_VERSION


def test_the_package_exposes_its_public_surface():
    assert gforge.VERSION == VERSION
    assert callable(gforge.run_cli)


def test_attribution_files_are_present_and_credit_the_original_author():
    notice = (PROJECT_ROOT / "NOTICE").read_text(encoding="utf-8")
    assert "Gaurang Joshi" in notice
    assert "psspl-gaurang/gforge" in notice

    licence = (PROJECT_ROOT / "LICENSE").read_text(encoding="utf-8")
    assert "Apache License" in licence

    readme = (PROJECT_ROOT / "README.md").read_text(encoding="utf-8")
    assert "Credits and attribution" in readme
    assert "psspl-gaurang/gforge" in readme
