from __future__ import annotations

import importlib.metadata
import re
import sys
from pathlib import Path

if sys.version_info >= (3, 11):
    import tomllib
else:  # Python 3.9/3.10: tomllib landed in 3.11, tomli is its backport.
    import tomli as tomllib

import gforge
from gforge import metadata
from gforge.metadata import DISTRIBUTION_NAME, PACKAGE_NAME, VERSION

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def test_version_is_a_semantic_version():
    assert re.match(r"^\d+\.\d+\.\d+", VERSION), VERSION


def test_version_matches_pyproject():
    """The distribution metadata must never drift from the declared version."""
    with (PROJECT_ROOT / "pyproject.toml").open("rb") as handle:
        pyproject = tomllib.load(handle)

    assert pyproject["project"]["version"] == VERSION
    assert pyproject["project"]["name"] == DISTRIBUTION_NAME


def test_the_fallback_version_matches_pyproject():
    """The bare-checkout fallback is a literal; keep it in sync."""
    from gforge.metadata import _FALLBACK_VERSION

    with (PROJECT_ROOT / "pyproject.toml").open("rb") as handle:
        pyproject = tomllib.load(handle)

    assert pyproject["project"]["version"] == _FALLBACK_VERSION


def test_the_distribution_and_import_names_are_distinct():
    """PyPI carries `gforge-python`; the module and command stay `gforge`."""
    assert DISTRIBUTION_NAME == "gforge-python"
    assert PACKAGE_NAME == "gforge"
    assert gforge.__name__ == PACKAGE_NAME


def test_the_console_script_is_named_for_the_import_package():
    with (PROJECT_ROOT / "pyproject.toml").open("rb") as handle:
        pyproject = tomllib.load(handle)

    assert pyproject["project"]["scripts"] == {PACKAGE_NAME: "gforge.cli:main"}


def test_the_package_exposes_its_public_surface():
    assert gforge.VERSION == VERSION
    assert callable(gforge.run_cli)


ORIGINAL_AUTHORS = ("Gaurang Joshi", "Shrey Tandel", "Dwij Acharya")


def test_attribution_files_credit_every_original_author():
    """All three built GForge; the port must never drop one of them."""
    notice = (PROJECT_ROOT / "NOTICE").read_text(encoding="utf-8")
    for author in ORIGINAL_AUTHORS:
        assert author in notice, author
    assert "psspl-gaurang/gforge" in notice

    licence = (PROJECT_ROOT / "LICENSE").read_text(encoding="utf-8")
    assert "Apache License" in licence

    readme = (PROJECT_ROOT / "README.md").read_text(encoding="utf-8")
    assert "Credits and attribution" in readme
    assert "psspl-gaurang/gforge" in readme
    for author in ORIGINAL_AUTHORS:
        assert author in readme, author


def test_pyproject_lists_every_original_author():
    with (PROJECT_ROOT / "pyproject.toml").open("rb") as handle:
        pyproject = tomllib.load(handle)

    names = [author["name"] for author in pyproject["project"]["authors"]]
    for author in ORIGINAL_AUTHORS:
        assert author in names, author


def test_authors_are_name_only_so_every_credit_stays_visible():
    """PEP 621 hides any author carrying an email behind PyPI's envelope icon.

    Only name-only authors reach the visible "Author" line, so mixing the two
    forms silently splits the credits - which is exactly how Gaurang Joshi
    disappeared from the 0.1.0 listing. Contact belongs on maintainers.
    """
    with (PROJECT_ROOT / "pyproject.toml").open("rb") as handle:
        pyproject = tomllib.load(handle)

    authors = pyproject["project"]["authors"]
    assert [a["name"] for a in authors][: len(ORIGINAL_AUTHORS)] == list(ORIGINAL_AUTHORS)
    assert all("email" not in author for author in authors), authors
    assert pyproject["project"]["maintainers"], "contact details must live on maintainers"


def test_the_version_lookup_leaves_the_windows_launcher_closed(monkeypatch):
    """Searching ``gforge.exe`` keeps it open, and then an update cannot replace it."""
    searched = []
    real = importlib.metadata.distributions

    def spy(**kwargs):
        searched.extend(kwargs["path"])
        return real(**kwargs)

    monkeypatch.setattr("importlib.metadata.distributions", spy)
    monkeypatch.setattr("sys.path", ["C:/Python/Scripts/gforge.exe", *sys.path])
    importlib.reload(metadata)

    assert searched
    assert not [entry for entry in searched if entry.endswith(".exe")]
