from __future__ import annotations

import re

from gforge.hooks import (
    PRE_COMMIT_FILE_NAME,
    SCANNER_FILE_NAME,
    VERSION_PLACEHOLDER,
    build_pre_commit_hook,
    get_managed_files,
    get_scanner_content,
    resolve_hooks_directory,
    resolve_managed_directory,
    resolve_state_path,
)
from gforge.metadata import VERSION


def test_scanner_content_bakes_in_the_running_version():
    content = get_scanner_content()
    assert VERSION_PLACEHOLDER not in content
    assert f'RUNNING_VERSION = "{VERSION}"' in content


def test_scanner_content_stays_self_contained():
    """The installed copy must run without the gforge package on sys.path."""
    content = get_scanner_content()
    assert "from gforge" not in content
    assert "import gforge" not in content


def test_pre_commit_shim_delegates_to_the_managed_scanner():
    shim = build_pre_commit_hook("/usr/bin/python3")
    assert shim.startswith("#!/usr/bin/env sh")
    assert SCANNER_FILE_NAME in shim
    assert 'exec "$PY" "$SCANNER" pre-commit' in shim
    assert "/usr/bin/python3" in shim
    # Fails closed when no interpreter can be found.
    assert "blocking commit for safety" in shim
    # Honors the documented override.
    assert "GFORGE_PYTHON" in shim


def test_pre_commit_shim_escapes_a_windows_interpreter_path():
    shim = build_pre_commit_hook("C:\\Program Files\\Python312\\python.exe")
    # A forward-slash variant is offered first for Git Bash, then the raw path.
    assert "C:/Program Files/Python312/python.exe" in shim
    assert "C:\\\\Program Files\\\\Python312\\\\python.exe" in shim


def test_pre_commit_shim_neutralises_shell_metacharacters_in_the_path():
    shim = build_pre_commit_hook('/opt/py$(whoami)/`id`/"x"/python')

    # The dangerous characters survive only in escaped form.
    assert "\\$(whoami)" in shim
    assert "\\`id\\`" in shim
    assert '\\"x\\"' in shim

    # ...and never unescaped: no bare $, backtick, or quote from the interpolated
    # path reaches the shell. (The shim's own "$PY"/"$candidate" are unaffected -
    # they are not preceded by a backslash but are not attacker-controlled either,
    # so only the injected fragments are checked.)
    injected = re.findall(r"/opt/py.*?/python", shim)
    assert injected, "the interpolated path should appear in the shim"
    for fragment in injected:
        assert not re.search(r"(?<!\\)[$`\"]", fragment), fragment


def test_managed_files_cover_the_scanner_and_the_hook():
    files = get_managed_files("/usr/bin/python3")
    names = [managed.name for managed in files]
    assert names == [SCANNER_FILE_NAME, PRE_COMMIT_FILE_NAME]

    modes = {managed.name: managed.mode for managed in files}
    assert modes[PRE_COMMIT_FILE_NAME] & 0o111  # the hook must be executable
    assert not modes[SCANNER_FILE_NAME] & 0o111


def test_path_resolvers_nest_under_a_single_managed_directory():
    home = "/home/dev"
    managed = resolve_managed_directory(home)
    assert managed.name == ".gforge"
    assert resolve_hooks_directory(home).parent == managed
    assert resolve_state_path(home).parent == managed
