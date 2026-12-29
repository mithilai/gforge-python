"""Integration tests for the scanner's git-facing layer.

These drive a real repository rather than injecting fakes, so they cover the code
the unit tests deliberately reach around: reading staged blobs, resolving the
repository root, loading allowlists and ``.env`` values off disk, and the
pre-commit entry point end to end.

Fixtures here contain secret-shaped strings on purpose; they are fake.
"""

from __future__ import annotations

import subprocess

import pytest

from conftest import run_git
from gforge import scanner
from gforge.scanner import (
    GENERIC_SECRET_RULE_ID,
    _git,
    _repository_root,
    _staged_or_working_file,
    dotenv_secret_lines,
    load_allowlist,
    load_dotenv_secrets,
    looks_like_dotenv_secret,
    run_pre_commit,
    scan_staged,
    staged_content,
    staged_files,
)

pytestmark = pytest.mark.usefixtures("no_gitleaks")


# --- raw git plumbing --------------------------------------------------------


def test_staged_files_lists_only_staged_paths(git_repo, stage):
    stage("staged.txt", "hello\n")
    (git_repo / "untracked.txt").write_text("nope\n", encoding="utf-8")

    assert staged_files() == ["staged.txt"]


def test_staged_files_handles_spaces_unicode_and_nesting(git_repo, stage):
    stage("with space.txt", "a\n")
    stage("nested/deep/café.txt", "b\n")

    assert sorted(staged_files()) == ["nested/deep/café.txt", "with space.txt"]


def test_staged_files_is_empty_with_nothing_staged(git_repo):
    assert staged_files() == []


def test_staged_files_ignores_deletions(git_repo, stage):
    stage("gone.txt", "x\n")
    run_git(["commit", "-q", "-m", "add"], cwd=git_repo)
    run_git(["rm", "-q", "gone.txt"], cwd=git_repo)

    # --diff-filter=ACMR excludes deletions: there is no content to scan.
    assert staged_files() == []


def test_staged_content_reads_the_staged_blob(git_repo, stage):
    stage("a.txt", "first\n")
    (git_repo / "a.txt").write_text("second\n", encoding="utf-8")

    # The staged blob, not the dirty working tree.
    assert staged_content("a.txt") == "first\n"


def test_staged_content_is_none_for_an_unstaged_path(git_repo):
    assert staged_content("does-not-exist.txt") is None


def test_staged_content_decodes_a_utf16_blob(git_repo, stage):
    secret = "password=SuperSecretValue123"
    stage("wide.txt", data=b"\xff\xfe" + (secret + "\n").encode("utf-16-le"))

    content = staged_content("wide.txt")
    assert content is not None and secret in content


def test_repository_root_resolves_inside_the_repo(git_repo):
    root = _repository_root()
    assert root is not None
    assert root.replace("\\", "/").rstrip("/").endswith("repo")


def test_repository_root_is_none_outside_a_repo(tmp_path, monkeypatch):
    outside = tmp_path / "not-a-repo"
    outside.mkdir()
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(tmp_path / "gitconfig"))
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path))
    monkeypatch.chdir(outside)

    assert _repository_root() is None


def test_git_propagates_a_failure(git_repo):
    with pytest.raises(subprocess.CalledProcessError):
        _git(["rev-parse", "--verify", "refs/heads/no-such-branch"])


def test_staged_or_working_file_prefers_staged_then_falls_back(git_repo, stage):
    stage("cfg.txt", "staged value\n")
    (git_repo / "cfg.txt").write_text("working value\n", encoding="utf-8")
    assert _staged_or_working_file(str(git_repo), "cfg.txt") == "staged value\n"

    # Present in the working tree only.
    (git_repo / "only-working.txt").write_text("working only\n", encoding="utf-8")
    assert _staged_or_working_file(str(git_repo), "only-working.txt") == "working only\n"

    assert _staged_or_working_file(str(git_repo), "absent.txt") is None


def test_dotenv_secret_lines_are_one_based_and_empty_when_absent():
    content = "alpha\nbeta\ngamma\n"
    assert dotenv_secret_lines(content, ["alpha"]) == [1]
    assert dotenv_secret_lines(content, ["gamma"]) == [3]
    assert dotenv_secret_lines(content, ["missing"]) == []
    assert dotenv_secret_lines(content, []) == []


# --- allowlist loading -------------------------------------------------------


def test_load_allowlist_reads_gforgeignore_from_the_working_tree(git_repo):
    (git_repo / ".gforgeignore").write_text("fixtures/\n# a comment\n", encoding="utf-8")

    matchers = load_allowlist()
    assert len(matchers) == 1
    assert matchers[0]("fixtures/creds.txt")
    assert not matchers[0]("src/app.py")


def test_load_allowlist_also_honours_gitleaksignore(git_repo):
    (git_repo / ".gforgeignore").write_text("fixtures/\n", encoding="utf-8")
    (git_repo / ".gitleaksignore").write_text("vendor/\n", encoding="utf-8")

    matchers = load_allowlist()
    assert len(matchers) == 2
    assert any(m("vendor/lib.js") for m in matchers)


def test_load_allowlist_prefers_the_staged_version(git_repo, stage):
    stage(".gforgeignore", "staged-dir/\n")
    (git_repo / ".gforgeignore").write_text("working-dir/\n", encoding="utf-8")

    matchers = load_allowlist()
    assert any(m("staged-dir/x") for m in matchers)
    assert not any(m("working-dir/x") for m in matchers)


def test_load_allowlist_is_empty_without_an_ignore_file(git_repo):
    assert load_allowlist() == []


def test_load_allowlist_is_empty_outside_a_repo(tmp_path, monkeypatch):
    outside = tmp_path / "bare"
    outside.mkdir()
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path))
    monkeypatch.chdir(outside)

    assert load_allowlist() == []


# --- .env harvesting ---------------------------------------------------------


@pytest.mark.parametrize(
    ("key", "value", "expected"),
    [
        ("API_TOKEN", "zz9-real-token-8842", True),  # secret-ish key
        ("DB_PASSWORD", "hunter2value", True),
        ("SOMETHING", "a1b2c3d4e5f6g7", True),  # long and mixed => treated as secret
        ("PORT", "3000", False),  # numeric
        ("DEBUG", "true", False),  # stoplisted
        ("API_TOKEN", "short", False),  # under the length floor
        ("API_TOKEN", "changeme", False),  # placeholder
        ("API_TOKEN", "your-token-here", False),  # your_* placeholder
        ("NAME", "plainword", False),  # no digits, unremarkable key
    ],
)
def test_looks_like_dotenv_secret(key, value, expected):
    assert looks_like_dotenv_secret(key, value) is expected


def test_load_dotenv_secrets_collects_values_from_env_files(git_repo):
    (git_repo / ".env").write_text(
        "API_TOKEN=zz9-real-token-8842\nPORT=3000\nDEBUG=true\n", encoding="utf-8"
    )
    (git_repo / ".env.production").write_text("DB_PASSWORD=prodSecret9911\n", encoding="utf-8")

    secrets = load_dotenv_secrets()
    assert "zz9-real-token-8842" in secrets
    assert "prodSecret9911" in secrets
    assert "3000" not in secrets
    assert "true" not in secrets


def test_load_dotenv_secrets_handles_quotes_export_and_inline_comments(git_repo):
    (git_repo / ".env").write_text(
        'export API_KEY="quoted-secret-1234"\n'
        "SESSION_KEY=bare-secret-5678   # trailing note\n"
        "EMPTY=\n"
        "not an assignment line\n",
        encoding="utf-8",
    )

    secrets = load_dotenv_secrets()
    assert "quoted-secret-1234" in secrets
    assert "bare-secret-5678" in secrets
    # The inline comment must not become part of the value.
    assert not any("trailing note" in s for s in secrets)


def test_load_dotenv_secrets_dedupes_repeated_values(git_repo):
    (git_repo / ".env").write_text("A_TOKEN=same-secret-1234\n", encoding="utf-8")
    (git_repo / ".env.local").write_text("B_TOKEN=same-secret-1234\n", encoding="utf-8")

    assert load_dotenv_secrets().count("same-secret-1234") == 1


def test_load_dotenv_secrets_is_empty_without_env_files(git_repo):
    assert load_dotenv_secrets() == []


def test_load_dotenv_secrets_is_empty_outside_a_repo(tmp_path, monkeypatch):
    outside = tmp_path / "bare2"
    outside.mkdir()
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path))
    monkeypatch.chdir(outside)

    assert load_dotenv_secrets() == []


# --- scan_staged / run_pre_commit against real git ---------------------------


def test_scan_staged_blocks_a_real_staged_secret(git_repo, stage):
    stage("config.txt", "DB_PASSWORD=S3cr3t-Value-123\n")

    result = scan_staged()
    assert any(f.rule_id == GENERIC_SECRET_RULE_ID for f in result.findings)
    assert all(f.file == "config.txt" for f in result.findings)


def test_scan_staged_respects_a_real_gforgeignore(git_repo, stage):
    (git_repo / ".gforgeignore").write_text("^fixtures/\n", encoding="utf-8")
    stage("fixtures/creds.txt", "DB_PASSWORD=S3cr3t-Value-123\n")

    assert scan_staged().findings == []


def test_scan_staged_cross_references_a_real_dotenv_file(git_repo, stage):
    (git_repo / ".env").write_text("API_TOKEN=zz9-real-token-8842\n", encoding="utf-8")
    stage("client.py", 'TOKEN = "zz9-real-token-8842"\n')

    rule_ids = {f.rule_id for f in scan_staged().findings}
    assert "hardcoded-dotenv-secret" in rule_ids


def test_scan_staged_is_clean_for_ordinary_code(git_repo, stage):
    stage("app.py", 'import os\n\npassword = os.environ["DB_PASSWORD"]\n')

    assert scan_staged().findings == []


def test_scan_staged_skips_a_submodule_style_unreadable_entry(git_repo, stage, monkeypatch):
    stage("real.txt", "harmless\n")
    # A gitlink yields no blob; the scanner must skip it rather than crash.
    monkeypatch.setattr(scanner, "staged_files", lambda: ["real.txt", "submodule"])

    assert scan_staged().findings == []


def test_run_pre_commit_blocks_and_reports_without_the_value(git_repo, stage):
    stage("config.txt", "DB_PASSWORD=S3cr3t-Value-123\n")
    written: list[str] = []

    assert run_pre_commit(written.append) == 1

    report = "".join(written)
    assert "COMMIT BLOCKED" in report
    assert "config.txt" in report
    assert "S3cr3t-Value-123" not in report


def test_run_pre_commit_allows_a_clean_change(git_repo, stage):
    stage("app.py", 'print("hello")\n')
    written: list[str] = []

    assert run_pre_commit(written.append) == 0
    assert written == []


def test_run_pre_commit_defaults_to_stderr(git_repo, stage, capsys):
    stage("config.txt", "DB_PASSWORD=S3cr3t-Value-123\n")

    assert run_pre_commit() == 1
    assert "COMMIT BLOCKED" in capsys.readouterr().err
