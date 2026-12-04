"""``--git-staged`` and ``--git-diff``. Uses temporary repositories only."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from hidden_char_scan.cli import main

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")

DIRTY = "a\u200bb\n"


def git(repo: Path, *args: str) -> None:
    subprocess.run(
        [
            "git",
            "-c", "user.name=Test",
            "-c", "user.email=test@example.invalid",
            "-c", "commit.gpgsign=false",
            *args,
        ],
        cwd=repo,
        check=True,
        capture_output=True,
    )


@pytest.fixture
def repo(tmp_path: Path, monkeypatch) -> Path:
    root = tmp_path / "repo"
    root.mkdir()
    git(root, "init", "-q")
    (root / "committed_dirty.md").write_text(DIRTY, encoding="utf-8")
    (root / "committed_clean.md").write_text("clean\n", encoding="utf-8")
    git(root, "add", ".")
    git(root, "commit", "-q", "-m", "initial")
    monkeypatch.chdir(root)
    return root


def run_json(args: list[str], capsys) -> tuple[int, dict]:
    code = main(["--json", *args])
    return code, json.loads(capsys.readouterr().out)


def test_staged_scans_only_staged_files(repo: Path, capsys) -> None:
    (repo / "new_dirty.md").write_text(DIRTY, encoding="utf-8")
    (repo / "unstaged_dirty.md").write_text(DIRTY, encoding="utf-8")
    git(repo, "add", "new_dirty.md")
    code, payload = run_json(["--git-staged"], capsys)
    assert code == 1
    assert payload["files_scanned"] == 1
    assert {f["path"] for f in payload["findings"]} == {"new_dirty.md"}


def test_staged_with_nothing_staged_scans_nothing(repo: Path, capsys) -> None:
    code, payload = run_json(["--git-staged"], capsys)
    assert code == 0
    assert payload["files_scanned"] == 0
    assert payload["findings"] == []


def test_staged_ignores_deleted_files(repo: Path, capsys) -> None:
    git(repo, "rm", "-q", "committed_dirty.md")
    code, payload = run_json(["--git-staged"], capsys)
    assert code == 0 and payload["files_scanned"] == 0 and payload["errors"] == []


def test_staged_reports_modified_file(repo: Path, capsys) -> None:
    (repo / "committed_clean.md").write_text("now\u202edirty\n", encoding="utf-8")
    git(repo, "add", "committed_clean.md")
    code, payload = run_json(["--git-staged"], capsys)
    assert code == 1
    assert payload["findings"][0]["codepoint"] == "U+202E"


def test_diff_default_ref_is_head_and_covers_unstaged(repo: Path, capsys) -> None:
    (repo / "committed_clean.md").write_text(DIRTY, encoding="utf-8")  # unstaged edit
    code, payload = run_json(["--git-diff"], capsys)
    assert code == 1
    assert {f["path"] for f in payload["findings"]} == {"committed_clean.md"}
    assert payload["files_scanned"] == 1  # committed_dirty.md is untouched, so not scanned


def test_diff_against_an_earlier_commit(repo: Path, capsys) -> None:
    (repo / "later.md").write_text(DIRTY, encoding="utf-8")
    git(repo, "add", ".")
    git(repo, "commit", "-q", "-m", "later")
    code, payload = run_json(["--git-diff=HEAD~1"], capsys)
    assert code == 1
    assert {f["path"] for f in payload["findings"]} == {"later.md"}
    code, payload = run_json(["--git-diff=HEAD~1..HEAD"], capsys)
    assert code == 1 and payload["files_scanned"] == 1
    code, payload = run_json(["--git-diff=HEAD~1...HEAD"], capsys)
    assert code == 1 and payload["files_scanned"] == 1


def test_diff_clean_head_scans_nothing(repo: Path, capsys) -> None:
    code, payload = run_json(["--git-diff"], capsys)
    assert code == 0 and payload["files_scanned"] == 0


def test_paths_limit_changed_files(repo: Path, capsys) -> None:
    (repo / "sub").mkdir()
    (repo / "sub" / "a.md").write_text(DIRTY, encoding="utf-8")
    (repo / "b.md").write_text(DIRTY, encoding="utf-8")
    git(repo, "add", ".")
    code, payload = run_json(["--git-staged", "sub"], capsys)
    assert {f["path"] for f in payload["findings"]} == {"sub/a.md"}


def test_unknown_ref_is_exit_two_with_message(repo: Path, capsys) -> None:
    code = main(["--git-diff=no-such-ref"])
    captured = capsys.readouterr()
    assert code == 2
    assert "not a git revision" in captured.err
    assert captured.out == ""


def test_path_after_bare_git_diff_is_a_clear_error(repo: Path, capsys) -> None:
    code = main(["--git-diff", "committed_dirty.md"])
    captured = capsys.readouterr()
    assert code == 2
    assert "--git-diff=REF" in captured.err


def test_option_like_ref_is_rejected(repo: Path, capsys) -> None:
    assert main(["--git-diff=--output=x"]) == 2
    assert "invalid git revision" in capsys.readouterr().err


def test_not_a_repository_is_exit_two(tmp_path: Path, monkeypatch, capsys) -> None:
    plain = tmp_path / "plain"
    plain.mkdir()
    (plain / "dirty.md").write_text(DIRTY, encoding="utf-8")
    monkeypatch.chdir(plain)
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path))
    for flag in ("--git-staged", "--git-diff"):
        code = main([flag])
        captured = capsys.readouterr()
        assert code == 2
        assert "not inside a git repository" in captured.err
        assert captured.out == ""  # never falls back to scanning everything


def test_git_missing_is_exit_two(repo: Path, monkeypatch, capsys) -> None:
    monkeypatch.setenv("PATH", str(repo))  # no git on PATH
    code = main(["--git-staged"])
    captured = capsys.readouterr()
    assert code == 2
    assert "git was not found" in captured.err
    assert captured.out == ""


def test_staged_and_diff_conflict(repo: Path, capsys) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--git-staged", "--git-diff"])
    assert exc.value.code == 2


def test_paths_are_shown_relative_to_repo_root_from_subdir(repo: Path, monkeypatch, capsys) -> None:
    (repo / "sub").mkdir()
    (repo / "sub" / "a.md").write_text(DIRTY, encoding="utf-8")
    (repo / "top.md").write_text(DIRTY, encoding="utf-8")
    git(repo, "add", ".")
    monkeypatch.chdir(repo / "sub")
    code, payload = run_json(["--git-staged"], capsys)
    assert code == 1
    assert {f["path"] for f in payload["findings"]} == {"sub/a.md", "top.md"}


def test_staged_symlink_is_skipped_not_followed(repo: Path, capsys) -> None:
    (repo / "link.md").symlink_to("committed_dirty.md")
    git(repo, "add", "link.md")
    code, payload = run_json(["--git-staged"], capsys)
    assert code == 0
    assert payload["skipped"][0]["path"] == "link.md"


def test_staged_reads_index_not_later_working_tree_edits(repo: Path, capsys) -> None:
    # Staged content is clean; unstaged working-tree edits must not be reported.
    (repo / "committed_clean.md").write_text("still clean\n", encoding="utf-8")
    git(repo, "add", "committed_clean.md")
    (repo / "committed_clean.md").write_text("now\u200bdirty\n", encoding="utf-8")
    code, payload = run_json(["--git-staged"], capsys)
    assert code == 0
    assert payload["files_scanned"] == 1
    assert payload["findings"] == []


def test_staged_still_reports_index_when_working_tree_is_cleaned(repo: Path, capsys) -> None:
    (repo / "committed_clean.md").write_text("now\u200bdirty\n", encoding="utf-8")
    git(repo, "add", "committed_clean.md")
    (repo / "committed_clean.md").write_text("cleaned\n", encoding="utf-8")
    code, payload = run_json(["--git-staged"], capsys)
    assert code == 1
    assert payload["findings"][0]["codepoint"] == "U+200B"
    assert payload["findings"][0]["path"] == "committed_clean.md"


def test_staged_scans_index_after_working_tree_file_is_deleted(repo: Path, capsys) -> None:
    (repo / "new_dirty.md").write_text(DIRTY, encoding="utf-8")
    git(repo, "add", "new_dirty.md")
    (repo / "new_dirty.md").unlink()
    code, payload = run_json(["--git-staged"], capsys)
    assert code == 1
    assert payload["findings"][0]["path"] == "new_dirty.md"
    assert payload["findings"][0]["codepoint"] == "U+200B"


def test_staged_oversize_index_blob_is_an_error(repo: Path, capsys) -> None:
    (repo / "big.md").write_text("x" * 200 + "\n", encoding="utf-8")
    git(repo, "add", "big.md")
    (repo / "big.md").write_text("tiny\n", encoding="utf-8")  # work tree is small
    code, payload = run_json(["--git-staged", "--max-bytes", "50"], capsys)
    assert code == 2
    assert payload["errors"]
    assert payload["errors"][0]["path"] == "big.md"
    assert "larger than" in payload["errors"][0]["reason"]


def test_git_diff_still_reads_working_tree(repo: Path, capsys) -> None:
    (repo / "committed_clean.md").write_text("unstaged\u200b\n", encoding="utf-8")
    code, payload = run_json(["--git-diff"], capsys)
    assert code == 1
    assert payload["findings"][0]["codepoint"] == "U+200B"
