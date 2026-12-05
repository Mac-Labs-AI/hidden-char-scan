"""Standard input: ``-`` as a path and ``--stdin``."""

from __future__ import annotations

import io
import json
import subprocess
import sys
from pathlib import Path

import pytest

from hidden_char_scan.cli import main


def _feed(monkeypatch, data: bytes) -> None:
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(data), encoding="utf-8"))


@pytest.mark.parametrize("flag", ["--stdin", "-"])
def test_stdin_is_scanned_and_named(flag, monkeypatch, capsys) -> None:
    _feed(monkeypatch, "a\u200bb\n".encode())
    code = main(["--json", flag])
    payload = json.loads(capsys.readouterr().out)
    assert code == 1
    assert payload["findings"][0]["path"] == "<stdin>"
    assert payload["findings"][0]["codepoint"] == "U+200B"
    assert payload["files_scanned"] == 1


def test_stdin_clean_exits_zero(monkeypatch, capsys) -> None:
    _feed(monkeypatch, b"plain ascii\n")
    assert main(["--stdin"]) == 0
    assert "Result: OK" in capsys.readouterr().out


def test_stdin_text_report_uses_stdin_name(monkeypatch, capsys) -> None:
    _feed(monkeypatch, "x\u202ey\n".encode())
    main(["--stdin"])
    out = capsys.readouterr().out
    assert out.startswith("<stdin>:1:2:")
    assert "\u202e" not in out


def test_stdin_invalid_utf8_reports_byte(monkeypatch, capsys) -> None:
    _feed(monkeypatch, b"ok \xfe here\n")
    main(["--json", "--stdin"])
    payload = json.loads(capsys.readouterr().out)
    assert payload["findings"][0]["code"] == "ENCODING"
    assert payload["findings"][0]["codepoint"] == "0xFE"


def test_stdin_with_paths_scans_both(tmp_path: Path, monkeypatch, capsys) -> None:
    clean = tmp_path / "clean.md"
    clean.write_text("fine\n", encoding="utf-8")
    _feed(monkeypatch, "a\u200bb\n".encode())
    code = main(["--json", str(clean), "-"])
    payload = json.loads(capsys.readouterr().out)
    assert code == 1
    assert payload["files_scanned"] == 2
    assert [f["path"] for f in payload["findings"]] == ["<stdin>"]


def test_stdin_oversize_is_an_error(monkeypatch, capsys) -> None:
    _feed(monkeypatch, b"x" * 100)
    code = main(["--json", "--stdin", "--max-bytes", "10"])
    payload = json.loads(capsys.readouterr().out)
    assert code == 2
    assert payload["errors"][0]["path"] == "<stdin>"


def test_stdin_with_nul_is_an_error(monkeypatch, capsys) -> None:
    # Since 0.1.1: standard input is always read explicitly, so NUL bytes
    # make the run an error instead of a quiet skip.
    _feed(monkeypatch, b"ab\x00cd")
    code = main(["--json", "--stdin"])
    payload = json.loads(capsys.readouterr().out)
    assert code == 2
    assert payload["errors"][0]["path"] == "<stdin>"
    assert payload["skipped"] == []


def test_stdin_filename_changes_profile_but_is_not_echoed(monkeypatch, capsys) -> None:
    text = "caf\u0435 = 1\n".encode()  # Cyrillic e in an identifier
    _feed(monkeypatch, text)
    main(["--json", "--stdin", "--stdin-filename", "secret_name.py"])
    out = capsys.readouterr().out
    assert "secret_name" not in out
    assert json.loads(out)["findings"][0]["path"] == "<stdin>"


def test_stdin_filename_requires_stdin(capsys) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--stdin-filename", "x.py", "."])
    assert exc.value.code == 2


def test_stdin_works_in_a_real_subprocess(child_env) -> None:
    proc = subprocess.run(
        [sys.executable, "-m", "hidden_char_scan", "--json", "--stdin"],
        input="a\u200bb\n".encode(),
        capture_output=True,
        check=False,
        env=child_env,
    )
    assert proc.returncode == 1
    assert b"\xe2\x80\x8b" not in proc.stdout
    assert json.loads(proc.stdout)["findings"][0]["path"] == "<stdin>"


def test_stdin_cannot_combine_with_git(monkeypatch, capsys) -> None:
    _feed(monkeypatch, b"x")
    with pytest.raises(SystemExit) as exc:
        main(["--stdin", "--git-staged"])
    assert exc.value.code == 2
