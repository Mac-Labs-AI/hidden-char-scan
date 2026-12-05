"""Regression tests for the 0.1.1 fixes.

* NUL bytes and UTF-32 never end as a clean OK for text, named, staged, or
  changed files.
* Common source types are scanned, and files a walk does not read are counted.
* A config file that is not valid UTF-8 is a config error (exit 2).
* Error messages built from arguments use <U+XXXX> markers.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from hidden_char_scan.cli import main
from hidden_char_scan.config import ConfigError, load_toml_file
from hidden_char_scan.mcp import handle_message

RLO = "\u202e"
ZWSP = "\u200b"


def _ascii_only(data: str | bytes) -> bool:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return all(b == 0x0A or 0x20 <= b < 0x7F for b in data)


def _json(capsys) -> dict:
    return json.loads(capsys.readouterr().out)


# --- M1: NUL bytes and UTF-32 --------------------------------------------


@pytest.mark.parametrize("name", ["a.js", "a.py", "notes.md", "Makefile", "a.kt"])
def test_text_type_with_nul_is_scanned_and_is_an_error(tmp_path, monkeypatch, capsys, name):
    monkeypatch.chdir(tmp_path)
    (tmp_path / name).write_bytes(b"x\x00\n" + f"s = 'a{RLO}b'\n".encode())
    code = main(["--json", name])
    payload = _json(capsys)
    assert code == 2
    assert payload["result"] == "error"
    assert "U+202E" in {f["codepoint"] for f in payload["findings"]}
    assert payload["skipped"] == []
    assert "NUL" in payload["errors"][0]["reason"]


def test_text_type_with_nul_in_directory_walk_is_an_error(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "a.js").write_bytes(b"// x\x00\nlet s = 1;\n")
    code = main(["--json", "."])
    payload = _json(capsys)
    assert code == 2
    assert payload["files_scanned"] == 1
    assert payload["errors"][0]["path"].endswith("a.js")


@pytest.mark.parametrize("extra", [["--fail-on", "never"], ["--allow", "U+0000"], ["--fail-on", "high"]])
def test_nul_error_is_not_lowered_by_fail_on_or_allow(tmp_path, monkeypatch, extra):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "a.py").write_bytes(b"x = 1\x00\n")
    assert main([*extra, "a.py"]) == 2


def test_explicit_unknown_binary_is_an_error(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "logo.png").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")
    code = main(["--json", "logo.png"])
    payload = _json(capsys)
    assert code == 2
    assert payload["findings"] == []
    assert "named explicitly" in payload["errors"][0]["reason"]


def test_walk_still_skips_binary_of_unknown_type(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "blob.dat").write_bytes(b"\x00\x01\x02")
    (tmp_path / "ok.md").write_text("plain\n", encoding="utf-8")
    code = main(["--json", "--all-text", "."])
    payload = _json(capsys)
    assert code == 0
    assert any(s["path"] == "blob.dat" and s["reason"].startswith("binary") for s in payload["skipped"])


def test_stdin_with_nul_is_an_error_and_scanned(monkeypatch, capsys):
    import io

    class _Stdin:
        buffer = io.BytesIO(b"a\x00b " + RLO.encode() + b"\n")

    monkeypatch.setattr(sys, "stdin", _Stdin())
    code = main(["--json", "--stdin"])
    payload = _json(capsys)
    assert code == 2
    assert "U+202E" in {f["codepoint"] for f in payload["findings"]}


@pytest.mark.parametrize("codec", ["utf-32", "utf-32-le", "utf-32-be"])
def test_utf32_with_bom_is_decoded_and_scanned(tmp_path, monkeypatch, capsys, codec):
    monkeypatch.chdir(tmp_path)
    text = f"s = 'a{RLO}b'\n"
    data = text.encode("utf-32") if codec == "utf-32" else (
        ("\ufeff" + text).encode(codec)
    )
    (tmp_path / "a.py").write_bytes(data)
    code = main(["--json", "a.py"])
    payload = _json(capsys)
    assert code == 1
    assert "U+202E" in {f["codepoint"] for f in payload["findings"]}


def test_clean_utf32_is_ok(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "a.txt").write_bytes("plain text\n".encode("utf-32"))
    assert main(["a.txt"]) == 0


def test_invalid_utf32_is_an_error(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "a.txt").write_bytes(b"\xff\xfe\x00\x00" + b"\xff\xff\xff\xff")
    assert main(["a.txt"]) == 2


def _git(cwd: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True)


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    _git(tmp_path, "init", "-q")
    _git(tmp_path, "config", "user.email", "test@example.invalid")
    _git(tmp_path, "config", "user.name", "test")
    (tmp_path / "base.txt").write_text("base\n")
    _git(tmp_path, "add", "-A")
    _git(tmp_path, "commit", "-qm", "base")
    return tmp_path


def _run(args: list[str], cwd: Path, env: dict[str, str]) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "hidden_char_scan", *args],
        cwd=cwd, capture_output=True, env=env, check=False,
    )


def test_git_staged_text_with_nul_is_an_error(repo, child_env):
    (repo / "a.js").write_bytes(b"x\x00\nlet s = 1;\n")
    _git(repo, "add", "a.js")
    assert _run(["--git-staged"], repo, child_env).returncode == 2


def test_git_staged_unknown_type_with_nul_is_an_error(repo, child_env):
    (repo / "data.bin").write_bytes(b"x\x00y")
    _git(repo, "add", "data.bin")
    assert _run(["--git-staged"], repo, child_env).returncode == 2


def test_git_staged_recognized_binary_is_listed_as_skipped(repo, child_env):
    (repo / "logo.png").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")
    _git(repo, "add", "logo.png")
    proc = _run(["--json", "--git-staged"], repo, child_env)
    payload = json.loads(proc.stdout)
    assert proc.returncode == 0
    assert payload["skipped"][0]["reason"] == "binary (PNG image)"


def test_git_diff_text_with_nul_is_an_error(repo, child_env):
    (repo / "base.txt").write_bytes(b"base\x00\n")
    assert _run(["--git-diff"], repo, child_env).returncode == 2


# --- M2: file types and the not-scanned count -----------------------------


NEW_TYPES = [
    "a.kt", "a.kts", "a.vue", "a.cs", "a.php", "a.swift", "a.scala", "a.dart",
    "a.tf", "a.ps1", "a.svelte", "a.groovy", "a.gradle", "a.hcl", "a.nix",
    "a.ex", "a.hs", "a.r", "a.sol", "a.proto", "a.scss", "Dockerfile",
    "Containerfile", "Gemfile", "Justfile",
]


@pytest.mark.parametrize("name", NEW_TYPES)
def test_common_source_types_are_scanned_in_a_walk(tmp_path, monkeypatch, capsys, name):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "proj").mkdir()
    (tmp_path / "proj" / name).write_text(f"s = 'a{RLO}b'\n", encoding="utf-8")
    code = main(["--json", "proj"])
    payload = _json(capsys)
    assert payload["files_scanned"] == 1, name
    assert code == 1


def test_unscanned_types_are_counted_in_text_json_and_sarif(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    for name in ("a.zzz", "b.zzz", "c.yyy"):
        (tmp_path / name).write_text("text\n", encoding="utf-8")
    assert main(["."]) == 0
    out = capsys.readouterr().out
    assert "(0 skipped, 3 not scanned by file type)" in out
    assert ".zzz x2" in out and "--all-text" in out
    assert "Result: OK, but no files were scanned." in out
    main(["--json", "."])
    payload = _json(capsys)
    assert payload["files_ignored"] == 3
    assert payload["ignored_by_type"] == {".yyy": 1, ".zzz": 2}
    main(["--sarif", "."])
    doc = _json(capsys)
    assert doc["runs"][0]["properties"]["filesIgnored"] == 3
    assert main(["--all-text", "."]) == 0
    assert "3 files (0 skipped, 0 not scanned by file type)" in capsys.readouterr().out


def test_summary_always_shows_not_scanned_count(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "a.md").write_text("plain\n", encoding="utf-8")
    assert main(["a.md"]) == 0
    out = capsys.readouterr().out
    assert "Scanned 1 file (0 skipped, 0 not scanned by file type)." in out
    assert "Result: OK." in out


def test_vcs_directories_are_not_counted_as_unscanned(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "x.zzz").write_text("x\n")
    (tmp_path / "a.md").write_text("plain\n")
    main(["--json", "."])
    assert _json(capsys)["files_ignored"] == 0


# --- M3: config decoding --------------------------------------------------


def test_config_not_utf8_is_config_error(tmp_path):
    path = tmp_path / "cfg.toml"
    path.write_bytes(b'fail_on = "high"\n\xff\n')
    with pytest.raises(ConfigError) as info:
        load_toml_file(path)
    assert "not valid UTF-8" in str(info.value)
    assert "0xFF" in str(info.value)


def test_config_not_utf8_exits_2_without_traceback(tmp_path, child_env):
    (tmp_path / "hidden-char-scan.toml").write_bytes(b"\xff")
    (tmp_path / "a.py").write_text("x = 1\n")
    for args in (["a.py"], ["--config", "hidden-char-scan.toml", "a.py"]):
        proc = _run(args, tmp_path, child_env)
        assert proc.returncode == 2
        assert b"Traceback" not in proc.stderr
        assert b"not valid UTF-8" in proc.stderr


def _mcp_call(name: str, arguments: dict) -> dict:
    return handle_message(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
         "params": {"name": name, "arguments": arguments}}
    )


def test_mcp_config_not_utf8_is_tool_error(tmp_path):
    cfg = tmp_path / "cfg.toml"
    cfg.write_bytes(b"\xff")
    resp = _mcp_call("scan_text", {"text": "x", "config": str(cfg)})
    assert resp["result"]["isError"] is True
    assert "not valid UTF-8" in resp["result"]["structuredContent"]["error"]


# --- L1: sanitized error messages -----------------------------------------


ERROR_ARGS = {
    "missing_path": [f"no{RLO}pe.py"],
    "output_unwritable": ["-o", f"missing{RLO}dir/out.txt", "a.py"],
    "config_missing": ["--config", f"c{RLO}.toml", "a.py"],
    "baseline_missing": ["--baseline", f"b{RLO}.json", "a.py"],
    "bad_allow_value": ["--allow", f"U+{RLO}", "a.py"],
    "bad_git_ref": [f"--git-diff=ref{RLO}"],
    "bad_choice": ["--fail-on", f"hi{RLO}gh"],
    "unknown_option": [f"--zz{RLO}"],
    "unknown_positional_option": ["a.py", f"--{ZWSP}x"],
    "write_baseline_message": ["--write-baseline", f"bl{RLO}.json", "a.py"],
}


@pytest.mark.parametrize("case", sorted(ERROR_ARGS))
def test_error_paths_print_markers_not_raw_characters(repo, child_env, case):
    (repo / "a.py").write_text("x = 1\n")
    proc = _run(ERROR_ARGS[case], repo, child_env)
    assert _ascii_only(proc.stdout), case
    assert _ascii_only(proc.stderr), case
    if case != "write_baseline_message":
        assert proc.returncode == 2, case
    both = proc.stdout + proc.stderr
    # argparse quotes a bad choice with repr(), which is already ASCII (\\u202e).
    assert b"<U+202E>" in both or b"<U+200B>" in both or b"\\u202e" in both, case


@pytest.mark.parametrize("key", ["config", "baseline"])
def test_mcp_path_errors_use_markers(tmp_path, key):
    resp = _mcp_call("scan_text", {"text": "x", key: str(tmp_path / f"m{RLO}.x")})
    message = resp["result"]["structuredContent"]["error"]
    assert resp["result"]["isError"] is True
    assert _ascii_only(message) and "<U+202E>" in message
    assert _ascii_only(resp["result"]["content"][0]["text"])


def test_help_is_unchanged_ascii(capsys):
    with pytest.raises(SystemExit) as info:
        main(["--help"])
    assert info.value.code == 0
    out = capsys.readouterr().out
    assert "usage: hidden-char-scan" in out and _ascii_only(out)
