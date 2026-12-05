"""Tests for the four detect-only features added to 0.1.1.

* ``--require-scan`` / ``require_scan``: a run that scanned nothing is exit 2.
* ``ESCAPED``: ``\\uXXXX`` escapes in JSON, TOML, and YAML that stand for a
  flagged character are reported one by one, never decoded into a message.
* ``--added-lines-only``: with ``--git-staged`` / ``--git-diff``, only findings
  on added or changed lines; anything that cannot be matched is reported whole.
* Keycap VS16 and ZWJ/ZWNJ after an Indic virama are no longer medium.

This file holds no raw hidden characters; they are written as escapes.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from hidden_char_scan.catalog import DETECTOR_CODES
from hidden_char_scan.cli import main
from hidden_char_scan.config import ConfigError, load_toml_file
from hidden_char_scan.detect import CODE_ESCAPED, analyze_text
from hidden_char_scan.mcp import TOOLS, handle_message

BS = "\\"  # one backslash, so escape text below is easy to read


def _json(capsys) -> dict:
    return json.loads(capsys.readouterr().out)


def _ascii_only(data: str) -> bool:
    return all(ch == "\n" or 0x20 <= ord(ch) < 0x7F for ch in data)


def _call(name: str, arguments: dict) -> dict:
    reply = handle_message(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": name, "arguments": {"ignore_config": True, **arguments}},
        }
    )
    assert reply is not None
    result = reply["result"]
    return result.get("structuredContent") or json.loads(result["content"][0]["text"])


# --- 1. --require-scan -----------------------------------------------------


def test_empty_dir_default_is_still_ok(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "empty").mkdir()
    assert main(["empty"]) == 0
    out = capsys.readouterr().out
    assert "Result: OK, but no files were scanned." in out


def test_require_scan_on_empty_dir_is_exit_2(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "empty").mkdir()
    assert main(["--require-scan", "empty"]) == 2
    captured = capsys.readouterr()
    assert "Result: ERROR (no files were scanned and --require-scan is set)." in captured.out
    assert _ascii_only(captured.out + captured.err)


def test_require_scan_json_and_sarif(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "empty").mkdir()
    assert main(["--require-scan", "--json", "empty"]) == 2
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert payload["result"] == "error" and payload["exit_code"] == 2
    assert payload["require_scan"] is True
    assert "require-scan" in payload["errors"][0]["reason"]
    assert "require-scan" in captured.err
    assert main(["--require-scan", "--sarif", "empty"]) == 2
    run = json.loads(capsys.readouterr().out)["runs"][0]
    assert run["invocations"][0]["executionSuccessful"] is False
    assert run["invocations"][0]["toolExecutionNotifications"][0]["level"] == "error"
    assert run["properties"]["requireScan"] is True


def test_require_scan_passes_when_something_is_scanned(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "a.md").write_text("clean\n", encoding="utf-8")
    assert main(["--require-scan", "--json", "."]) == 0
    payload = _json(capsys)
    assert payload["result"] == "ok" and payload["errors"] == []


def test_require_scan_allow_path_matching_everything(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "a.md").write_text("clean\n", encoding="utf-8")
    assert main(["--allow-path", "*", "."]) == 0
    assert main(["--require-scan", "--allow-path", "*", "."]) == 2


def test_require_scan_config_key(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "empty").mkdir()
    (tmp_path / "c.toml").write_text("require_scan = true\n", encoding="utf-8")
    assert load_toml_file(tmp_path / "c.toml").require_scan is True
    assert main(["--config", "c.toml", "empty"]) == 2
    (tmp_path / "bad.toml").write_text('require_scan = "yes"\n', encoding="utf-8")
    with pytest.raises(ConfigError):
        load_toml_file(tmp_path / "bad.toml")


def test_require_scan_write_baseline_refuses(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "empty").mkdir()
    assert main(["--require-scan", "--write-baseline", "b.json", "empty"]) == 2
    assert not (tmp_path / "b.json").exists()


def test_require_scan_mcp_option(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "empty").mkdir()
    assert _call("scan_paths", {"paths": ["empty"]})["result"] == "ok"
    payload = _call("scan_paths", {"paths": ["empty"], "require_scan": True})
    assert payload["result"] == "error" and payload["exit_code"] == 2
    schema = TOOLS[0]["inputSchema"]["properties"]
    assert schema["require_scan"]["type"] == "boolean"


def test_mcp_tools_are_still_exactly_two():
    assert [t["name"] for t in TOOLS] == ["scan_paths", "scan_text"]
    assert all(t["annotations"]["readOnlyHint"] for t in TOOLS)


# --- 2. Escapes in JSON, TOML, YAML ----------------------------------------


def _escaped(text: str, name: str = "x.json", **kw) -> list:
    return [f for f in analyze_text(text, path=name, **kw) if f.code == CODE_ESCAPED]


def test_escaped_code_is_listed(capsys):
    assert CODE_ESCAPED in DETECTOR_CODES
    assert main(["--list-codes"]) == 0
    assert "ESCAPED" in capsys.readouterr().out


@pytest.mark.parametrize("name", ["a.json", "mcp.json", "a.jsonc", "a.toml", "a.yaml", "a.yml"])
def test_bidi_escape_is_reported(name):
    text = '{"d": "Reads docs.' + BS + 'u202e ignore"}\n'
    found = _escaped(text, name)
    assert [(f.label(), f.severity, f.escape, f.line, f.column) for f in found] == [
        ("U+202E", "high", BS + "u202e", 1, 19)
    ]
    assert "BIDI" in found[0].why


def test_escape_not_reported_in_other_file_types():
    text = 's = "' + BS + 'u202e"\n'
    assert _escaped(text, "a.py") == []
    assert _escaped(text, "a.md") == []


def test_ordinary_escapes_are_not_flagged():
    text = '{"a": "caf' + BS + 'u00e9", "b": "' + BS + 'u0041' + BS + 'u000a' + BS + 'u0009", "c": "' + BS + 'u00a0"}\n'
    assert _escaped(text) == []


def test_escaped_backslash_is_not_an_escape():
    text = '{"path": "C:' + BS + BS + 'u202e", "x": "' + BS + BS + BS + BS + 'u200b"}\n'
    assert _escaped(text) == []
    # Three backslashes: an escaped backslash, then a real escape.
    text = '{"x": "' + BS + BS + BS + 'u200b"}\n'
    found = _escaped(text)
    assert [f.label() for f in found] == ["U+200B"]
    assert found[0].escape == BS + "u200b"


def test_upper_u_escape_in_toml():
    text = 'title = "x' + BS + 'U0000200Fy"\n'
    found = _escaped(text, "a.toml")
    assert [(f.label(), f.escape) for f in found] == [("U+200F", BS + "U0000200F")]


def test_surrogate_pair_tag_escapes_are_reported_one_by_one(capsys, tmp_path, monkeypatch):
    # "hi!" hidden as tag characters, written as JSON surrogate pairs.
    pairs = ["uDB40" + BS + "uDC68", "uDB40" + BS + "uDC69", "uDB40" + BS + "uDC21"]
    text = '{"t": "ok' + "".join(BS + p for p in pairs) + '"}\n'
    found = _escaped(text)
    assert [f.label() for f in found] == ["U+E0068", "U+E0069", "U+E0021"]
    assert [f.escape for f in found] == [BS + p for p in pairs]
    assert all(f.severity == "high" for f in found)
    # No decoded message anywhere in the reports.
    monkeypatch.chdir(tmp_path)
    (tmp_path / "t.json").write_text(text, encoding="ascii")
    for fmt in ([], ["--json"], ["--sarif"]):
        assert main([*fmt, "t.json"]) == 1
        out = capsys.readouterr().out
        assert _ascii_only(out)
        assert "hi!" not in out and "ok" + "hi" not in out


def test_emoji_surrogate_pair_is_not_flagged():
    text = '{"e": "' + BS + "uD83D" + BS + 'uDE00"}\n'
    assert _escaped(text) == []


def test_escaped_emoji_zwj_follows_the_emoji_rule():
    man, woman = BS + "uD83D" + BS + "uDC68", BS + "uD83D" + BS + "uDC69"
    text = '{"e": "' + man + BS + "u200d" + woman + '"}\n'
    assert [f.severity for f in _escaped(text)] == ["info"]


def test_lone_surrogate_escape_is_reported():
    found = _escaped('{"x": "' + BS + 'ud800"}\n')
    assert [(f.label(), f.severity, f.name) for f in found] == [("U+D800", "medium", "LONE SURROGATE")]


def test_escape_respects_allow_list(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "a.json").write_text('{"x": "' + BS + 'u200b"}\n', encoding="ascii")
    assert main(["a.json"]) == 1
    assert main(["--allow", "U+200B", "a.json"]) == 0


def test_escape_json_report_has_escape_field(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "a.json").write_text('{"x": "' + BS + 'u2066"}\n', encoding="ascii")
    assert main(["--json", "a.json"]) == 1
    finding = _json(capsys)["findings"][0]
    assert finding["code"] == "ESCAPED" and finding["codepoint"] == "U+2066"
    assert finding["escape"] == BS + "u2066"
    assert main(["--sarif", "a.json"]) == 1
    result = json.loads(capsys.readouterr().out)["runs"][0]["results"][0]
    assert result["ruleId"] == "ESCAPED" and result["properties"]["escape"] == BS + "u2066"


def test_escape_stdin_needs_matching_filename(monkeypatch, capsys):
    import io

    data = ('{"x": "' + BS + 'u2066"}\n').encode()
    for argv, want in ((["--stdin", "--stdin-filename", "x.json"], 1), (["--stdin"], 0)):
        monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(data)))
        assert main(argv) == want
        capsys.readouterr()


def test_escape_scan_text_needs_matching_filename():
    text = '{"x": "' + BS + 'u202e"}'
    assert _call("scan_text", {"text": text, "filename": "server.json"})["result"] == "fail"
    assert _call("scan_text", {"text": text})["result"] == "ok"


def test_escape_finding_does_not_hide_direct_findings():
    text = '{"x": "\u202e", "y": "' + BS + 'u202e"}\n'
    codes = sorted(f.code for f in analyze_text(text, path="a.json"))
    assert codes == ["BIDI", "ESCAPED"]


def test_escape_baseline_round_trip(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "a.json").write_text('{"x": "' + BS + 'u202e"}\n', encoding="ascii")
    assert main(["--write-baseline", "b.json", "a.json"]) == 0
    assert main(["--baseline", "b.json", "a.json"]) == 0


# --- 3. --added-lines-only -------------------------------------------------

needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")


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


OLD = 'a = 1\nb = "x\u200by"\nc = 3\n'


@pytest.fixture
def repo(tmp_path: Path, monkeypatch) -> Path:
    root = tmp_path / "repo"
    root.mkdir()
    git(root, "init", "-q")
    (root / "old.py").write_text(OLD, encoding="utf-8")
    git(root, "add", ".")
    git(root, "commit", "-q", "-m", "init")
    git(root, "branch", "base")
    monkeypatch.chdir(root)
    return root


def _lines(payload: dict) -> list[tuple[str, int, str]]:
    return [(f["path"], f["line"], f["codepoint"]) for f in payload["findings"]]


@needs_git
def test_added_lines_only_needs_git_mode(repo, capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--added-lines-only", "."])
    assert exc.value.code == 2


@needs_git
def test_added_lines_only_staged(repo, capsys):
    (repo / "old.py").write_text(OLD + 'd = "p\u202eq"\n', encoding="utf-8")
    git(repo, "add", "old.py")
    assert main(["--git-staged", "--json"]) == 1
    assert _lines(_json(capsys)) == [("old.py", 2, "U+200B"), ("old.py", 4, "U+202E")]
    assert main(["--git-staged", "--added-lines-only", "--json"]) == 1
    payload = _json(capsys)
    assert _lines(payload) == [("old.py", 4, "U+202E")]
    assert payload["added_lines_only"] == {"findings_not_shown": 1, "whole_file": []}


@needs_git
def test_added_lines_only_staged_reads_index_lines(repo, capsys):
    (repo / "old.py").write_text(OLD + 'd = "p\u202eq"\n', encoding="utf-8")
    git(repo, "add", "old.py")
    # An unstaged edit that shifts lines must not change the staged report.
    (repo / "old.py").write_text("# top\n" + OLD + 'd = "p\u202eq"\n', encoding="utf-8")
    assert main(["--git-staged", "--added-lines-only", "--json"]) == 1
    assert _lines(_json(capsys)) == [("old.py", 4, "U+202E")]


@needs_git
def test_added_lines_only_new_file_falls_back_to_whole_file(repo, capsys):
    (repo / "new.py").write_text('x = 1\ne = "\u2066"\n', encoding="utf-8")
    git(repo, "add", "new.py")
    assert main(["--git-staged", "--added-lines-only", "--json"]) == 1
    payload = _json(capsys)
    assert _lines(payload) == [("new.py", 2, "U+2066")]
    assert payload["added_lines_only"]["whole_file"][0]["path"] == "new.py"
    assert "new file" in payload["added_lines_only"]["whole_file"][0]["reason"]


@needs_git
def test_added_lines_only_rename_is_reported_whole(repo, capsys):
    git(repo, "mv", "old.py", "moved.py")
    assert main(["--git-staged", "--added-lines-only", "--json"]) == 1
    payload = _json(capsys)
    assert _lines(payload) == [("moved.py", 2, "U+200B")]


@needs_git
def test_added_lines_only_initial_commit(tmp_path, monkeypatch, capsys):
    root = tmp_path / "fresh"
    root.mkdir()
    git(root, "init", "-q")
    (root / "a.py").write_text('x = "\u202e"\n', encoding="utf-8")
    git(root, "add", "a.py")
    monkeypatch.chdir(root)
    assert main(["--git-staged", "--added-lines-only", "--json"]) == 1
    assert _lines(_json(capsys)) == [("a.py", 1, "U+202E")]


@needs_git
def test_added_lines_only_git_diff_worktree(repo, capsys):
    (repo / "old.py").write_text(OLD.replace("c = 3", 'c = "\u2067"'), encoding="utf-8")
    assert main(["--git-diff", "--added-lines-only", "--json"]) == 1
    assert _lines(_json(capsys)) == [("old.py", 3, "U+2067")]


@needs_git
def test_added_lines_only_three_dot_range(repo, capsys):
    git(repo, "checkout", "-q", "-b", "feature")
    (repo / "old.py").write_text(OLD + 'z = "\u2066"\n', encoding="utf-8")
    git(repo, "commit", "-q", "-am", "feature")
    assert main(["--git-diff=base...HEAD", "--added-lines-only", "--json"]) == 1
    assert _lines(_json(capsys)) == [("old.py", 4, "U+2066")]


@needs_git
def test_added_lines_only_deletion_only_reports_nothing_for_the_file(repo, capsys):
    (repo / "old.py").write_text(OLD.replace("a = 1\n", ""), encoding="utf-8")
    assert main(["--git-diff", "--added-lines-only", "--json"]) == 0
    payload = _json(capsys)
    assert payload["findings"] == []
    assert payload["added_lines_only"]["findings_not_shown"] == 1


@needs_git
def test_added_lines_only_lone_cr_falls_back(repo, capsys):
    (repo / "old.py").write_bytes(OLD.encode() + b'x = 1\ry = "\xe2\x80\x8b"\n')
    assert main(["--git-diff", "--added-lines-only", "--json"]) == 1
    payload = _json(capsys)
    assert ("old.py", 2, "U+200B") in _lines(payload)
    assert "carriage return" in payload["added_lines_only"]["whole_file"][0]["reason"]


@needs_git
def test_added_lines_only_binary_diff_falls_back(repo, capsys):
    (repo / "old.py").write_bytes(OLD.encode() + b"x = 1\x00\n")
    code = main(["--git-diff", "--added-lines-only", "--json"])
    payload = _json(capsys)
    assert code == 2  # a NUL in a source file is an error, as in 0.1.1
    assert ("old.py", 2, "U+200B") in _lines(payload)
    assert "binary" in payload["added_lines_only"]["whole_file"][0]["reason"]


@needs_git
def test_added_lines_only_mode_change_falls_back(repo, capsys):
    git(repo, "update-index", "--chmod=+x", "old.py")
    assert main(["--git-staged", "--added-lines-only", "--json"]) == 1
    payload = _json(capsys)
    assert _lines(payload) == [("old.py", 2, "U+200B")]
    assert "no changed lines" in payload["added_lines_only"]["whole_file"][0]["reason"]


@needs_git
def test_added_lines_only_with_baseline(repo, capsys):
    (repo / "old.py").write_text(OLD + 'd = "p\u202eq"\n', encoding="utf-8")
    assert main(["--git-diff", "--write-baseline", "b.json"]) == 0
    capsys.readouterr()
    assert main(["--git-diff", "--added-lines-only", "--baseline", "b.json", "--json"]) == 0
    payload = _json(capsys)
    assert payload["findings"] == []
    assert payload["baseline_suppressed"] == 2 and payload["baseline_stale"] == 0


@needs_git
def test_added_lines_only_refuses_write_baseline(repo, capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--git-diff", "--added-lines-only", "--write-baseline", "b.json"])
    assert exc.value.code == 2


@needs_git
def test_added_lines_only_glob_like_name_is_literal(repo, capsys):
    (repo / "a[1].py").write_text('x = "\u202e"\n', encoding="utf-8")
    (repo / "a1.py").write_text("x = 1\n", encoding="utf-8")
    git(repo, "add", ".")
    git(repo, "commit", "-q", "-m", "two")
    (repo / "a[1].py").write_text('x = "\u202e"\ny = "\u2066"\n', encoding="utf-8")
    assert main(["--git-diff", "--added-lines-only", "--json"]) == 1
    assert _lines(_json(capsys)) == [("a[1].py", 2, "U+2066")]


# --- 4. Keycap VS16 and Indic joiners ---------------------------------------

KEYCAP = "Press 1\ufe0f\u20e3 then #\ufe0f\u20e3\n"
HINDI_ZWJ = "\u0915\u094d\u200d\u0937 \u0928\u092e\u0938\u094d\u0924\u0947\n"
HINDI_ZWNJ = "\u0915\u094d\u200c\u0937\n"
BENGALI_ZWJ = "\u09b0\u09cd\u200d\u09af\n"


@pytest.mark.parametrize("name", ["doc.md", "notes.txt", "a.py"])
@pytest.mark.parametrize("text", [KEYCAP, HINDI_ZWJ, HINDI_ZWNJ, BENGALI_ZWJ])
def test_l2_cases_pass_by_default_and_show_under_strict(tmp_path, monkeypatch, capsys, name, text):
    monkeypatch.chdir(tmp_path)
    (tmp_path / name).write_text(text, encoding="utf-8")
    assert main(["--json", name]) == 0
    default = _json(capsys)["findings"]
    assert all(f["severity"] == "info" for f in default)
    assert main(["--json", "--strict", name]) == 1
    strict = _json(capsys)["findings"]
    assert strict, "strict mode must still show the character"


def test_keycap_vs16_is_unreported_by_default_and_info_under_strict():
    assert analyze_text(KEYCAP, path="doc.md") == []
    strict = analyze_text(KEYCAP, path="doc.md", strict=True)
    assert [(f.code, f.severity, f.label()) for f in strict] == [
        ("VARIATION_SELECTOR", "info", "U+FE0F"),
        ("VARIATION_SELECTOR", "info", "U+FE0F"),
    ]


def test_virama_joiners_follow_the_emoji_zwj_rule():
    for text, cp in ((HINDI_ZWJ, "U+200D"), (HINDI_ZWNJ, "U+200C"), (BENGALI_ZWJ, "U+200D")):
        assert [(f.severity, f.label()) for f in analyze_text(text, path="doc.md")] == [("info", cp)]
        assert [f.severity for f in analyze_text(text, path="doc.md", strict=True)] == ["medium"]


@pytest.mark.parametrize(
    "text",
    [
        "x = a\u200db\n",          # lone ZWJ in code
        "hel\u200dlo world\n",     # ZWJ in a Latin word
        "if x\u200c: pass\n",      # ZWNJ in code
        "a\u094d\u200d\n",         # virama on a Latin letter
        "\u094d\u200d\n",          # virama with no base
        "\u0915\u200d\u0937\n",    # Devanagari ZWJ with no virama before it
    ],
)
def test_misplaced_joiners_are_still_reported(text):
    findings = [f for f in analyze_text(text, path="a.py") if f.code == "INVISIBLE"]
    assert findings and all(f.severity in ("medium", "high") for f in findings)


def test_lone_zwj_in_code_is_not_info():
    findings = analyze_text("x = a\u200db\n", path="a.py")
    assert [f.severity for f in findings] == ["high"]


@pytest.mark.parametrize(
    "text", ["a\ufe0fb\n", "1\ufe0f\n", "1\ufe0fx\u20e3\n", "x\ufe0f\u20e3\n"]
)
def test_misplaced_vs16_is_still_medium(text):
    findings = [f for f in analyze_text(text, path="doc.md") if f.code == "VARIATION_SELECTOR"]
    assert [f.severity for f in findings] == ["medium"]
