"""Tests for error handling, report safety, and the extra detectors."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from hidden_char_scan.cli import main
from hidden_char_scan.config import (
    DEFAULT_MAX_BYTES,
    ConfigError,
    ScanConfig,
    find_default_config,
    load_toml_file,
)
from hidden_char_scan.detect import (
    CODE_COMBINING,
    CODE_CONFUSABLE,
    CODE_CONTROL,
    CODE_NONCHARACTER,
    CODE_REPLACEMENT,
    analyze_text,
    safe_ascii,
)
from hidden_char_scan.report import format_json, format_text
from hidden_char_scan.scan import collect_files, scan_paths


def by_code(text: str, code: str, **kwargs):
    return [f for f in analyze_text(text, **kwargs) if f.code == code]


def _can_block_reads(path: Path) -> bool:
    """True if chmod 000 really stops this process from reading ``path``."""

    try:
        path.chmod(0)
        if os.access(path, os.R_OK):
            return False
        return True
    finally:
        path.chmod(0o755 if path.is_dir() else 0o644)


# --- 1. invalid UTF-8 via the CLI -------------------------------------------


def test_cli_invalid_byte_with_zwsp_exits_one(fixtures_dir: Path, capsys) -> None:
    code = main(["--json", str(fixtures_dir / "mixed_invalid_utf8.txt")])
    payload = json.loads(capsys.readouterr().out)
    assert code == 1
    reported = {(f["code"], f["codepoint"]) for f in payload["findings"]}
    assert ("ENCODING", "0xFF") in reported
    assert ("INVISIBLE", "U+200B") in reported
    assert payload["files_skipped"] == 0


def test_invalid_byte_alone_fails_default_but_not_fail_on_high(tmp_path: Path) -> None:
    path = tmp_path / "x.txt"
    path.write_bytes(b"ok \xfe ok\n")
    assert main([str(path)]) == 1
    assert main(["--fail-on", "high", str(path)]) == 0


def test_nul_in_text_file_is_scanned_and_is_an_error(tmp_path: Path) -> None:
    # Since 0.1.1: a text-type file with a NUL byte is scanned as text and is
    # also an error, so it can never pass as clean.
    path = tmp_path / "x.txt"
    path.write_bytes(b"a\x00b\xff")
    result = scan_paths([path], ScanConfig(), cwd=tmp_path)
    assert result.files_scanned == 1
    assert result.skipped == []
    assert "NUL" in result.errors[0].reason
    assert {f.code for f in result.findings} >= {"CONTROL", "ENCODING"}


# --- 2. unreadable files and walk errors ------------------------------------


def test_unreadable_explicit_file_is_error(tmp_path: Path, capsys) -> None:
    path = tmp_path / "secret.md"
    path.write_text("text\n", encoding="utf-8")
    if not _can_block_reads(path):
        pytest.skip("cannot make a file unreadable on this platform or user")
    path.chmod(0)
    try:
        result = scan_paths([path], ScanConfig(), cwd=tmp_path)
        assert result.files_scanned == 0
        assert result.errors and "cannot read file" in result.errors[0].reason
        assert main([str(path)]) == 2
        assert "cannot read file" in capsys.readouterr().out
    finally:
        path.chmod(0o644)


def test_unreadable_file_in_directory_is_error(tmp_path: Path) -> None:
    (tmp_path / "good.md").write_text("fine\n", encoding="utf-8")
    bad = tmp_path / "bad.md"
    bad.write_text("x\n", encoding="utf-8")
    if not _can_block_reads(bad):
        pytest.skip("cannot make a file unreadable on this platform or user")
    bad.chmod(0)
    try:
        result = scan_paths([tmp_path], ScanConfig(), cwd=tmp_path)
        assert result.files_scanned == 1
        assert [e.path for e in result.errors] == ["bad.md"]
        assert main([str(tmp_path)]) == 2
    finally:
        bad.chmod(0o644)


def test_unreadable_directory_is_error_not_silent(tmp_path: Path, capsys) -> None:
    locked = tmp_path / "locked"
    locked.mkdir()
    (locked / "inner.md").write_text("hidden\u200btext\n", encoding="utf-8")
    (tmp_path / "ok.md").write_text("fine\n", encoding="utf-8")
    if not _can_block_reads(locked):
        pytest.skip("cannot make a directory unreadable on this platform or user")
    locked.chmod(0)
    try:
        result = scan_paths([tmp_path], ScanConfig(), cwd=tmp_path)
        assert any(
            e.path == "locked" and "cannot read directory" in e.reason
            for e in result.errors
        )
        assert main(["--json", str(tmp_path)]) == 2
        payload = json.loads(capsys.readouterr().out)
        assert payload["ok"] is False
        assert payload["errors"]
    finally:
        locked.chmod(0o755)


def test_named_non_regular_file_is_error(tmp_path: Path) -> None:
    fifo = tmp_path / "pipe.md"
    if not hasattr(os, "mkfifo"):
        pytest.skip("no mkfifo on this platform")
    os.mkfifo(fifo)
    result = scan_paths([fifo], ScanConfig(), cwd=tmp_path)
    assert result.errors and "not a regular file" in result.errors[0].reason


def test_symlinks_are_listed_as_skipped(tmp_path: Path) -> None:
    target = tmp_path / "real.md"
    target.write_text("plain\n", encoding="utf-8")
    (tmp_path / "link.md").symlink_to(target)
    result = scan_paths([tmp_path], ScanConfig(), cwd=tmp_path)
    assert result.files_scanned == 1
    assert any(s.path == "link.md" and "symbolic link" in s.reason for s in result.skipped)


# --- 3. report text never contains the reported characters -------------------

RAW = ["\u200b", "\u202e", "\u0430", "\u0301", "\ufeff", "\u00a0", "\u037e", "\uff1b"]

CASES = [
    ("p\u0430ssword = 1\n", "a.py"),
    ("token\u0436value\n", "a.py"),
    ("x = 1\u202e\n", "a.py"),
    ("hid\u200bden\n", "a.md"),
    ("resume\u0301 = 1\n", "a.py"),
    ("a\u037e b\n", "a.py"),
    ("f\uff1b\n", "a.py"),
    ("Hello\u00a0world\n", "a.md"),
    ("odd \ufeff mid\n", "a.md"),
    ("bad \ufffd char\n", "a.py"),
    ("x\uffffy\n", "a.py"),
    ("\u2060join\n", "a.md"),
]


def _assert_clean_text(value: str) -> None:
    assert value.isascii(), repr(value)
    assert all(ch not in value for ch in RAW)


@pytest.mark.parametrize("text,name", CASES)
def test_findings_are_ascii_safe(text: str, name: str) -> None:
    findings = analyze_text(text, path=name)
    assert findings
    for finding in findings:
        _assert_clean_text(finding.name)
        _assert_clean_text(finding.why)
        _assert_clean_text(finding.label())


def test_formats_are_ascii_safe_for_dirty_fixtures(fixtures_dir: Path) -> None:
    result = scan_paths([fixtures_dir], ScanConfig(all_text=True), cwd=fixtures_dir)
    assert result.findings
    text_report = format_text(result, fail_on="medium")
    json_report = format_json(result, fail_on="medium")
    _assert_clean_text(text_report)
    _assert_clean_text(json_report)
    # ensure_ascii would turn a raw character into a \uXXXX escape. ESCAPED
    # findings are the exception: they record the escape sequence already
    # written as ASCII in a JSON, TOML, or YAML file.
    data = json.loads(json_report)
    cleaned = json_report
    for item in data["findings"]:
        esc = item.get("escape")
        if item.get("code") == "ESCAPED" and esc:
            cleaned = cleaned.replace(json.dumps(esc)[1:-1], "")
            cleaned = cleaned.replace(esc, "")
    assert "\\u" not in cleaned
    for item in data["findings"]:
        assert item["why"].isascii() and item["why"].isprintable()
        assert item["name"].isascii() and item["name"].isprintable()


def test_confusable_token_preview_uses_codepoint(tmp_path: Path) -> None:
    (finding,) = by_code("p\u0430ssword\n", CODE_CONFUSABLE)
    assert "p<U+0430>ssword" in finding.why


def test_file_names_are_sanitized_in_text_report(tmp_path: Path) -> None:
    path = tmp_path / "caf\u00e9\u202e.md"
    path.write_text("hid\u200bden\n", encoding="utf-8")
    result = scan_paths([path], ScanConfig(), cwd=tmp_path)
    report = format_text(result, fail_on="medium")
    _assert_clean_text(report)
    assert "<U+00E9>" in report
    # JSON escapes the name but stays valid.
    assert json.loads(format_json(result, fail_on="medium"))["findings"]


def test_safe_ascii() -> None:
    assert safe_ascii("abc 1;") == "abc 1;"
    assert safe_ascii("a\u0430\n") == "a<U+0430><U+000A>"


# --- 4. combining marks -------------------------------------------------------


def test_combining_acute_in_python_identifier_is_medium() -> None:
    findings = by_code("resume\u0301 = 1\n", CODE_COMBINING, path="mod.py")
    assert len(findings) == 1
    assert findings[0].codepoint == 0x0301
    assert findings[0].severity == "medium"
    assert (findings[0].line, findings[0].column) == (1, 7)
    assert by_code("resume\u0301 = 1\n", CODE_COMBINING, path="mod.py", strict=True)[0].severity == "high"


def test_noncomposing_mark_in_identifier_is_medium_in_code() -> None:
    findings = by_code("a\u0338b = 1\n", CODE_COMBINING, path="mod.py")
    assert findings and findings[0].codepoint == 0x0338
    assert findings[0].severity == "medium"
    assert "does not compose" in findings[0].why


def test_composing_accent_in_markdown_is_info() -> None:
    findings = by_code("cafe\u0301 is open\n", CODE_COMBINING, path="notes.md")
    assert len(findings) == 1
    assert findings[0].severity == "info"
    assert by_code("cafe\u0301\n", CODE_COMBINING, path="notes.md", strict=True)[0].severity == "medium"


def test_noncomposing_mark_in_markdown_is_medium() -> None:
    findings = by_code("a\u0338b\n", CODE_COMBINING, path="notes.md")
    assert findings[0].severity == "medium"


def test_precomposed_accent_is_clean() -> None:
    assert analyze_text("caf\u00e9 r\u00e9sum\u00e9\n", path="x.py") == []


def test_arabic_marks_are_not_flagged() -> None:
    text = "\u0645\u064e\u0643\u0652\u062a\u064e\u0628\u064e\u0629\n"
    assert analyze_text(text, path="a.md") == []
    assert analyze_text(text, path="a.py") == []


@pytest.mark.parametrize(
    "text",
    [
        "\u05e9\u05c1\u05dc\u05d5\u05dd",  # Hebrew points
        "\u0928\u092e\u0938\u094d\u0924\u0947",  # Devanagari with virama
        "\u0e01\u0e34\u0e19\u0e02\u0e49\u0e32\u0e27",  # Thai vowel and tone marks
        "\u0420\u0443\u0441\u0441\u043a\u0438\u0301\u0439",  # Cyrillic with stress mark
    ],
)
def test_legitimate_orthography_marks_are_not_flagged(text: str) -> None:
    assert by_code(text + "\n", CODE_COMBINING, path="a.md") == []
    assert by_code(text + "\n", CODE_COMBINING, path="a.py") == []


def test_keycap_sequence_is_not_flagged() -> None:
    assert by_code("press 1\ufe0f\u20e3 now\n", CODE_COMBINING, path="a.py") == []


def test_mark_with_no_base_is_reported() -> None:
    findings = by_code("x = \u0301\n", CODE_COMBINING, path="a.py")
    assert findings and findings[0].severity == "medium"


# --- 5. confusable punctuation and digits ---------------------------------------


def test_greek_question_mark_in_code_is_medium_high_strict() -> None:
    findings = by_code("x = 1\u037e\n", CODE_CONFUSABLE, path="a.py")
    assert len(findings) == 1
    assert findings[0].codepoint == 0x037E
    assert findings[0].severity == "medium"
    assert "';'" in findings[0].why
    strict = by_code("x = 1\u037e\n", CODE_CONFUSABLE, path="a.py", strict=True)
    assert strict[0].severity == "high"


def test_greek_question_mark_in_latin_prose_line() -> None:
    findings = by_code("Is this the end\u037e it was\n", CODE_CONFUSABLE, path="a.md")
    assert findings and findings[0].codepoint == 0x037E


def test_greek_question_mark_in_greek_prose_is_clean() -> None:
    text = "\u03a4\u03b9 \u03ba\u03ac\u03bd\u03b5\u03b9\u03c2\u037e\n"
    assert analyze_text(text, path="a.md") == []


def test_fullwidth_punctuation_and_digits_in_code() -> None:
    findings = by_code("run\uff08\uff11\uff09\uff1b\n", CODE_CONFUSABLE, path="a.py")
    assert [f.codepoint for f in findings] == [0xFF08, 0xFF11, 0xFF09, 0xFF1B]
    assert "'('" in findings[0].why and "'1'" in findings[1].why


def test_fullwidth_punctuation_in_cjk_prose_is_clean() -> None:
    text = "\u4f7f\u7528 Python \u7f16\u5199\uff08\u793a\u4f8b\uff09\uff0c\u8c22\u8c22\uff01\n"
    assert analyze_text(text, path="a.md") == []


def test_fullwidth_punctuation_on_latin_prose_line() -> None:
    text = "Call the function now\uff01 Then stop\n"
    assert by_code(text, CODE_CONFUSABLE, path="a.md")


def test_slash_lookalikes_only_in_code() -> None:
    text = "path = usr\u2215bin\u2044ls\n"
    code_findings = by_code(text, CODE_CONFUSABLE, path="a.py")
    assert [f.codepoint for f in code_findings] == [0x2215, 0x2044]
    assert by_code("1\u20442 cup and 3\u22154\n", CODE_CONFUSABLE, path="recipe.md") == []


def test_dashes_in_prose_are_not_flagged() -> None:
    text = "range 1\u20132, a \u2014 b, non\u2010breaking, minus \u2212 sign\n"
    assert analyze_text(text, path="a.md") == []


def test_math_digits_in_ascii_token_and_code() -> None:
    findings = by_code("v\U0001d7d0 = 1\n", CODE_CONFUSABLE, path="a.py")
    assert [f.codepoint for f in findings] == [0x1D7D0]
    # In prose, a math digit inside a Latin token is reported too.
    assert by_code("version\U0001d7d1 is out\n", CODE_CONFUSABLE, path="a.md")
    # A lone math digit in prose is left alone (math notation).
    assert by_code("set \U0001d7d1\n", CODE_CONFUSABLE, path="a.md") == []
    # ... but not in a code file.
    assert by_code("x = \U0001d7d1\n", CODE_CONFUSABLE, path="a.py")


def test_russian_and_cjk_prose_stay_clean_with_new_rules() -> None:
    ru = "\u0412 \u0434\u043e\u043a\u0443\u043c\u0435\u043d\u0442\u0435 \u2014 \u043d\u0435\u0442 \u043e\u0448\u0438\u0431\u043e\u043a\u3002\n"
    assert analyze_text(ru, path="a.md") == []
    ja = analyze_text("\u65e5\u672c\u8a9e\u3000\u30c6\u30ad\u30b9\u30c8\uff01\n", path="a.md")
    # Only the ideographic space is reported, and only as info.
    assert [(f.codepoint, f.severity) for f in ja] == [(0x3000, "info")]


def test_russian_nbsp_between_words_is_info() -> None:
    text = "\u0412\u00a0\u041c\u043e\u0441\u043a\u0432\u0435 \u0436\u0438\u0432\u0443\u0442 \u043b\u044e\u0434\u0438\u00a0\u0442\u0430\u043c\n"
    findings = analyze_text(text, path="a.md")
    assert findings and all(f.severity == "info" for f in findings)


def test_micro_sign_is_not_mixed_script() -> None:
    assert analyze_text("took 10\u00b5s\n", path="a.md") == []


# --- 6. noncharacters and U+FFFD ---------------------------------------------------


@pytest.mark.parametrize("cp", [0xFDD0, 0xFDEF, 0xFFFE, 0xFFFF, 0x1FFFE, 0x10FFFF])
def test_noncharacters_are_flagged(cp: int) -> None:
    findings = by_code(f"a{chr(cp)}b\n", CODE_NONCHARACTER, path="a.md")
    assert len(findings) == 1
    assert findings[0].codepoint == cp
    assert findings[0].severity == "medium"
    assert by_code(f"a{chr(cp)}b\n", CODE_NONCHARACTER, path="a.py")[0].severity == "high"


def test_fdcf_and_fdf0_are_not_noncharacters() -> None:
    assert by_code("a\ufdcfb \ufdf0\n", CODE_NONCHARACTER, path="a.md") == []


def test_replacement_character_severity() -> None:
    text = "bad \ufffd text\n"
    assert by_code(text, CODE_REPLACEMENT, path="a.md")[0].severity == "info"
    assert by_code(text, CODE_REPLACEMENT, path="a.py")[0].severity == "medium"
    assert by_code(text, CODE_REPLACEMENT, path="a.md", strict=True)[0].severity == "medium"


def test_lone_surrogate_is_control() -> None:
    findings = by_code("a\ud800b\n", CODE_CONTROL)
    assert findings and findings[0].severity == "medium"


# --- 7. file types ---------------------------------------------------------------------


@pytest.mark.parametrize(
    "name",
    [
        "pkg.changes",
        "app.desktop",
        "foo.spec.in",
        "unit.service.in",
        "tool.mc",
        "org.example.policy",
        "usr.bin.tool.apparmor",
        "chrony.conf",
        "a.yaml",
        "a.toml",
        "a.xml",
    ],
)
def test_new_extensions_are_scanned_and_treated_as_code(tmp_path: Path, name: str) -> None:
    (tmp_path / name).write_text("Name=ex\u200bample\nfoo=\u00adbar\n", encoding="utf-8")
    result = scan_paths([tmp_path], ScanConfig(), cwd=tmp_path)
    assert result.files_scanned == 1
    by_cp = {f.codepoint: f for f in result.findings}
    assert by_cp[0x200B].severity == "high"
    assert by_cp[0x00AD].severity == "medium"  # soft hyphen in code is medium, not info


def test_in_suffix_on_prose_stays_prose() -> None:
    findings = analyze_text("a\u00adb c\n", path="README.md.in")
    assert findings[0].severity == "info"


def test_extensionless_shebang_scripts_are_scanned(tmp_path: Path) -> None:
    script = tmp_path / "run-it"
    script.write_text("#!/bin/sh\necho hi\u200b\n", encoding="utf-8")
    other = tmp_path / "notes-without-extension"
    other.write_text("plain\u200btext\n", encoding="utf-8")
    result = scan_paths([tmp_path], ScanConfig(), cwd=tmp_path)
    assert result.files_scanned == 1
    assert {f.path for f in result.findings} == {"run-it"}
    assert result.findings[0].severity == "high"


def test_explicit_extensionless_file_is_always_scanned(tmp_path: Path) -> None:
    other = tmp_path / "notes-without-extension"
    other.write_text("plain\u200btext\n", encoding="utf-8")
    result = scan_paths([other], ScanConfig(), cwd=tmp_path)
    assert result.files_scanned == 1 and result.findings


def test_collect_files_includes_shebang_script(tmp_path: Path) -> None:
    script = tmp_path / "tool"
    script.write_text("#!/usr/bin/env python3\n", encoding="utf-8")
    assert script in collect_files([tmp_path], skip_vcs=True, all_text=False)


# --- 8. config walk-up ---------------------------------------------------------------------


def test_config_found_in_parent(tmp_path: Path) -> None:
    (tmp_path / "hidden-char-scan.toml").write_text('fail_on = "high"\n', encoding="utf-8")
    deep = tmp_path / "a" / "b"
    deep.mkdir(parents=True)
    assert find_default_config(deep) == (tmp_path / "hidden-char-scan.toml").resolve()


def test_config_dotfile_name_and_nearest_wins(tmp_path: Path) -> None:
    (tmp_path / "hidden-char-scan.toml").write_text('fail_on = "high"\n', encoding="utf-8")
    child = tmp_path / "pkg"
    child.mkdir()
    (child / ".hidden-char-scan.toml").write_text('fail_on = "info"\n', encoding="utf-8")
    assert find_default_config(child) == (child / ".hidden-char-scan.toml").resolve()


def test_config_search_stops_at_git_root(tmp_path: Path) -> None:
    (tmp_path / "hidden-char-scan.toml").write_text('fail_on = "high"\n', encoding="utf-8")
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)  # marker inside a temp dir only
    sub = repo / "src"
    sub.mkdir()
    assert find_default_config(sub) is None


def test_config_in_git_root_is_used(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    cfg = repo / "hidden-char-scan.toml"
    cfg.write_text('fail_on = "high"\n', encoding="utf-8")
    sub = repo / "src" / "deep"
    sub.mkdir(parents=True)
    assert find_default_config(sub) == cfg.resolve()


def test_config_not_found_returns_none(tmp_path: Path) -> None:
    sub = tmp_path / "x"
    (tmp_path / ".git").mkdir()
    sub.mkdir()
    assert find_default_config(sub) is None


def test_cli_uses_parent_config_and_flag_overrides(tmp_path: Path, monkeypatch) -> None:
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    (repo / "hidden-char-scan.toml").write_text('allow_codepoints = ["U+200B"]\n', encoding="utf-8")
    sub = repo / "docs"
    sub.mkdir()
    (sub / "a.md").write_text("hid\u200bden\n", encoding="utf-8")
    monkeypatch.chdir(sub)
    assert main(["a.md"]) == 0  # allow-list came from the parent config
    other = repo / "other.toml"
    other.write_text("fail_on = \"medium\"\n", encoding="utf-8")
    assert main(["--config", str(other), "a.md"]) == 1  # --config wins


# --- 9. max file size ------------------------------------------------------------------------


def test_default_max_bytes_is_32_mib() -> None:
    assert ScanConfig().max_bytes == DEFAULT_MAX_BYTES == 32 * 1024 * 1024


def test_oversize_file_in_directory_is_skipped_with_reason(tmp_path: Path) -> None:
    (tmp_path / "big.md").write_text("hid\u200bden " + "x" * 200 + "\n", encoding="utf-8")
    (tmp_path / "small.md").write_text("ok\u200b\n", encoding="utf-8")
    result = scan_paths([tmp_path], ScanConfig(max_bytes=100), cwd=tmp_path)
    assert result.files_scanned == 1
    assert {f.path for f in result.findings} == {"small.md"}
    skipped = {s.path: s.reason for s in result.skipped}
    assert "larger than 100 bytes" in skipped["big.md"]
    assert not result.errors
    report = format_text(result, fail_on="medium")
    assert "skipped big.md: larger than 100 bytes" in report


def test_oversize_explicit_file_is_an_error(tmp_path: Path, capsys) -> None:
    big = tmp_path / "big.md"
    big.write_text("x" * 500, encoding="utf-8")
    assert main(["--max-bytes", "100", str(big)]) == 2
    out = capsys.readouterr().out
    assert "named explicitly" in out and "Result: ERROR" in out


def test_exactly_max_bytes_is_scanned(tmp_path: Path) -> None:
    path = tmp_path / "edge.md"
    path.write_text("a" * 100, encoding="utf-8")
    assert scan_paths([path], ScanConfig(max_bytes=100), cwd=tmp_path).files_scanned == 1
    assert scan_paths([path], ScanConfig(max_bytes=99), cwd=tmp_path).errors


def test_max_bytes_zero_means_unlimited(tmp_path: Path) -> None:
    path = tmp_path / "big.md"
    path.write_text("x" * 5000, encoding="utf-8")
    assert scan_paths([path], ScanConfig(max_bytes=0), cwd=tmp_path).files_scanned == 1


def test_max_bytes_from_config_and_cli(tmp_path: Path) -> None:
    cfg = tmp_path / "c.toml"
    cfg.write_text("max_bytes = 10\n", encoding="utf-8")
    assert load_toml_file(cfg).max_bytes == 10
    path = tmp_path / "f.md"
    path.write_text("x" * 50, encoding="utf-8")
    assert main(["--config", str(cfg), str(path)]) == 2
    assert main(["--config", str(cfg), "--max-bytes", "0", str(path)]) == 0


def test_bad_max_bytes_config_is_rejected(tmp_path: Path) -> None:
    cfg = tmp_path / "c.toml"
    cfg.write_text('max_bytes = "big"\n', encoding="utf-8")
    with pytest.raises(ConfigError):
        load_toml_file(cfg)
    assert main(["--config", str(cfg), str(tmp_path)]) == 2


def test_quiet_mode_still_prints_errors(tmp_path: Path, capsys) -> None:
    assert main(["-q", str(tmp_path / "missing.md")]) == 2
    assert "does not exist" in capsys.readouterr().out
    clean = tmp_path / "ok.md"
    clean.write_text("fine\n", encoding="utf-8")
    assert main(["-q", str(clean)]) == 0
    assert capsys.readouterr().out == ""
