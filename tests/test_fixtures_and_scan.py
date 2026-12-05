from __future__ import annotations

import json
from pathlib import Path

from hidden_char_scan.config import ScanConfig, parse_codepoint
from hidden_char_scan.detect import (
    CODE_BIDI,
    CODE_BOM,
    CODE_CONFUSABLE,
    CODE_DEPRECATED,
    CODE_INVISIBLE,
    CODE_TAG,
    CODE_VARIATION_SELECTOR,
)
from hidden_char_scan.scan import collect_files, read_text_file, scan_paths


def test_clean_fixtures_have_no_findings(fixtures_dir: Path) -> None:
    config = ScanConfig()
    result = scan_paths(
        [
            fixtures_dir / "clean.md",
            fixtures_dir / "example.service",
            fixtures_dir / "example.spec",
            fixtures_dir / "mcp-tool.json",
            fixtures_dir / "russian_prose.txt",
        ],
        config,
        cwd=fixtures_dir,
    )
    assert result.files_scanned == 5
    assert result.findings == []


def test_hidden_zwsp_fixture_contains_and_detects(fixtures_dir: Path) -> None:
    path = fixtures_dir / "hidden_zwsp.md"
    raw = path.read_text(encoding="utf-8")
    assert "\u200b" in raw
    result = scan_paths([path], ScanConfig(), cwd=fixtures_dir)
    assert any(f.code == CODE_INVISIBLE and f.codepoint == 0x200B for f in result.findings)
    finding = next(f for f in result.findings if f.codepoint == 0x200B)
    assert finding.line == 3
    assert finding.path == "hidden_zwsp.md"


def test_bidi_fixture_contains_rlo(fixtures_dir: Path) -> None:
    path = fixtures_dir / "bidi_rlo.py"
    raw = path.read_text(encoding="utf-8")
    assert "\u202e" in raw
    result = scan_paths([path], ScanConfig(), cwd=fixtures_dir)
    findings = [f for f in result.findings if f.code == CODE_BIDI]
    assert len(findings) == 1
    assert findings[0].codepoint == 0x202E
    assert findings[0].severity == "high"
    assert findings[0].path == "bidi_rlo.py"


def test_confusable_fixture_contains_cyrillic_a(fixtures_dir: Path) -> None:
    path = fixtures_dir / "confusable_ident.py"
    raw = path.read_text(encoding="utf-8")
    assert "\u0430" in raw
    result = scan_paths([path], ScanConfig(), cwd=fixtures_dir)
    findings = [f for f in result.findings if f.code == CODE_CONFUSABLE]
    assert findings
    assert all(f.codepoint == 0x0430 for f in findings)
    assert {f.line for f in findings} == {2, 3}


def test_mcp_and_packaging_dirty_fixtures(fixtures_dir: Path) -> None:
    result = scan_paths(
        [
            fixtures_dir / "mcp-tool-dirty.json",
            fixtures_dir / "dirty.spec",
            fixtures_dir / "dirty.service",
        ],
        ScanConfig(),
        cwd=fixtures_dir,
    )
    assert result.files_scanned == 3
    by_path = {f.path: f for f in result.findings if f.codepoint == 0x200B}
    assert set(by_path) == {
        "mcp-tool-dirty.json",
        "dirty.spec",
        "dirty.service",
    }


def test_tags_and_vs_fixture(fixtures_dir: Path) -> None:
    path = fixtures_dir / "tags_and_vs.txt"
    raw = path.read_text(encoding="utf-8")
    assert "\U000e0020" in raw
    assert "\ufe0e" in raw
    result = scan_paths([path], ScanConfig(), cwd=fixtures_dir)
    codes = {f.code for f in result.findings}
    assert CODE_TAG in codes
    assert CODE_VARIATION_SELECTOR in codes


def test_deprecated_fixture(fixtures_dir: Path) -> None:
    result = scan_paths([fixtures_dir / "deprecated_control.txt"], ScanConfig(), cwd=fixtures_dir)
    assert any(f.code == CODE_DEPRECATED and f.codepoint == 0x206A for f in result.findings)


def test_emoji_zwj_fixture_is_info_only(fixtures_dir: Path) -> None:
    result = scan_paths([fixtures_dir / "emoji_zwj.md"], ScanConfig(), cwd=fixtures_dir)
    assert result.findings
    assert all(f.severity == "info" for f in result.findings)
    assert any(f.codepoint == 0x200D for f in result.findings)


def test_leading_versus_embedded_bom(fixtures_dir: Path) -> None:
    leading = scan_paths([fixtures_dir / "leading_bom.txt"], ScanConfig(), cwd=fixtures_dir)
    embedded = scan_paths([fixtures_dir / "embedded_bom.txt"], ScanConfig(), cwd=fixtures_dir)
    assert leading.findings[0].code == CODE_BOM
    assert leading.findings[0].severity == "info"
    assert embedded.findings[0].code == CODE_BOM
    assert embedded.findings[0].severity == "high"


def test_binary_is_skipped(fixtures_dir: Path) -> None:
    read = read_text_file(fixtures_dir / "binary.dat")
    assert read.text is None
    assert read.skip_reason is not None
    assert "NUL" in read.skip_reason
    # Since 0.1.1 a binary file named explicitly is an error, not a quiet skip.
    result = scan_paths([fixtures_dir / "binary.dat"], ScanConfig(), cwd=fixtures_dir)
    assert result.files_skipped == 0
    assert len(result.errors) == 1
    assert result.errors[0].path.endswith("binary.dat")


def test_skip_vcs_directory(tmp_path: Path) -> None:
    git_dir = tmp_path / ".git"
    git_dir.mkdir()
    dirty = git_dir / "planted.md"
    dirty.write_text("hidden\u200btext\n", encoding="utf-8")
    visible = tmp_path / "ok.md"
    visible.write_text("plain text\n", encoding="utf-8")
    result = scan_paths([tmp_path], ScanConfig(skip_vcs=True), cwd=tmp_path)
    paths = {f.path for f in result.findings}
    assert "ok.md" not in paths
    assert not any(".git" in (f.path or "") for f in result.findings)
    scanned_names = collect_files([tmp_path], skip_vcs=True, all_text=False)
    assert visible in scanned_names
    assert dirty not in scanned_names


def test_allow_path_skips_file(fixtures_dir: Path) -> None:
    config = ScanConfig(allow_paths=["hidden_zwsp.md"])
    result = scan_paths([fixtures_dir / "hidden_zwsp.md"], config, cwd=fixtures_dir)
    assert result.files_scanned == 0
    assert result.skipped[0].reason == "allowed path"


def test_allow_codepoint(fixtures_dir: Path) -> None:
    config = ScanConfig(allow_codepoints={0x200B})
    result = scan_paths([fixtures_dir / "hidden_zwsp.md"], config, cwd=fixtures_dir)
    assert result.files_scanned == 1
    assert result.findings == []


def test_directory_scan_skips_binary_and_finds_planted(fixtures_dir: Path) -> None:
    result = scan_paths(
        [fixtures_dir], ScanConfig(all_text=True), cwd=fixtures_dir
    )
    assert result.files_scanned >= 8
    assert any(s.path == "binary.dat" or s.path.endswith("binary.dat") for s in result.skipped)
    codes = {(f.path, f.code, f.codepoint) for f in result.findings}
    assert ("bidi_rlo.py", CODE_BIDI, 0x202E) in codes
    assert ("confusable_ident.py", CODE_CONFUSABLE, 0x0430) in codes


def test_parse_codepoint_forms() -> None:
    assert parse_codepoint("U+200B") == 0x200B
    assert parse_codepoint("u+00a0") == 0x00A0
    assert parse_codepoint("0x202E") == 0x202E
    assert parse_codepoint("200B") == 0x200B
    assert parse_codepoint("160") == 160


def test_invalid_utf8_is_scanned_not_skipped(tmp_path: Path) -> None:
    path = tmp_path / "bad.txt"
    path.write_bytes(b"hello \xff world")
    read = read_text_file(path)
    assert read.skip_reason is None
    assert read.text is not None
    result = scan_paths([path], ScanConfig(), cwd=tmp_path)
    assert result.files_scanned == 1
    assert result.files_skipped == 0
    assert [(f.code, f.codepoint, f.severity) for f in result.findings] == [
        ("ENCODING", 0xFF, "medium")
    ]
    finding = result.findings[0]
    assert finding.label() == "0xFF"
    assert (finding.line, finding.column) == (1, 7)
    assert "0xFF" in finding.name


def test_mixed_invalid_byte_and_zwsp_fixture(fixtures_dir: Path) -> None:
    path = fixtures_dir / "mixed_invalid_utf8.txt"
    raw = path.read_bytes()
    assert b"\xff" in raw and b"\xe2\x80\x8b" in raw
    result = scan_paths([path], ScanConfig(), cwd=fixtures_dir)
    found = {(f.code, f.codepoint) for f in result.findings}
    assert ("ENCODING", 0xFF) in found
    assert (CODE_INVISIBLE, 0x200B) in found
    zwsp = next(f for f in result.findings if f.codepoint == 0x200B)
    # The valid text after the bad byte is still located correctly.
    assert (zwsp.line, zwsp.column) == (1, 26)


def test_each_invalid_byte_is_reported(tmp_path: Path) -> None:
    path = tmp_path / "bad.md"
    path.write_bytes(b"a\xc3(b\xe2\x80c\n")
    result = scan_paths([path], ScanConfig(), cwd=tmp_path)
    bytes_found = [f.codepoint for f in result.findings if f.code == "ENCODING"]
    assert bytes_found == [0xC3, 0xE2, 0x80]


def test_encoding_cannot_be_allowlisted_by_codepoint(tmp_path: Path) -> None:
    path = tmp_path / "bad.txt"
    path.write_bytes(b"x \xff y")
    config = ScanConfig(allow_codepoints={0xFF, 0xDCFF})
    result = scan_paths([path], config, cwd=tmp_path)
    assert [f.code for f in result.findings] == ["ENCODING"]


def test_utf16_with_bom_is_decoded(tmp_path: Path) -> None:
    path = tmp_path / "wide.txt"
    path.write_bytes("hi\u200bthere\n".encode("utf-16"))
    result = scan_paths([path], ScanConfig(), cwd=tmp_path)
    assert result.files_scanned == 1
    assert [f.codepoint for f in result.findings] == [0x200B]


def test_broken_utf16_is_an_error(tmp_path: Path) -> None:
    path = tmp_path / "broken.txt"
    path.write_bytes(b"\xff\xfe\x00\xd8")  # lone high surrogate
    result = scan_paths([path], ScanConfig(), cwd=tmp_path)
    assert result.files_scanned == 0
    assert result.errors and "UTF-16" in result.errors[0].reason
