"""Sanitized context snippets in text, JSON, and SARIF."""

from __future__ import annotations

import json
from pathlib import Path

from hidden_char_scan.cli import main
from hidden_char_scan.detect import analyze_text, attach_context


def _ascii_only(text: str) -> bool:
    return all(0x20 <= ord(ch) < 0x7F or ch in "\n\r\t" for ch in text)


def test_attach_context_marks_hidden_characters() -> None:
    text = "first\nsay hel\u200blo there\n"
    found = attach_context(analyze_text(text, path="a.md"), text)
    assert found[0].context == "say hel<U+200B>lo there"
    assert "\u200b" not in found[0].context


def test_context_marks_invalid_byte_as_0xnn(tmp_path: Path, capsys) -> None:
    path = tmp_path / "bad.txt"
    path.write_bytes(b"ab\xffcd\n")
    main(["--json", str(path)])
    payload = json.loads(capsys.readouterr().out)
    contexts = [f["context"] for f in payload["findings"]]
    assert contexts == ["ab<0xFF>cd"]


def test_context_window_is_bounded_with_ellipses() -> None:
    text = "x" * 300 + "\u200b" + "y" * 300 + "\n"
    found = attach_context(analyze_text(text), text)
    snippet = found[0].context
    assert snippet.startswith("...") and snippet.endswith("...")
    assert "<U+200B>" in snippet
    assert len(snippet) < 150


def test_context_is_the_right_line_with_crlf_and_last_line() -> None:
    text = "one\r\ntwo\u200b\r\nthree\u200c"
    found = attach_context(analyze_text(text), text)
    assert [f.context for f in found] == ["two<U+200B>", "three<U+200C>"]


def test_context_in_text_json_and_sarif_is_ascii(tmp_path: Path, capsys) -> None:
    path = tmp_path / "doc.md"
    path.write_text("A \u202e reversed \u0430pple\n", encoding="utf-8")
    for flags in ([], ["--json"], ["--sarif"]):
        main([*flags, str(path)])
        out = capsys.readouterr().out
        assert _ascii_only(out)
        assert "<U+202E>" in out
    main(["--json", str(path)])
    payload = json.loads(capsys.readouterr().out)
    assert all("context" in f for f in payload["findings"])
    main(["--sarif", str(path)])
    sarif = json.loads(capsys.readouterr().out)
    snippets = [
        r["locations"][0]["physicalLocation"]["region"]["snippet"]["text"]
        for r in sarif["runs"][0]["results"]
    ]
    assert snippets and all(_ascii_only(s) for s in snippets)


def test_no_context_flag_removes_snippets(tmp_path: Path, capsys) -> None:
    path = tmp_path / "doc.md"
    path.write_text("a\u200bb\n", encoding="utf-8")
    main(["--json", "--no-context", str(path)])
    payload = json.loads(capsys.readouterr().out)
    assert "context" not in payload["findings"][0]
    main(["--no-context", str(path)])
    assert "  | " not in capsys.readouterr().out


def test_existing_json_fields_are_unchanged(tmp_path: Path, capsys) -> None:
    path = tmp_path / "doc.md"
    path.write_text("a\u200bb\n", encoding="utf-8")
    main(["--json", str(path)])
    payload = json.loads(capsys.readouterr().out)
    for key in ("ok", "fail_on", "files_scanned", "files_skipped", "findings", "skipped", "errors"):
        assert key in payload
    for key in ("line", "column", "code", "severity", "codepoint", "name", "why", "path"):
        assert key in payload["findings"][0]
    assert payload["result"] == "fail" and payload["exit_code"] == 1
    assert "baseline_suppressed" not in payload


def test_non_ascii_file_name_is_marked_in_json(tmp_path: Path, capsys) -> None:
    path = tmp_path / "r\u0435port.md"  # Cyrillic e
    path.write_text("a\u200bb\n", encoding="utf-8")
    main(["--json", str(path)])
    out = capsys.readouterr().out
    payload = json.loads(out)
    assert payload["findings"][0]["path"].endswith("r<U+0435>port.md")
