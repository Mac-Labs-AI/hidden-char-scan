"""Baseline files: known, accepted findings."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from hidden_char_scan.baseline import BaselineError, load_baseline
from hidden_char_scan.cli import main


@pytest.fixture
def tree(tmp_path: Path, monkeypatch) -> Path:
    monkeypatch.chdir(tmp_path)
    (tmp_path / "doc.md").write_text("one\ntwo\u200bx\nthree\n", encoding="utf-8")
    return tmp_path


def scan(args: list[str], capsys) -> tuple[int, dict]:
    code = main(["--json", *args])
    return code, json.loads(capsys.readouterr().out)


def test_write_baseline_exits_zero_and_writes_ascii_entries(tree: Path, capsys) -> None:
    code = main(["--write-baseline", "base.json", "doc.md"])
    captured = capsys.readouterr()
    assert code == 0
    assert "wrote 1 baseline entry" in captured.err
    text = (tree / "base.json").read_text()
    assert all(ord(ch) < 0x80 for ch in text)
    data = json.loads(text)
    assert data["version"] == 1 and data["tool"] == "hidden-char-scan"
    assert data["entries"] == [
        {"path": "doc.md", "line": 2, "column": 4, "detector": "INVISIBLE", "code": "U+200B"}
    ]


def test_baseline_suppresses_known_findings_and_passes(tree: Path, capsys) -> None:
    main(["--write-baseline", "base.json", "doc.md"])
    capsys.readouterr()
    code, payload = scan(["--baseline", "base.json", "doc.md"], capsys)
    assert code == 0
    assert payload["findings"] == []
    assert payload["baseline_suppressed"] == 1
    assert payload["baseline_stale"] == 0
    assert payload["ok"] is True


def test_new_finding_still_fails_with_baseline(tree: Path, capsys) -> None:
    main(["--write-baseline", "base.json", "doc.md"])
    capsys.readouterr()
    (tree / "doc.md").write_text("one\ntwo\u200bx\nthree\u202e\n", encoding="utf-8")
    code, payload = scan(["--baseline", "base.json", "doc.md"], capsys)
    assert code == 1
    assert [f["codepoint"] for f in payload["findings"]] == ["U+202E"]
    assert payload["baseline_suppressed"] == 1


def test_moved_finding_does_not_match(tree: Path, capsys) -> None:
    main(["--write-baseline", "base.json", "doc.md"])
    capsys.readouterr()
    (tree / "doc.md").write_text("zero\none\ntwo\u200bx\n", encoding="utf-8")  # line shifted
    code, payload = scan(["--baseline", "base.json", "doc.md"], capsys)
    assert code == 1
    assert payload["baseline_suppressed"] == 0
    assert payload["baseline_stale"] == 1


def test_different_code_point_at_same_place_does_not_match(tree: Path, capsys) -> None:
    main(["--write-baseline", "base.json", "doc.md"])
    capsys.readouterr()
    (tree / "doc.md").write_text("one\ntwo\u200cx\nthree\n", encoding="utf-8")  # ZWNJ, not ZWSP
    code, payload = scan(["--baseline", "base.json", "doc.md"], capsys)
    assert code == 1
    assert payload["findings"][0]["codepoint"] == "U+200C"


def test_text_report_mentions_baseline(tree: Path, capsys) -> None:
    main(["--write-baseline", "base.json", "doc.md"])
    capsys.readouterr()
    code = main(["--baseline", "base.json", "doc.md"])
    out = capsys.readouterr().out
    assert code == 0
    assert "Baseline: 1 known finding suppressed (0 stale entries no longer match)." in out


def test_encoding_findings_are_fingerprinted_by_byte(tmp_path: Path, monkeypatch, capsys) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / "b.txt").write_bytes(b"ab\xffcd\n")
    main(["--write-baseline", "base.json", "b.txt"])
    capsys.readouterr()
    data = json.loads((tmp_path / "base.json").read_text())
    assert data["entries"] == [
        {"path": "b.txt", "line": 1, "column": 3, "detector": "ENCODING", "code": "0xFF"}
    ]
    assert main(["--baseline", "base.json", "b.txt"]) == 0
    capsys.readouterr()
    # A different invalid byte in the same place is a different finding.
    (tmp_path / "b.txt").write_bytes(b"ab\xfecd\n")
    code, payload = scan(["--baseline", "base.json", "b.txt"], capsys)
    assert code == 1
    assert payload["findings"][0]["codepoint"] == "0xFE"


def test_non_ascii_path_is_written_with_markers(tmp_path: Path, monkeypatch, capsys) -> None:
    monkeypatch.chdir(tmp_path)
    name = "r\u0435port.md"
    (tmp_path / name).write_text("a\u200bb\n", encoding="utf-8")
    main(["--write-baseline", "base.json", name])
    capsys.readouterr()
    text = (tmp_path / "base.json").read_text()
    assert "r<U+0435>port.md" in text
    assert all(ord(ch) < 0x80 for ch in text)
    assert main(["--baseline", "base.json", name]) == 0


def test_allow_semantics_are_unchanged_by_baseline(tree: Path, capsys) -> None:
    # --allow still drops a code point before the baseline is consulted...
    code, payload = scan(["--allow", "U+200B", "doc.md"], capsys)
    assert code == 0 and payload["findings"] == []
    main(["--write-baseline", "base.json", "--allow", "U+200B", "doc.md"])
    capsys.readouterr()
    assert json.loads((tree / "base.json").read_text())["entries"] == []
    # ...and an ENCODING finding still cannot be allowed by code point.
    (tree / "b.txt").write_bytes(b"a\xffb\n")
    code, payload = scan(["--allow", "U+00FF", "--allow", "0xFF", "b.txt"], capsys)
    assert code == 1


def test_baseline_does_not_hide_errors(tree: Path, capsys) -> None:
    main(["--write-baseline", "base.json", "doc.md"])
    capsys.readouterr()
    code, payload = scan(["--baseline", "base.json", "doc.md", "missing.md"], capsys)
    assert code == 2


def test_write_baseline_refuses_on_errors(tree: Path, capsys) -> None:
    code = main(["--write-baseline", "base.json", "doc.md", "missing.md"])
    captured = capsys.readouterr()
    assert code == 2
    assert not (tree / "base.json").exists()
    assert "not writing the baseline" in captured.err


def test_missing_or_invalid_baseline_is_exit_two(tree: Path, capsys) -> None:
    assert main(["--baseline", "nope.json", "doc.md"]) == 2
    assert "cannot read baseline" in capsys.readouterr().err
    (tree / "bad.json").write_text("{not json", encoding="utf-8")
    assert main(["--baseline", "bad.json", "doc.md"]) == 2
    (tree / "other.json").write_text('{"hello": 1}', encoding="utf-8")
    assert main(["--baseline", "other.json", "doc.md"]) == 2
    assert "not a version 1 hidden-char-scan baseline" in capsys.readouterr().err


def test_baseline_entry_validation(tmp_path: Path) -> None:
    path = tmp_path / "b.json"
    path.write_text(
        json.dumps({"tool": "hidden-char-scan", "version": 1, "entries": [{"path": "x"}]})
    )
    with pytest.raises(BaselineError):
        load_baseline(path)


def test_baseline_flags_conflict(tree: Path, capsys) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--baseline", "a.json", "--write-baseline", "b.json", "doc.md"])
    assert exc.value.code == 2


def test_baseline_with_sarif_omits_suppressed(tree: Path, capsys) -> None:
    main(["--write-baseline", "base.json", "doc.md"])
    capsys.readouterr()
    code = main(["--sarif", "--baseline", "base.json", "doc.md"])
    doc = json.loads(capsys.readouterr().out)
    assert code == 0
    assert doc["runs"][0]["results"] == []
    assert doc["runs"][0]["properties"]["baselineSuppressed"] == 1


def test_fingerprint_matches_sarif_partial_fingerprint(tree: Path, capsys) -> None:
    main(["--sarif", "doc.md"])
    doc = json.loads(capsys.readouterr().out)
    fp = doc["runs"][0]["results"][0]["partialFingerprints"]["hiddenCharScan/v1"]
    assert fp == "doc.md:2:4:INVISIBLE:U+200B"


def test_baseline_from_config_file(tree: Path, capsys) -> None:
    main(["--write-baseline", "base.json", "doc.md"])
    capsys.readouterr()
    (tree / "hidden-char-scan.toml").write_text('baseline = "base.json"\n', encoding="utf-8")
    assert main(["doc.md"]) == 0
    capsys.readouterr()
    # --write-baseline ignores the configured baseline, so it records everything again.
    assert main(["--write-baseline", "again.json", "doc.md"]) == 0
    capsys.readouterr()
    assert json.loads((tree / "again.json").read_text())["entries"]


def test_config_baseline_must_be_a_string(tree: Path, capsys) -> None:
    (tree / "hidden-char-scan.toml").write_text("baseline = 3\n", encoding="utf-8")
    assert main(["doc.md"]) == 2
    assert "baseline must be" in capsys.readouterr().err
