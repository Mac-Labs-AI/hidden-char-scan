from __future__ import annotations

import json
from pathlib import Path

from hidden_char_scan.cli import main
from hidden_char_scan.report import should_fail
from hidden_char_scan.detect import Finding


def test_cli_clean_fixture_exits_zero(fixtures_dir: Path, capsys) -> None:
    code = main([str(fixtures_dir / "clean.md")])
    captured = capsys.readouterr()
    assert code == 0
    assert "Result: OK" in captured.out
    assert "0 findings" in captured.out


def test_cli_finds_rlo_and_fails(fixtures_dir: Path, capsys) -> None:
    code = main([str(fixtures_dir / "bidi_rlo.py")])
    captured = capsys.readouterr()
    assert code == 1
    assert "BIDI" in captured.out
    assert "U+202E" in captured.out
    assert "RIGHT-TO-LEFT OVERRIDE" in captured.out
    assert "\u202e" not in captured.out  # do not emit the raw control
    assert "Result: FAIL" in captured.out


def test_cli_json_on_confusable(fixtures_dir: Path, capsys) -> None:
    code = main(["--json", str(fixtures_dir / "confusable_ident.py")])
    captured = capsys.readouterr()
    assert code == 1
    payload = json.loads(captured.out)
    assert payload["ok"] is False
    assert payload["files_scanned"] == 1
    points = {item["codepoint"] for item in payload["findings"]}
    assert "U+0430" in points
    assert all(item["code"] == "CONFUSABLE" for item in payload["findings"])
    assert "line" in payload["findings"][0]
    assert "column" in payload["findings"][0]
    assert "why" in payload["findings"][0]


def test_cli_fail_on_high_ignores_medium_nbsp(tmp_path: Path, capsys) -> None:
    path = tmp_path / "spaces.md"
    # NBSP adjacent to letters is medium, not high.
    path.write_text("Hello\u00a0world\n", encoding="utf-8")
    code = main(["--fail-on", "high", str(path)])
    assert code == 0
    code = main(["--fail-on", "medium", str(path)])
    assert code == 1


def test_cli_emoji_zwj_passes_default_fail_on(fixtures_dir: Path) -> None:
    assert main([str(fixtures_dir / "emoji_zwj.md")]) == 0
    assert main(["--strict", str(fixtures_dir / "emoji_zwj.md")]) == 1


def test_cli_allow_codepoint(fixtures_dir: Path) -> None:
    assert main(["--allow", "U+200B", str(fixtures_dir / "hidden_zwsp.md")]) == 0


def test_cli_allow_path(fixtures_dir: Path) -> None:
    assert main(["--allow-path", "hidden_zwsp.md", str(fixtures_dir / "hidden_zwsp.md")]) == 0


def test_cli_missing_path_exits_two(tmp_path: Path, capsys) -> None:
    missing = tmp_path / "no-such-file.md"
    code = main([str(missing)])
    captured = capsys.readouterr()
    assert code == 2
    assert "does not exist" in captured.out


def test_cli_config_file(tmp_path: Path, fixtures_dir: Path) -> None:
    config = tmp_path / "hidden-char-scan.toml"
    config.write_text('fail_on = "never"\nallow_codepoints = ["U+200B"]\n', encoding="utf-8")
    assert main(["--config", str(config), str(fixtures_dir / "hidden_zwsp.md")]) == 0


def test_cli_list_codes(capsys) -> None:
    assert main(["--list-codes"]) == 0
    out = capsys.readouterr().out
    assert "BIDI" in out
    assert "CONFUSABLE" in out
    assert "MIXED_SCRIPT" in out


def test_cli_directory_scan_json(fixtures_dir: Path, capsys) -> None:
    code = main(["--json", "--all-text", str(fixtures_dir)])
    payload = json.loads(capsys.readouterr().out)
    assert code == 1
    assert payload["files_scanned"] >= 8
    paths = {item["path"] for item in payload["findings"]}
    assert any(p.endswith("bidi_rlo.py") for p in paths)
    assert any(p.endswith("hidden_zwsp.md") for p in paths)
    assert any(p.endswith("confusable_ident.py") for p in paths)
    skipped = {item["path"] for item in payload["skipped"]}
    assert any(name.endswith("binary.dat") for name in skipped)


def test_should_fail_levels() -> None:
    high = Finding(1, 1, "BIDI", "high", 0x202E, "RLO", "why")
    info = Finding(1, 1, "INVISIBLE", "info", 0x200D, "ZWJ", "why")
    assert should_fail([high], "high")
    assert should_fail([high], "medium")
    assert not should_fail([info], "medium")
    assert should_fail([info], "info")
    assert not should_fail([high], "never")
