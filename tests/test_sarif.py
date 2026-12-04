"""SARIF 2.1.0 output."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from hidden_char_scan.catalog import DETECTOR_CODES
from hidden_char_scan.cli import main


def _run(args: list[str], capsys) -> tuple[int, dict]:
    code = main(args)
    return code, json.loads(capsys.readouterr().out)


def test_sarif_structure(fixtures_dir: Path, capsys) -> None:
    code, doc = _run(["--sarif", str(fixtures_dir / "bidi_rlo.py")], capsys)
    assert code == 1
    assert doc["version"] == "2.1.0"
    assert doc["$schema"].endswith("sarif-schema-2.1.0.json")
    run = doc["runs"][0]
    assert run["tool"]["driver"]["name"] == "hidden-char-scan"
    rule_ids = [r["id"] for r in run["tool"]["driver"]["rules"]]
    assert rule_ids == list(DETECTOR_CODES)
    assert run["results"]
    for result in run["results"]:
        assert result["ruleId"] in rule_ids
        assert run["tool"]["driver"]["rules"][result["ruleIndex"]]["id"] == result["ruleId"]
        assert result["level"] in {"error", "warning", "note"}
        loc = result["locations"][0]["physicalLocation"]
        assert loc["region"]["startLine"] >= 1 and loc["region"]["startColumn"] >= 1
        assert loc["artifactLocation"]["uri"].endswith("bidi_rlo.py")
        assert "hiddenCharScan/v1" in result["partialFingerprints"]


def test_sarif_levels_follow_severity(tmp_path: Path, capsys) -> None:
    path = tmp_path / "x.md"
    path.write_text("a\u200bb \u00a0 \n\ufeffz\n", encoding="utf-8")
    _, doc = _run(["--sarif", str(path)], capsys)
    levels = {r["properties"]["severity"]: r["level"] for r in doc["runs"][0]["results"]}
    assert levels["high"] == "error"
    assert levels.get("medium", "warning") == "warning"
    assert levels.get("info", "note") == "note"


def test_sarif_has_no_raw_hidden_characters(tmp_path: Path, capsys) -> None:
    path = tmp_path / "x.py"
    path.write_text("name = 'a\u202eb\u200bc\u0430'  # \u2066\n", encoding="utf-8")
    main(["--sarif", str(path)])
    out = capsys.readouterr().out
    assert all(ord(ch) < 0x80 for ch in out)
    doc = json.loads(out)
    messages = [r["message"]["text"] for r in doc["runs"][0]["results"]]
    assert any("U+202E" in m for m in messages)
    assert all(all(ord(ch) < 0x80 for ch in m) for m in messages)


def test_sarif_clean_has_no_results_and_exit_zero(fixtures_dir: Path, capsys) -> None:
    code, doc = _run(["--sarif", str(fixtures_dir / "clean.md")], capsys)
    assert code == 0
    assert doc["runs"][0]["results"] == []
    assert doc["runs"][0]["invocations"][0]["executionSuccessful"] is True


def test_sarif_errors_become_notifications_and_exit_two(tmp_path: Path, capsys) -> None:
    code, doc = _run(["--sarif", str(tmp_path / "missing.md")], capsys)
    assert code == 2
    inv = doc["runs"][0]["invocations"][0]
    assert inv["executionSuccessful"] is False
    assert inv["toolExecutionNotifications"][0]["level"] == "error"


def test_sarif_encoding_finding_uses_byte_label(tmp_path: Path, capsys) -> None:
    path = tmp_path / "b.txt"
    path.write_bytes(b"a\xffb\n")
    _, doc = _run(["--sarif", str(path)], capsys)
    result = doc["runs"][0]["results"][0]
    assert result["ruleId"] == "ENCODING"
    assert result["properties"]["codepoint"] == "0xFF"
    assert result["partialFingerprints"]["hiddenCharScan/v1"].endswith(":ENCODING:0xFF")


def test_sarif_to_file_with_output(tmp_path: Path, capsys, fixtures_dir: Path) -> None:
    out = tmp_path / "r.sarif"
    code = main(["--sarif", "-o", str(out), str(fixtures_dir / "bidi_rlo.py")])
    assert code == 1
    assert capsys.readouterr().out == ""
    assert json.loads(out.read_text())["version"] == "2.1.0"


def test_sarif_and_json_conflict(capsys) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--sarif", "--json", "."])
    assert exc.value.code == 2


def test_output_to_unwritable_path_is_exit_two(tmp_path: Path, capsys) -> None:
    code = main(["--json", "-o", str(tmp_path / "no" / "such" / "dir.json"), str(tmp_path)])
    assert code == 2
    assert "cannot write" in capsys.readouterr().err
