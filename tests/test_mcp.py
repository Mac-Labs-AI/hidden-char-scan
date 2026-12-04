"""The stdio MCP server: in-process handlers and a real subprocess."""

from __future__ import annotations

import io
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

from hidden_char_scan import mcp

FORBIDDEN_WORDS = ("write", "fix", "generate", "insert", "create", "smuggle", "hide", "encode")


def rpc(method: str, params: dict | None = None, id: int | None = 1) -> dict:
    msg: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
    if id is not None:
        msg["id"] = id
    if params is not None:
        msg["params"] = params
    return msg


def call(name: str, arguments: dict) -> dict:
    response = mcp.handle_message(rpc("tools/call", {"name": name, "arguments": arguments}))
    assert response is not None and "result" in response, response
    return response["result"]


def report_of(result: dict) -> dict:
    payload = result["structuredContent"]
    assert json.loads(result["content"][0]["text"]) == payload
    return payload


def test_initialize_negotiates_version_and_advertises_tools() -> None:
    response = mcp.handle_message(rpc("initialize", {"protocolVersion": "2025-06-18"}))
    result = response["result"]
    assert result["protocolVersion"] == "2025-06-18"
    assert "tools" in result["capabilities"]
    assert result["serverInfo"]["name"] == "hidden-char-scan"
    # An unknown version gets the newest legacy version this server speaks.
    other = mcp.handle_message(rpc("initialize", {"protocolVersion": "1999-01-01"}))
    assert other["result"]["protocolVersion"] == mcp.LEGACY_VERSIONS[0]


def test_initialized_notification_gets_no_response() -> None:
    assert mcp.handle_message(rpc("notifications/initialized", id=None)) is None


def test_ping_and_discover() -> None:
    assert mcp.handle_message(rpc("ping"))["result"] == {}
    disc = mcp.handle_message(rpc("server/discover"))["result"]
    assert "2026-07-28" in disc["supportedVersions"]
    assert "tools" in disc["capabilities"]


def test_unsupported_per_request_version_is_rejected() -> None:
    response = mcp.handle_message(
        rpc("tools/list", {"_meta": {mcp.VERSION_META_KEY: "1900-01-01"}})
    )
    assert response["error"]["code"] == -32022
    ok = mcp.handle_message(rpc("tools/list", {"_meta": {mcp.VERSION_META_KEY: "2026-07-28"}}))
    assert "result" in ok


def test_tools_list_is_detect_only() -> None:
    tools = mcp.handle_message(rpc("tools/list"))["result"]["tools"]
    names = [t["name"] for t in tools]
    assert names == ["scan_paths", "scan_text"]
    for name in names:
        assert not any(word in name for word in FORBIDDEN_WORDS), name
    for tool in tools:
        assert tool["annotations"]["readOnlyHint"] is True
        assert tool["annotations"]["destructiveHint"] is False
        assert tool["inputSchema"]["type"] == "object"
        schema_keys = set(tool["inputSchema"]["properties"])
        assert not any(w in k for k in schema_keys for w in ("fix", "write", "replace", "output"))
        text = json.dumps(tool).lower()
        assert "how to hide" not in text and "inject" not in text


def test_scan_text_reports_sanitized_findings_only() -> None:
    secret = "alpha\u200bbeta \u202e gamma"
    result = call("scan_text", {"text": secret})
    payload = report_of(result)
    assert result["isError"] is False
    assert payload["result"] == "fail" and payload["exit_code"] == 1
    codes = {f["codepoint"] for f in payload["findings"]}
    assert {"U+200B", "U+202E"} <= codes
    assert all(f["path"] == "<text>" for f in payload["findings"])
    wire = json.dumps(result, ensure_ascii=False)
    assert all(ord(ch) < 0x80 for ch in wire)
    assert "alpha\u200bbeta" not in wire


def test_scan_text_does_not_return_the_text() -> None:
    marker = "UNIQUE_SENTINEL_TEXT_WITHOUT_ISSUES"
    payload = report_of(call("scan_text", {"text": marker}))
    assert payload["findings"] == [] and payload["result"] == "ok"
    assert marker not in json.dumps(payload)
    payload = report_of(call("scan_text", {"text": marker + "\u200b", "include_context": False}))
    assert marker not in json.dumps(payload)
    assert "context" not in payload["findings"][0]


def test_scan_text_filename_hint_is_used_not_echoed() -> None:
    result = call("scan_text", {"text": "x = 1\u200b\n", "filename": "private_name.py"})
    assert "private_name" not in json.dumps(result)


def test_scan_text_options() -> None:
    text = "a\u00a0b"
    assert report_of(call("scan_text", {"text": text, "fail_on": "high"}))["exit_code"] == 0
    assert report_of(call("scan_text", {"text": text, "allow_codepoints": ["U+00A0"]}))["findings"] == []
    strict = report_of(call("scan_text", {"text": "\ufeffx", "strict": True}))
    assert strict["fail_on"] == "info" and strict["exit_code"] == 1


def test_scan_text_lone_surrogate_is_reported() -> None:
    payload = report_of(call("scan_text", {"text": "a\ud800b"}))
    assert payload["findings"]
    assert all(ord(ch) < 0x80 for ch in json.dumps(payload, ensure_ascii=False))


def test_scan_paths_matches_cli_json(fixtures_dir: Path, capsys, monkeypatch) -> None:
    from hidden_char_scan.cli import main

    target = str(fixtures_dir / "hidden_zwsp.md")
    cli_code = main(["--json", "--no-context", target])
    expected = json.loads(capsys.readouterr().out)
    payload = report_of(call("scan_paths", {"paths": [target], "include_context": False}))
    assert cli_code == 1
    assert payload == expected


def test_scan_paths_clean_error_and_directory(fixtures_dir: Path, tmp_path: Path) -> None:
    clean = report_of(call("scan_paths", {"paths": [str(fixtures_dir / "clean.md")]}))
    assert clean["result"] == "ok" and clean["files_scanned"] == 1
    missing = report_of(call("scan_paths", {"paths": [str(tmp_path / "nope.md")]}))
    assert missing["result"] == "error" and missing["exit_code"] == 2 and missing["errors"]
    many = report_of(call("scan_paths", {"paths": [str(fixtures_dir)]}))
    assert many["files_scanned"] > 3 and many["findings"]


def test_scan_paths_does_not_modify_files(tmp_path: Path) -> None:
    path = tmp_path / "x.md"
    data = "a\u200bb\n".encode()
    path.write_bytes(data)
    call("scan_paths", {"paths": [str(path)]})
    assert path.read_bytes() == data
    assert sorted(p.name for p in tmp_path.iterdir()) == ["x.md"]


def test_invalid_arguments_are_tool_errors_not_crashes() -> None:
    for name, args in [
        ("scan_paths", {}),
        ("scan_paths", {"paths": []}),
        ("scan_paths", {"paths": "x.md"}),
        ("scan_paths", {"paths": ["x.md"], "fail_on": "bogus"}),
        ("scan_paths", {"paths": ["x.md"], "write": True}),
        ("scan_text", {}),
        ("scan_text", {"text": 5}),
        ("scan_text", {"text": "x", "allow_codepoints": ["zzzz"]}),
        ("scan_text", {"text": "x", "fix": True}),
    ]:
        result = call(name, args)
        assert result["isError"] is True, (name, args)
        assert "error" in result["structuredContent"]


def test_unknown_tool_and_method() -> None:
    bad_tool = mcp.handle_message(rpc("tools/call", {"name": "fix_files", "arguments": {}}))
    assert bad_tool["error"]["code"] == -32602
    assert "fix_files" not in json.dumps(bad_tool)
    assert mcp.handle_message(rpc("resources/list"))["error"]["code"] == -32601


def test_malformed_messages() -> None:
    assert mcp.handle_message([1])["error"]["code"] == -32600
    assert mcp.handle_message({"id": 1})["error"]["code"] == -32600
    resp = mcp.handle_message(rpc("tools/call", {"name": "scan_text", "arguments": "no"}))
    assert resp["error"]["code"] == -32602


def test_serve_loop_in_process() -> None:
    lines = [
        json.dumps(rpc("initialize", {"protocolVersion": "2025-06-18"}, id=1)),
        json.dumps(rpc("notifications/initialized", id=None)),
        json.dumps(rpc("tools/list", id=2)),
        "not json at all",
        "",
        json.dumps([rpc("ping")]),
        json.dumps(rpc("tools/call", {"name": "scan_text", "arguments": {"text": "a\u200bb"}}, id=3)),
    ]
    out = io.BytesIO()
    mcp.serve(io.BytesIO(("\n".join(lines) + "\n").encode()), out)
    responses = [json.loads(line) for line in out.getvalue().splitlines()]
    assert [r.get("id") for r in responses] == [1, 2, None, None, 3]
    assert responses[2]["error"]["code"] == -32700
    assert responses[3]["error"]["code"] == -32600
    assert responses[4]["result"]["structuredContent"]["findings"][0]["codepoint"] == "U+200B"
    assert all(b"\n" not in line for line in out.getvalue().splitlines())
    assert all(b < 0x80 for b in out.getvalue())


def test_stdio_subprocess_end_to_end(child_env) -> None:
    messages = [
        rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}}, id=1),
        rpc("notifications/initialized", id=None),
        rpc("tools/list", id=2),
        rpc("tools/call", {"name": "scan_text", "arguments": {"text": "x\u202ey"}}, id=3),
    ]
    stdin = "".join(json.dumps(m) + "\n" for m in messages).encode()
    proc = subprocess.run(
        [sys.executable, "-m", "hidden_char_scan.mcp"],
        input=stdin,
        capture_output=True,
        check=False,
        timeout=30,
        env=child_env,
    )
    assert proc.returncode == 0, proc.stderr
    responses = [json.loads(line) for line in proc.stdout.splitlines()]
    assert [r["id"] for r in responses] == [1, 2, 3]
    assert [t["name"] for t in responses[1]["result"]["tools"]] == ["scan_paths", "scan_text"]
    finding = responses[2]["result"]["structuredContent"]["findings"][0]
    assert finding["codepoint"] == "U+202E"
    assert "\u202e".encode() not in proc.stdout


def test_main_help_and_bad_args(capsys) -> None:
    assert mcp.main(["--help"]) == 0
    assert "scan_paths" in capsys.readouterr().out
    assert mcp.main(["--bogus"]) == 2


def test_scan_paths_loads_config_and_arguments_override(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / "doc.md").write_text("a\u00a0b\n", encoding="utf-8")
    (tmp_path / "hidden-char-scan.toml").write_text(
        'fail_on = "never"\nallow_codepoints = ["U+00A0"]\n', encoding="utf-8"
    )
    default = report_of(call("scan_paths", {"paths": ["doc.md"]}))
    assert default["findings"] == [] and default["fail_on"] == "never" and default["ok"] is True
    ignored = report_of(call("scan_paths", {"paths": ["doc.md"], "ignore_config": True}))
    assert ignored["findings"] and ignored["fail_on"] == "medium" and ignored["ok"] is False
    override = report_of(
        call("scan_paths", {"paths": ["doc.md"], "fail_on": "high", "allow_codepoints": []})
    )
    # allow_codepoints from the tool is merged with the file, so U+00A0 stays allowed;
    # fail_on high would also pass even without the allow list.
    assert override["fail_on"] == "high" and override["ok"] is True


def test_scan_paths_explicit_config_and_baseline(tmp_path: Path, monkeypatch, capsys) -> None:
    from hidden_char_scan.cli import main

    monkeypatch.chdir(tmp_path)
    (tmp_path / "doc.md").write_text("a\u200bb\n", encoding="utf-8")
    main(["--write-baseline", "base.json", "doc.md"])
    capsys.readouterr()
    (tmp_path / "other.toml").write_text('fail_on = "info"\n', encoding="utf-8")
    payload = report_of(
        call(
            "scan_paths",
            {"paths": ["doc.md"], "config": "other.toml", "baseline": "base.json"},
        )
    )
    assert payload["fail_on"] == "info"
    assert payload["findings"] == []
    assert payload["baseline_suppressed"] == 1
    assert payload["ok"] is True


def test_ignore_config_rejects_config_path() -> None:
    result = call("scan_paths", {"paths": ["."], "config": "x.toml", "ignore_config": True})
    assert result["isError"] is True


def test_bad_config_or_baseline_is_a_tool_error(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / "doc.md").write_text("ok\n", encoding="utf-8")
    (tmp_path / "bad.toml").write_text("fail_on = true\n", encoding="utf-8")
    result = call("scan_paths", {"paths": ["doc.md"], "config": "bad.toml"})
    assert result["isError"] is True
    result = call("scan_paths", {"paths": ["doc.md"], "baseline": "missing.json"})
    assert result["isError"] is True
    result = call("scan_paths", {"paths": ["doc.md"], "config": ""})
    assert result["isError"] is True
