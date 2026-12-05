"""A small, detect-only MCP server over standard input and output.

Start it with ``python -m hidden_char_scan.mcp`` (or ``hidden-char-scan-mcp``).
It uses only the standard library: one JSON-RPC 2.0 message per line on stdin,
one per line on stdout. MCP is optional; the command-line tool does the same
work for agents that do not speak MCP.

Tools (read-only, detect-only):

* ``scan_paths``: scan files or directories on the machine running the server.
* ``scan_text``: scan a string. The text is never echoed back.

Both return the same report as ``hidden-char-scan --json``. There is no tool
that writes, fixes, generates, or inserts anything.

The server speaks the ``initialize`` handshake used by protocol versions
2024-11-05 through 2025-11-25, and also answers ``server/discover`` and accepts
per-request ``_meta`` for 2026-07-28. By default it also loads a
``hidden-char-scan.toml`` (or ``.hidden-char-scan.toml``) from the server's
working directory or a parent, the same way the command line does. Tool
arguments override the file. Pass ``ignore_config`` to use only the arguments.
"""

from __future__ import annotations

import json
import sys
from collections.abc import Callable
from pathlib import Path
from typing import IO, Any

from hidden_char_scan import __version__
from hidden_char_scan.baseline import BaselineError, load_baseline
from hidden_char_scan.config import (
    DEFAULT_MAX_BYTES,
    FAIL_ON_LEVELS,
    ConfigError,
    ScanConfig,
    find_default_config,
    load_toml_file,
    merge_config,
    parse_codepoint,
)
from hidden_char_scan.detect import safe_ascii
from hidden_char_scan.report import report_dict
from hidden_char_scan.scan import enforce_require_scan, scan_paths, scan_text

SERVER_NAME = "hidden-char-scan"
LEGACY_VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
MODERN_VERSIONS = ("2026-07-28",)
VERSION_META_KEY = "io.modelcontextprotocol/protocolVersion"
SERVER_INFO_KEY = "io.modelcontextprotocol/serverInfo"

INSTRUCTIONS = (
    "Detect-only scanner for hidden, bidirectional, and confusable Unicode. "
    "Results list code points as U+XXXX (or 0xNN for an invalid byte) and never "
    "contain the characters themselves. It cannot modify files."
)

# Shared option schema.
_COMMON_PROPERTIES: dict[str, Any] = {
    "fail_on": {
        "type": "string",
        "enum": list(FAIL_ON_LEVELS),
        "description": "Lowest severity that makes the result 'fail' (default medium; info with strict).",
    },
    "strict": {
        "type": "boolean",
        "description": "Raise severity for some low-severity findings and fail on info unless fail_on is set.",
    },
    "allow_codepoints": {
        "type": "array",
        "items": {"type": "string"},
        "description": "Code points to ignore, for example [\"U+00A0\"].",
    },
    "include_context": {
        "type": "boolean",
        "description": "Include the sanitized line snippet on each finding (default true).",
    },
    "config": {
        "type": "string",
        "description": (
            "Path to a hidden-char-scan TOML config file. If omitted, the server "
            "searches from its working directory the same way the CLI does."
        ),
    },
    "ignore_config": {
        "type": "boolean",
        "description": "If true, do not load a config file; use only the tool arguments.",
    },
    "baseline": {
        "type": "string",
        "description": (
            "Path to a baseline of known, accepted findings. Overrides a baseline "
            "set in the config file. Not a way to hide new findings."
        ),
    },
}

TOOLS: list[dict[str, Any]] = [
    {
        "name": "scan_paths",
        "title": "Scan files or directories",
        "description": (
            "Read-only. Scan files or directories for hidden, bidirectional, or "
            "confusable Unicode characters. Returns the hidden-char-scan JSON report "
            "(findings with U+XXXX code points, skipped, errors, result, exit_code). "
            "Never modifies files."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "paths": {
                    "type": "array",
                    "items": {"type": "string"},
                    "minItems": 1,
                    "description": "Files or directories, relative to the server's working directory or absolute.",
                },
                "all_text": {
                    "type": "boolean",
                    "description": "Scan any valid UTF-8 text file in a directory, not only known extensions.",
                },
                "max_bytes": {
                    "type": "integer",
                    "minimum": 0,
                    "description": f"Skip files larger than this (default {DEFAULT_MAX_BYTES}; 0 means no limit).",
                },
                "require_scan": {
                    "type": "boolean",
                    "description": (
                        "If true, a call that scans no files returns result 'error' "
                        "(exit_code 2) instead of an OK with files_scanned 0."
                    ),
                },
                **_COMMON_PROPERTIES,
            },
            "required": ["paths"],
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True},
    },
    {
        "name": "scan_text",
        "title": "Scan a string",
        "description": (
            "Read-only. Scan a string for hidden, bidirectional, or confusable Unicode "
            "characters. Returns only the sanitized hidden-char-scan JSON report; the text "
            "itself is not returned. Never modifies anything."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string", "description": "The text to scan."},
                "filename": {
                    "type": "string",
                    "description": (
                        "Optional name such as example.py, used only to choose code or prose "
                        "severity. It is not echoed."
                    ),
                },
                **_COMMON_PROPERTIES,
            },
            "required": ["text"],
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True},
    },
]


class ToolInputError(ValueError):
    """The arguments to a tool call are invalid."""


def _load_file_config(args: dict[str, Any]) -> ScanConfig | None:
    ignore = args.get("ignore_config", False)
    if not isinstance(ignore, bool):
        raise ToolInputError("ignore_config must be a boolean")
    if ignore:
        if args.get("config"):
            raise ToolInputError("config and ignore_config cannot be used together")
        return None
    if "config" in args:
        path = args["config"]
        if not isinstance(path, str) or not path:
            raise ToolInputError("config must be a non-empty string")
        try:
            return load_toml_file(Path(path))
        except ConfigError as exc:
            raise ToolInputError(str(exc)) from exc
    found = find_default_config()
    if found is None:
        return None
    try:
        return load_toml_file(found)
    except ConfigError as exc:
        raise ToolInputError(str(exc)) from exc


def _config_from(args: dict[str, Any], allowed: set[str]) -> tuple[ScanConfig, bool]:
    unknown = sorted(set(args) - allowed)
    if unknown:
        raise ToolInputError(f"unknown argument: {safe_ascii(', '.join(k[:40] for k in unknown))}")
    try:
        cfg = merge_config(
            _load_file_config(args),
            fail_on=args["fail_on"] if "fail_on" in args else None,
            strict=args["strict"] if "strict" in args else None,
            all_text=args["all_text"] if "all_text" in args else None,
            max_bytes=args["max_bytes"] if "max_bytes" in args else None,
            require_scan=args["require_scan"] if "require_scan" in args else None,
            allow_codepoints=args["allow_codepoints"] if "allow_codepoints" in args else None,
        )
    except ConfigError as exc:
        raise ToolInputError(str(exc)) from exc
    if "fail_on" in args:
        level = args["fail_on"]
        if not isinstance(level, str) or level not in FAIL_ON_LEVELS:
            raise ToolInputError(f"fail_on must be one of {', '.join(FAIL_ON_LEVELS)}")
    if "strict" in args and not isinstance(args["strict"], bool):
        raise ToolInputError("strict must be a boolean")
    if "all_text" in args and not isinstance(args["all_text"], bool):
        raise ToolInputError("all_text must be a boolean")
    if "require_scan" in args and not isinstance(args["require_scan"], bool):
        raise ToolInputError("require_scan must be a boolean")
    context = args.get("include_context", True)
    if not isinstance(context, bool):
        raise ToolInputError("include_context must be a boolean")
    return cfg, context


def _baseline_from(args: dict[str, Any], cfg: ScanConfig):
    path: str | None
    if "baseline" in args:
        path = args["baseline"]
        if not isinstance(path, str) or not path:
            raise ToolInputError("baseline must be a non-empty string")
    else:
        path = cfg.baseline
    if not path:
        return None
    try:
        return load_baseline(Path(path))
    except BaselineError as exc:
        raise ToolInputError(str(exc)) from exc


def _tool_scan_paths(args: dict[str, Any]) -> dict[str, Any]:
    cfg, context = _config_from(
        args,
        {
            "paths",
            "all_text",
            "max_bytes",
            "require_scan",
            "config",
            "ignore_config",
            "baseline",
            *_COMMON_PROPERTIES,
        },
    )
    paths = args.get("paths")
    if (
        not isinstance(paths, list)
        or not paths
        or not all(isinstance(p, str) and p for p in paths)
    ):
        raise ToolInputError("paths must be a non-empty list of strings")
    result = scan_paths([Path(p) for p in paths], cfg, context=context)
    enforce_require_scan(result, cfg)
    baseline = _baseline_from(args, cfg)
    stats = None
    if baseline is not None:
        result.findings, stats = baseline.apply(result.findings)
    return report_dict(result, fail_on=cfg.effective_fail_on(), baseline=stats)


def _tool_scan_text(args: dict[str, Any]) -> dict[str, Any]:
    cfg, context = _config_from(
        args, {"text", "filename", "config", "ignore_config", "baseline", *_COMMON_PROPERTIES}
    )
    text = args.get("text")
    if not isinstance(text, str):
        raise ToolInputError("text must be a string")
    hint = args.get("filename")
    if hint is not None and not isinstance(hint, str):
        raise ToolInputError("filename must be a string")
    result = scan_text(text, cfg, name_hint=hint, context=context)
    baseline = _baseline_from(args, cfg)
    stats = None
    if baseline is not None:
        result.findings, stats = baseline.apply(result.findings)
    return report_dict(result, fail_on=cfg.effective_fail_on(), baseline=stats)


_HANDLERS: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = {
    "scan_paths": _tool_scan_paths,
    "scan_text": _tool_scan_text,
}


def _error(req_id: Any, code: int, message: str, data: Any = None) -> dict[str, Any]:
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


def _tool_result(payload: dict[str, Any], *, is_error: bool = False) -> dict[str, Any]:
    text = json.dumps(payload, ensure_ascii=True)
    return {
        "resultType": "complete",
        "content": [{"type": "text", "text": text}],
        "structuredContent": payload,
        "isError": is_error,
    }


def _capabilities() -> dict[str, Any]:
    return {"tools": {"listChanged": False}}


def handle_message(message: Any) -> dict[str, Any] | None:
    """Handle one decoded JSON-RPC message; return the response or None."""

    if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
        return _error(None, -32600, "Invalid Request")
    method = message.get("method")
    req_id = message.get("id")
    is_notification = "id" not in message
    if not isinstance(method, str):
        # A response from the client (or junk); nothing to do.
        return None if is_notification or "result" in message or "error" in message else _error(
            req_id, -32600, "Invalid Request"
        )
    params = message.get("params")
    if params is None:
        params = {}
    if not isinstance(params, dict):
        return None if is_notification else _error(req_id, -32602, "Invalid params")

    if is_notification:
        return None  # notifications/initialized, notifications/cancelled, ...

    meta = params.get("_meta")
    if isinstance(meta, dict):
        requested = meta.get(VERSION_META_KEY)
        if isinstance(requested, str) and requested not in MODERN_VERSIONS + LEGACY_VERSIONS:
            return _error(
                req_id,
                -32022,
                "Unsupported protocol version",
                {"supported": list(MODERN_VERSIONS + LEGACY_VERSIONS), "requested": safe_ascii(requested[:40])},
            )

    if method == "initialize":
        asked = params.get("protocolVersion")
        version = asked if isinstance(asked, str) and asked in LEGACY_VERSIONS else LEGACY_VERSIONS[0]
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": version,
                "capabilities": _capabilities(),
                "serverInfo": {"name": SERVER_NAME, "version": __version__},
                "instructions": INSTRUCTIONS,
            },
        }
    if method == "server/discover":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "resultType": "complete",
                "supportedVersions": list(MODERN_VERSIONS + LEGACY_VERSIONS),
                "capabilities": {"tools": {}},
                "_meta": {SERVER_INFO_KEY: {"name": SERVER_NAME, "version": __version__}},
                "instructions": INSTRUCTIONS,
            },
        }
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "tools/list":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {"resultType": "complete", "tools": TOOLS},
        }
    if method == "tools/call":
        name = params.get("name")
        handler = _HANDLERS.get(name) if isinstance(name, str) else None
        if handler is None:
            return _error(req_id, -32602, "Unknown tool")
        arguments = params.get("arguments")
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, dict):
            return _error(req_id, -32602, "arguments must be an object")
        try:
            payload = handler(arguments)
        except ToolInputError as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": _tool_result({"error": safe_ascii(str(exc))}, is_error=True),
            }
        return {"jsonrpc": "2.0", "id": req_id, "result": _tool_result(payload)}
    return _error(req_id, -32601, "Method not found")


def serve(stdin: IO[bytes], stdout: IO[bytes]) -> None:
    """Read newline-delimited JSON-RPC from ``stdin`` until it closes."""

    for raw in stdin:
        line = raw.strip()
        if not line:
            continue
        try:
            message = json.loads(line.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            response: dict[str, Any] | None = _error(None, -32700, "Parse error")
        else:
            if isinstance(message, list):
                response = _error(None, -32600, "Batch requests are not supported")
            else:
                try:
                    response = handle_message(message)
                except Exception:  # keep the server alive; never echo input
                    rid = message.get("id") if isinstance(message, dict) else None
                    response = _error(rid, -32603, "Internal error")
        if response is not None:
            # ensure_ascii keeps stdout pure ASCII and one line per message.
            stdout.write(json.dumps(response, ensure_ascii=True).encode("ascii") + b"\n")
            stdout.flush()


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if args and args[0] in ("-h", "--help"):
        sys.stdout.write(
            "usage: hidden-char-scan-mcp\n\n"
            "Detect-only MCP server (stdio). Tools: scan_paths, scan_text.\n"
            "Reads JSON-RPC from standard input, one message per line.\n"
        )
        return 0
    if args and args[0] == "--version":
        sys.stdout.write(f"hidden-char-scan-mcp {__version__}\n")
        return 0
    if args:
        sys.stderr.write("hidden-char-scan-mcp: takes no arguments (see --help)\n")
        return 2
    serve(sys.stdin.buffer, sys.stdout.buffer)
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
