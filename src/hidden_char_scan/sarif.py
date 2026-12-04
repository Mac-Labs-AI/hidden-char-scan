"""SARIF 2.1.0 output.

Rule ids are the detector codes. Messages and snippets are sanitized the same
way as the other reports: no raw hidden character is ever written.
"""

from __future__ import annotations

import json
from urllib.parse import quote

from hidden_char_scan import __version__
from hidden_char_scan.baseline import BaselineStats
from hidden_char_scan.catalog import DETECTOR_CODES, DETECTORS
from hidden_char_scan.detect import Finding, safe_ascii
from hidden_char_scan.scan import ScanResult

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = (
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/"
    "sarif-schema-2.1.0.json"
)
PARTIAL_FINGERPRINTS_ID = "hiddenCharScan/v1"
_LEVELS = {"high": "error", "medium": "warning", "info": "note"}


def _uri(path: str | None) -> str:
    shown = safe_ascii((path or "<input>").replace("\\", "/"))
    return quote(shown, safe="/:@!$&'()*+,;=-._~")


def _result(finding: Finding) -> dict[str, object]:
    region: dict[str, object] = {
        "startLine": finding.line,
        "startColumn": finding.column,
    }
    if finding.context is not None:
        region["snippet"] = {"text": finding.context}
    return {
        "ruleId": finding.code,
        "ruleIndex": DETECTOR_CODES.index(finding.code),
        "level": _LEVELS.get(finding.severity, "warning"),
        "message": {
            "text": f"{finding.label()} {finding.name}: {finding.why}",
        },
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": _uri(finding.path)},
                    "region": region,
                }
            }
        ],
        "partialFingerprints": {PARTIAL_FINGERPRINTS_ID: finding.fingerprint()},
        "properties": {
            "severity": finding.severity,
            "codepoint": finding.label(),
        },
    }


def _notification(path: str, reason: str, level: str) -> dict[str, object]:
    return {
        "level": level,
        "message": {"text": safe_ascii(reason)},
        "locations": [
            {"physicalLocation": {"artifactLocation": {"uri": _uri(path)}}}
        ],
    }


def sarif_report(
    result: ScanResult, *, baseline: BaselineStats | None = None
) -> dict[str, object]:
    rules = [
        {
            "id": code,
            "name": code,
            "shortDescription": {"text": description},
            "defaultConfiguration": {"level": "warning"},
        }
        for code, description in DETECTORS
    ]
    notifications = [_notification(e.path, e.reason, "error") for e in result.errors]
    notifications += [_notification(s.path, s.reason, "note") for s in result.skipped]
    invocation: dict[str, object] = {
        "executionSuccessful": not result.errors,
        "toolExecutionNotifications": notifications,
    }
    run: dict[str, object] = {
        "tool": {"driver": {"name": "hidden-char-scan", "version": __version__, "rules": rules}},
        "columnKind": "unicodeCodePoints",
        "results": [_result(f) for f in result.findings],
        "invocations": [invocation],
    }
    if baseline is not None:
        run["properties"] = {
            "baselineSuppressed": baseline.suppressed,
            "baselineStale": baseline.stale,
        }
    return {"$schema": SARIF_SCHEMA, "version": SARIF_VERSION, "runs": [run]}


def format_sarif(result: ScanResult, *, baseline: BaselineStats | None = None) -> str:
    return json.dumps(sarif_report(result, baseline=baseline), indent=2, ensure_ascii=True) + "\n"
