"""Human and JSON report formatting.

Reports never emit raw bidirectional, invisible, confusable, or other
non-ASCII characters from scanned files: finding text is sanitized, and file
names and error messages are rendered as ``<U+XXXX>`` in the text report.
"""

from __future__ import annotations

import json
from collections import Counter

from hidden_char_scan.baseline import BaselineStats
from hidden_char_scan.detect import SEVERITY_ORDER, Finding, safe_ascii
from hidden_char_scan.scan import ScanResult


def highest_severity(findings: list[Finding]) -> str | None:
    if not findings:
        return None
    return max(findings, key=lambda f: SEVERITY_ORDER[f.severity]).severity


def should_fail(findings: list[Finding], fail_on: str) -> bool:
    if fail_on == "never":
        return False
    threshold = SEVERITY_ORDER[fail_on]
    return any(SEVERITY_ORDER[f.severity] >= threshold for f in findings)


def exit_status(result: ScanResult, fail_on: str) -> int:
    """0 clean, 1 findings at ``fail_on`` or higher, 2 any error (wins over 1)."""

    if result.errors:
        return 2
    if should_fail(result.findings, fail_on):
        return 1
    return 0


def format_text(
    result: ScanResult,
    *,
    fail_on: str,
    quiet: bool = False,
    baseline: BaselineStats | None = None,
) -> str:
    """Format the human report.

    With ``quiet`` only findings and errors are written, so a clean scan
    prints nothing but a problem is never hidden.
    """

    lines: list[str] = []
    for finding in result.findings:
        location = f"{safe_ascii(finding.path or '<input>')}:{finding.line}:{finding.column}"
        lines.append(
            f"{location}: {finding.severity} {finding.code} "
            f"{finding.label()} {finding.name}"
        )
        lines.append(f"  {finding.why}")
        if finding.context is not None:
            lines.append(f"  | {finding.context}")
        lines.append("")

    if quiet:
        for error in result.errors:
            lines.append(f"error {safe_ascii(error.path)}: {safe_ascii(error.reason)}")
        return "\n".join(lines) + "\n" if lines else ""

    counts = Counter(f.severity for f in result.findings)
    parts = [f"{counts[level]} {level}" for level in ("high", "medium", "info") if counts[level]]
    finding_summary = ", ".join(parts) if parts else "0 findings"

    lines.append(
        f"Scanned {result.files_scanned} file"
        f"{'' if result.files_scanned == 1 else 's'} "
        f"({result.files_skipped} skipped). {finding_summary}."
    )
    if baseline is not None:
        lines.append(
            f"Baseline: {baseline.suppressed} known finding"
            f"{'' if baseline.suppressed == 1 else 's'} suppressed"
            f" ({baseline.stale} stale entr{'y' if baseline.stale == 1 else 'ies'}"
            " no longer match)."
        )
    for skipped in result.skipped:
        lines.append(f"  skipped {safe_ascii(skipped.path)}: {safe_ascii(skipped.reason)}")
    for error in result.errors:
        lines.append(f"  error {safe_ascii(error.path)}: {safe_ascii(error.reason)}")
    if result.errors:
        lines.append(
            f"Result: ERROR ({len(result.errors)} "
            f"error{'' if len(result.errors) == 1 else 's'}; some files were not scanned)."
        )
    elif should_fail(result.findings, fail_on):
        lines.append(f"Result: FAIL (fail-on {fail_on}).")
    else:
        lines.append("Result: OK.")
    return "\n".join(lines) + "\n"


def report_dict(
    result: ScanResult,
    *,
    fail_on: str,
    baseline: BaselineStats | None = None,
) -> dict[str, object]:
    """The ``--json`` report as a dict (also returned by the MCP tools).

    Existing keys are stable. ``result`` (``ok``, ``fail``, or ``error``) and
    ``exit_code`` repeat the command's status. ``baseline_suppressed`` and
    ``baseline_stale`` appear only when a baseline was used, and each finding may carry a
    ``context`` string. File names and reasons are ASCII-safe: anything outside
    printable ASCII is written as ``<U+XXXX>``.
    """

    status = exit_status(result, fail_on)
    payload: dict[str, object] = {
        "ok": status == 0,
        "fail_on": fail_on,
        "files_scanned": result.files_scanned,
        "files_skipped": result.files_skipped,
        "findings": [f.to_json() for f in result.findings],
        "skipped": [
            {"path": safe_ascii(s.path), "reason": safe_ascii(s.reason)}
            for s in result.skipped
        ],
        "errors": [
            {"path": safe_ascii(e.path), "reason": safe_ascii(e.reason)}
            for e in result.errors
        ],
    }
    payload["result"] = ("ok", "fail", "error")[status]
    payload["exit_code"] = status
    if baseline is not None:
        payload["baseline_suppressed"] = baseline.suppressed
        payload["baseline_stale"] = baseline.stale
    return payload


def format_json(
    result: ScanResult,
    *,
    fail_on: str,
    baseline: BaselineStats | None = None,
) -> str:
    payload = report_dict(result, fail_on=fail_on, baseline=baseline)
    return json.dumps(payload, indent=2, ensure_ascii=True) + "\n"
