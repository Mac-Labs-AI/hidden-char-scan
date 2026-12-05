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
from hidden_char_scan.scan import NOTHING_SCANNED_PATH, ScanResult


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

    ignored = result.files_ignored
    lines.append(
        f"Scanned {result.files_scanned} file"
        f"{'' if result.files_scanned == 1 else 's'} "
        f"({result.files_skipped} skipped, {ignored} not scanned by file type). "
        f"{finding_summary}."
    )
    if ignored:
        common = ", ".join(
            f"{safe_ascii(ext)} x{count}"
            for ext, count in sorted(result.ignored.items(), key=lambda kv: (-kv[1], kv[0]))[:5]
        )
        lines.append(
            f"  not scanned: {ignored} file{'' if ignored == 1 else 's'} with a file "
            f"type that is not scanned by default ({common}); use --all-text to scan them."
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
    if result.added_lines_only:
        lines.append(
            f"Added lines only: {result.outside_added_lines} finding"
            f"{'' if result.outside_added_lines == 1 else 's'} on unchanged lines "
            f"not shown; {len(result.whole_file)} file"
            f"{'' if len(result.whole_file) == 1 else 's'} reported whole."
        )
        for whole in result.whole_file:
            lines.append(f"  whole file {safe_ascii(whole.path)}: {safe_ascii(whole.reason)}")
    for error in result.errors:
        lines.append(f"  error {safe_ascii(error.path)}: {safe_ascii(error.reason)}")
    nothing_scanned = any(e.path == NOTHING_SCANNED_PATH for e in result.errors)
    if nothing_scanned and len(result.errors) == 1:
        lines.append("Result: ERROR (no files were scanned and --require-scan is set).")
    elif result.errors:
        lines.append(
            f"Result: ERROR ({len(result.errors)} "
            f"error{'' if len(result.errors) == 1 else 's'}; some files were not scanned)."
        )
    elif should_fail(result.findings, fail_on):
        lines.append(f"Result: FAIL (fail-on {fail_on}).")
    elif result.files_scanned == 0:
        lines.append("Result: OK, but no files were scanned.")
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
    ``context`` string (and an ``ESCAPED`` finding an ``escape`` string).
    ``require_scan`` (true) appears only when it was set; with it, a run that
    scanned nothing has an error. ``added_lines_only`` appears only with
    ``--added-lines-only``. ``files_ignored`` and ``ignored_by_type`` count files a
    directory walk did not scan because of their type (see ``--all-text``).
    File names and reasons are ASCII-safe: anything outside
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
    payload["files_ignored"] = result.files_ignored
    payload["ignored_by_type"] = {
        safe_ascii(ext): count for ext, count in sorted(result.ignored.items())
    }
    payload["result"] = ("ok", "fail", "error")[status]
    payload["exit_code"] = status
    if baseline is not None:
        payload["baseline_suppressed"] = baseline.suppressed
        payload["baseline_stale"] = baseline.stale
    if result.require_scan:
        payload["require_scan"] = True
    if result.added_lines_only:
        payload["added_lines_only"] = {
            "findings_not_shown": result.outside_added_lines,
            "whole_file": [
                {"path": safe_ascii(w.path), "reason": safe_ascii(w.reason)}
                for w in result.whole_file
            ],
        }
    return payload


def format_json(
    result: ScanResult,
    *,
    fail_on: str,
    baseline: BaselineStats | None = None,
) -> str:
    payload = report_dict(result, fail_on=fail_on, baseline=baseline)
    return json.dumps(payload, indent=2, ensure_ascii=True) + "\n"
