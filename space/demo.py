"""Scan helpers and HTML renderers for the hidden-char-scan demo.

This module only reports characters already present in the input. It does
not generate, encode, insert, or rewrite hidden characters.
"""

from __future__ import annotations

import html
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from hidden_char_scan.detect import Finding, analyze_text
from hidden_char_scan.report import format_text, should_fail
from hidden_char_scan.scan import ScanResult, read_text_file

MAX_UPLOAD_BYTES = 512 * 1024
EXAMPLES_DIR = Path(__file__).resolve().parent / "examples"
FAIL_ON_CHOICES = ("info", "medium", "high", "never")
DEFAULT_FAIL_ON = "medium"

# Characters that must never be emitted raw into the UI, even if they
# were not reported as findings (for example a bidi control the user pasted).
_SAFE_WHITESPACE = frozenset("\t\n\r")


SAMPLES: tuple[dict[str, str], ...] = (
    {
        "id": "clean-md",
        "label": "Clean markdown",
        "filename": "clean.md",
        "blurb": "No hidden or confusable characters.",
    },
    {
        "id": "russian-prose",
        "label": "Russian prose",
        "filename": "russian_prose.txt",
        "blurb": "Non-Latin letters alone are not findings.",
    },
    {
        "id": "mcp-json",
        "label": "MCP tool JSON",
        "filename": "mcp-tool.json",
        "blurb": "A clean tool descriptor.",
    },
    {
        "id": "rpm-spec",
        "label": "RPM spec file",
        "filename": "example.spec",
        "blurb": "A clean .spec file.",
    },
    {
        "id": "systemd-unit",
        "label": "systemd unit",
        "filename": "example.service",
        "blurb": "A clean .service file.",
    },
    {
        "id": "zwsp",
        "label": "Zero-width space",
        "filename": "hidden_zwsp.md",
        "blurb": "Already contains U+200B.",
    },
    {
        "id": "escaped-json",
        "label": "JSON Unicode escape",
        "filename": "escaped_zwsp.json",
        "blurb": "Already contains a \\u200B escape in a .json file.",
    },
    {
        "id": "bidi-rlo",
        "label": "Bidirectional override",
        "filename": "bidi_rlo.py",
        "blurb": "Already contains U+202E.",
    },
    {
        "id": "confusable",
        "label": "Confusable identifier",
        "filename": "confusable_ident.py",
        "blurb": "Cyrillic U+0430 in a Latin word.",
    },
    {
        "id": "invalid-utf8",
        "label": "Invalid UTF-8 mix",
        "filename": "mixed_invalid_utf8.txt",
        "blurb": "Invalid byte 0xFF and U+200B.",
    },
    {
        "id": "emoji-zwj",
        "label": "Emoji joiner",
        "filename": "emoji_zwj.md",
        "blurb": "U+200D in an emoji, reported as info.",
    },
)

SAMPLES_BY_ID = {s["id"]: s for s in SAMPLES}


@dataclass
class SourceState:
    """Remembers how to rescan input without putting raw flagged characters in the box."""

    kind: str = "empty"  # fixture | raw | empty
    sample_id: str | None = None
    filename: str = "pasted.txt"
    raw_text: str | None = None
    preview: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "sample_id": self.sample_id,
            "filename": self.filename,
            "raw_text": self.raw_text,
            "preview": self.preview,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> SourceState:
        if not data:
            return cls()
        return cls(
            kind=str(data.get("kind") or "empty"),
            sample_id=data.get("sample_id"),
            filename=str(data.get("filename") or "pasted.txt"),
            raw_text=data.get("raw_text"),
            preview=str(data.get("preview") or ""),
        )


@dataclass
class DemoResult:
    status: str  # ok | fail | error | empty
    message: str
    fail_on: str
    strict: bool
    source_name: str
    files_scanned: int
    findings: list[Finding] = field(default_factory=list)
    preview: str = ""
    report: str = ""
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.status == "ok"


def sample_path(sample_id: str) -> Path:
    sample = SAMPLES_BY_ID[sample_id]
    path = EXAMPLES_DIR / sample["filename"]
    if not path.is_file():
        raise FileNotFoundError(f"prepared sample not found: {sample['filename']}")
    return path


def _must_mask(cp: int) -> bool:
    if cp in (0x09, 0x0A, 0x0D):
        return False
    if 0xD800 <= cp <= 0xDFFF:
        return True
    char = chr(cp) if 0 <= cp <= 0x10FFFF else None
    if char is None:
        return True
    category = unicodedata.category(char)
    if category in {"Cf", "Cc", "Cs", "Cn"}:
        return True
    if category == "Co":
        return False
    return False


def marker_for_codepoint(cp: int) -> str:
    if 0xDC80 <= cp <= 0xDCFF:
        return f"<0x{cp - 0xDC00:02X}>"
    return f"<U+{cp:04X}>"


def render_visible(text: str, findings: list[Finding] | None = None) -> str:
    """Replace flagged and layout-scrambling characters with visible markers."""

    by_pos = {(f.line, f.column): f for f in findings or ()}
    out: list[str] = []
    line = 1
    col = 1
    i = 0
    length = len(text)
    while i < length:
        if text.startswith("\r\n", i):
            out.append("\n")
            line += 1
            col = 1
            i += 2
            continue
        ch = text[i]
        cp = ord(ch)
        finding = by_pos.get((line, col))
        if finding is not None:
            out.append(f"<{finding.label()}>")
        elif _must_mask(cp):
            out.append(marker_for_codepoint(cp))
        else:
            out.append(ch)
        if ch in "\n\r":
            line += 1
            col = 1
        else:
            col += 1
        i += 1
    return "".join(out)


def _counts(findings: list[Finding]) -> dict[str, int]:
    counts = {"high": 0, "medium": 0, "info": 0}
    for finding in findings:
        if finding.severity in counts:
            counts[finding.severity] += 1
    return counts


def _scan_text(text: str, *, path: str, strict: bool, fail_on: str) -> DemoResult:
    findings = analyze_text(text, path=path, strict=strict)
    preview = render_visible(text, findings)
    result = ScanResult(findings=list(findings), files_scanned=1)
    report = format_text(result, fail_on=fail_on)
    if should_fail(findings, fail_on):
        status = "fail"
        message = f"FAIL (fail-on {fail_on})"
    else:
        status = "ok"
        message = "OK"
    return DemoResult(
        status=status,
        message=message,
        fail_on=fail_on,
        strict=strict,
        source_name=path,
        files_scanned=1,
        findings=findings,
        preview=preview,
        report=report,
    )


def scan_fixture(sample_id: str, *, strict: bool = False, fail_on: str = DEFAULT_FAIL_ON) -> DemoResult:
    sample = SAMPLES_BY_ID[sample_id]
    path = sample_path(sample_id)
    read = read_text_file(path, MAX_UPLOAD_BYTES)
    if read.error:
        return DemoResult(
            status="error",
            message="Could not read the prepared sample.",
            fail_on=fail_on,
            strict=strict,
            source_name=sample["filename"],
            files_scanned=0,
            error=read.error,
        )
    if read.skip_reason or read.text is None:
        return DemoResult(
            status="error",
            message=read.skip_reason or "The prepared sample could not be scanned.",
            fail_on=fail_on,
            strict=strict,
            source_name=sample["filename"],
            files_scanned=0,
            error=read.skip_reason,
        )
    return _scan_text(read.text, path=sample["filename"], strict=strict, fail_on=fail_on)


def load_sample(sample_id: str, *, strict: bool = False) -> tuple[str, SourceState, str]:
    """Return a sanitized preview, state, and one-line description for a sample."""

    sample = SAMPLES_BY_ID[sample_id]
    result = scan_fixture(sample_id, strict=strict, fail_on="never")
    state = SourceState(
        kind="fixture",
        sample_id=sample_id,
        filename=sample["filename"],
        raw_text=None,
        preview=result.preview,
    )
    return result.preview, state, sample["blurb"]


def scan_uploaded_file(
    path: Path,
    *,
    display_name: str,
    strict: bool = False,
    fail_on: str = DEFAULT_FAIL_ON,
) -> DemoResult:
    try:
        size = path.stat().st_size
    except OSError as exc:
        return DemoResult(
            status="error",
            message="Could not read the uploaded file.",
            fail_on=fail_on,
            strict=strict,
            source_name=display_name,
            files_scanned=0,
            error=str(exc),
        )
    if size > MAX_UPLOAD_BYTES:
        return DemoResult(
            status="error",
            message=(
                f"The file is larger than the demo limit of "
                f"{MAX_UPLOAD_BYTES // 1024} KiB. Use the command-line tool "
                "for larger files (default limit 32 MiB)."
            ),
            fail_on=fail_on,
            strict=strict,
            source_name=display_name,
            files_scanned=0,
            error="oversize",
        )
    read = read_text_file(path, MAX_UPLOAD_BYTES)
    if read.error:
        return DemoResult(
            status="error",
            message="Could not read the uploaded file.",
            fail_on=fail_on,
            strict=strict,
            source_name=display_name,
            files_scanned=0,
            error=read.error,
        )
    if read.skip_reason or read.text is None:
        return DemoResult(
            status="error",
            message=read.skip_reason or "The file could not be scanned.",
            fail_on=fail_on,
            strict=strict,
            source_name=display_name,
            files_scanned=0,
            error=read.skip_reason,
        )
    return _scan_text(read.text, path=display_name, strict=strict, fail_on=fail_on)


def resolve_scan_text(
    textbox: str | None,
    state: SourceState,
) -> tuple[str, str] | None:
    """Return (text, filename) to scan, or None if there is no input."""

    typed = textbox if textbox is not None else ""
    if state.kind == "fixture" and state.sample_id and typed == state.preview:
        path = sample_path(state.sample_id)
        read = read_text_file(path, MAX_UPLOAD_BYTES)
        if read.text is None:
            return None
        return read.text, state.filename
    if state.kind == "raw" and state.raw_text is not None and typed == state.preview:
        return state.raw_text, state.filename
    if typed.strip() == "" and typed == "":
        return None
    # The visitor edited the box: scan what is visible there.
    # Use the filename field when it is set (for example config.json), so
    # the ESCAPED detector can run on pasted JSON, TOML, or YAML.
    name = (state.filename or "").strip() or "pasted.txt"
    return typed, name


def run_scan(
    textbox: str | None,
    upload: str | Path | dict[str, Any] | None,
    strict: bool,
    fail_on: str,
    state: SourceState | dict[str, Any] | None,
) -> tuple[DemoResult, SourceState]:
    fail_on = fail_on if fail_on in FAIL_ON_CHOICES else DEFAULT_FAIL_ON
    strict = bool(strict)
    current = SourceState.from_dict(state) if isinstance(state, dict) else (state or SourceState())

    upload_path, upload_name = _upload_path(upload)
    if upload_path is not None:
        result = scan_uploaded_file(
            upload_path, display_name=upload_name, strict=strict, fail_on=fail_on
        )
        new_state = SourceState(
            kind="raw",
            filename=upload_name,
            raw_text=None if result.status == "error" else _raw_from_result(result, upload_path),
            preview=result.preview,
        )
        if result.status != "error" and new_state.raw_text is None:
            read = read_text_file(upload_path, MAX_UPLOAD_BYTES)
            new_state.raw_text = read.text
            if read.text is not None and not result.preview:
                result.preview = render_visible(read.text, result.findings)
        return result, new_state

    resolved = resolve_scan_text(textbox, current)
    if resolved is None:
        empty = DemoResult(
            status="empty",
            message="Paste text, upload a small file, or choose a prepared sample.",
            fail_on=fail_on,
            strict=strict,
            source_name="",
            files_scanned=0,
        )
        return empty, current

    text, filename = resolved
    result = _scan_text(text, path=filename, strict=strict, fail_on=fail_on)
    if current.kind == "fixture" and textbox == current.preview:
        new_state = current
    else:
        new_state = SourceState(
            kind="raw",
            filename=filename,
            raw_text=text,
            preview=result.preview,
        )
    return result, new_state


def _raw_from_result(result: DemoResult, path: Path) -> str | None:
    if result.status == "error":
        return None
    read = read_text_file(path, MAX_UPLOAD_BYTES)
    return read.text


def _upload_path(upload: str | Path | dict[str, Any] | None) -> tuple[Path | None, str]:
    if upload is None or upload == "":
        return None, ""
    if isinstance(upload, dict):
        raw = upload.get("path") or upload.get("name") or upload.get("orig_name")
        name = Path(str(upload.get("orig_name") or upload.get("name") or raw or "upload.txt")).name
        if not raw:
            return None, name
        return Path(str(raw)), name
    path = Path(str(upload))
    return path, path.name


# --- HTML renderers (escaped, never emit raw flagged characters) ----------


def _esc(value: str) -> str:
    return html.escape(value, quote=True)


def _count_phrase(findings: list[Finding]) -> str:
    counts = _counts(findings)
    parts = [
        f"{counts[level]} {level}"
        for level in ("high", "medium", "info")
        if counts[level]
    ]
    if not parts:
        return "0 findings"
    total = sum(counts.values())
    noun = "finding" if total == 1 else "findings"
    return f"{total} {noun}: " + ", ".join(parts)


def render_status_html(result: DemoResult) -> str:
    if result.status == "empty":
        return (
            '<div class="hcs-status hcs-status-empty">'
            f"<p>{_esc(result.message)}</p></div>"
        )
    if result.status == "error":
        detail = result.error or result.message
        return (
            '<div class="hcs-status hcs-status-error">'
            '<span class="hcs-badge hcs-badge-error">Error</span>'
            f"<p>{_esc(result.message)}</p>"
            f'<p class="hcs-status-detail">{_esc(detail)}</p></div>'
        )
    tone = "ok" if result.status == "ok" else "fail"
    label = "OK" if result.status == "ok" else "FAIL"
    mode = f"fail-on {_esc(result.fail_on)}"
    if result.strict:
        mode += ", strict"
    return (
        f'<div class="hcs-status hcs-status-{tone}">'
        f'<span class="hcs-badge hcs-badge-{tone}">{label}</span>'
        f'<p><span class="hcs-mono">{_esc(result.source_name)}</span>'
        f" · {_esc(_count_phrase(result.findings))} · {mode}</p></div>"
    )


def render_table_html(result: DemoResult) -> str:
    if result.status == "empty":
        return (
            '<div class="hcs-empty">'
            "<h3>No scan yet</h3>"
            "<p>Choose a prepared sample, paste text, or upload a small file, "
            "then scan. Findings will appear here as code points, "
            "never as the raw characters.</p></div>"
        )
    if result.status == "error":
        return (
            '<div class="hcs-empty">'
            "<h3>Nothing to report</h3>"
            f"<p>{_esc(result.message)}</p></div>"
        )
    if not result.findings:
        return (
            '<div class="hcs-empty hcs-empty-clean">'
            "<h3>No findings at this threshold</h3>"
            "<p>The scanner did not report hidden, bidirectional, or "
            "confusable characters in this input. Information-only cases, "
            "if any, are listed when they are present.</p></div>"
        )

    row_style = "display:grid;grid-template-columns:6.4rem 8.4rem 3.4rem 3.4rem 7rem 13rem minmax(10rem,1fr);column-gap:0.65rem;align-items:start;border:0;border-bottom:1px solid var(--hcs-line);background:transparent;box-shadow:none;padding:0.58rem 0;"
    head_style = "display:grid;grid-template-columns:6.4rem 8.4rem 3.4rem 3.4rem 7rem 13rem minmax(10rem,1fr);column-gap:0.65rem;align-items:start;border:0;border-bottom:1px solid var(--hcs-line);background:transparent;box-shadow:none;padding:0.58rem 0;padding:0.15rem 0 0.48rem;"
    rows = []
    for finding in result.findings:
        sev = finding.severity
        rows.append(
            f'<div class="hcs-findings-row" role="row" style="{row_style}">'
            f'<span class="hcs-sev hcs-sev-{_esc(sev)}">{_esc(sev)}</span>'
            f'<span class="hcs-mono">{_esc(finding.code)}</span>'
            f'<span class="hcs-num">{finding.line}</span>'
            f'<span class="hcs-num">{finding.column}</span>'
            f'<span class="hcs-mono hcs-cp" style="color:var(--hcs-copper);font-weight:500;font-family:var(--hcs-mono);">{_esc(finding.label())}</span>'
            f'<span>{_esc(finding.name)}</span>'
            f'<span class="hcs-why">{_esc(finding.why)}</span>'
            "</div>"
        )
    head = (
        f'<div class="hcs-findings-head" role="row" style="{head_style}">'
        + "".join(
            f'<span style="font-family:var(--hcs-mono);font-size:0.66rem;font-weight:500;letter-spacing:0.1em;text-transform:uppercase;color:var(--hcs-cream-mute);white-space:nowrap;">{h}</span>'
            for h in ("Severity", "Detector", "Line", "Col", "Code point", "Name", "Why")
        )
        + "</div>"
    )
    return (
        f'<div class="hcs-findings-wrap" style="overflow-x:auto;margin:0 0 1rem;border:0;background:transparent;box-shadow:none;">'
        f'<div class="hcs-findings" role="table" style="display:block;min-width:44rem;width:100%;border:0;background:transparent;box-shadow:none;">'
        + head
        + "".join(rows)
        + "</div></div>"
    )


def render_excerpt_html(result: DemoResult) -> str:
    if result.status in {"empty", "error"} or not result.preview:
        return ""
    return (
        '<div class="hcs-excerpt">'
        "<h3>Source preview</h3>"
        "<p class=\"hcs-excerpt-note\">Flagged and layout-sensitive characters "
        "are shown as <span class=\"hcs-mono\">&lt;U+XXXX&gt;</span> or "
        "<span class=\"hcs-mono\">&lt;0xFF&gt;</span> markers so this page "
        "cannot be scrambled.</p>"
        f'<pre class="hcs-excerpt-body">{_esc(result.preview)}</pre></div>'
    )


def render_report_html(result: DemoResult) -> str:
    if result.status in {"empty", "error"} or not result.report:
        return ""
    return (
        '<div class="hcs-report">'
        "<h3>Text report</h3>"
        f'<pre class="hcs-report-body">{_esc(result.report.rstrip())}</pre></div>'
    )


def render_results_html(result: DemoResult) -> str:
    return (
        render_status_html(result)
        + render_table_html(result)
        + render_excerpt_html(result)
        + render_report_html(result)
    )


def render_sample_cards_html(selected_id: str | None = None) -> str:
    cards = []
    for sample in SAMPLES:
        selected = " is-selected" if sample["id"] == selected_id else ""
        cards.append(
            f'<button type="button" class="hcs-card{selected}" '
            f'data-sample="{_esc(sample["id"])}" '
            f"onclick=\"if (window.hcsPick) window.hcsPick('{_esc(sample['id'])}'); return false;\">"
            f'<span class="hcs-card-label">{_esc(sample["label"])}</span>'
            f'<span class="hcs-card-blurb">{_esc(sample["blurb"])}</span>'
            "</button>"
        )
    return (
        '<div class="hcs-samples">'
        '<p class="hcs-samples-kicker">Prepared samples</p>'
        '<p class="hcs-samples-note">These are existing test files, not '
        "instructions for producing hidden characters. Choosing one loads "
        "a sanitized preview; the scan still runs on the original file.</p>"
        f'<div class="hcs-card-grid">{"".join(cards)}</div></div>'
    )


def table_text_is_safe(table_html: str) -> list[str]:
    """Return names of forbidden raw characters if any appear in table HTML."""

    problems = []
    if "\u200b" in table_html:
        problems.append("U+200B")
    if "\u202e" in table_html:
        problems.append("U+202E")
    if "\u0430" in table_html:
        problems.append("U+0430")
    return problems
