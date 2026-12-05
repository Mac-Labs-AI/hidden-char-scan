"""Baseline files: a record of known, accepted findings.

A baseline lets a team adopt the scanner on a tree that already contains
reviewed findings (for example a legitimate no-break space or an emoji joiner)
and fail only on *new* ones. It is not a way to hide findings: every entry is
a visible, reviewable line in a JSON file, a changed position makes the entry
stop matching, and the report says how many findings were baselined and how
many entries are stale.

A fingerprint is ``path:line:column:DETECTOR:CODE`` where ``CODE`` is
``U+XXXX`` for a code point, or ``0xNN`` for the ``ENCODING`` detector, which
reports a raw byte value (0x80..0xFF) and not a code point. The file never
contains a raw hidden character: paths are written with ``<U+XXXX>`` markers
for anything outside printable ASCII.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from hidden_char_scan.detect import Finding, fingerprint_of, safe_ascii

BASELINE_VERSION = 1
BASELINE_TOOL = "hidden-char-scan"


class BaselineError(ValueError):
    """The baseline file is missing, unreadable, or not a baseline."""


@dataclass
class BaselineStats:
    suppressed: int = 0
    stale: int = 0
    entries: int = 0


@dataclass
class Baseline:
    fingerprints: set[str] = field(default_factory=set)

    def apply(self, findings: list[Finding]) -> tuple[list[Finding], BaselineStats]:
        """Return (findings not in the baseline, statistics)."""

        kept: list[Finding] = []
        matched: set[str] = set()
        suppressed = 0
        for finding in findings:
            key = finding.fingerprint()
            if key in self.fingerprints:
                matched.add(key)
                suppressed += 1
            else:
                kept.append(finding)
        stats = BaselineStats(
            suppressed=suppressed,
            stale=len(self.fingerprints - matched),
            entries=len(self.fingerprints),
        )
        return kept, stats


def _entry_fingerprint(entry: object, index: int) -> str:
    if not isinstance(entry, dict):
        raise BaselineError(f"baseline entry {index} is not an object")
    try:
        path = entry["path"]
        line = entry["line"]
        column = entry["column"]
        detector = entry["detector"]
        code = entry["code"]
    except KeyError as exc:
        raise BaselineError(f"baseline entry {index} is missing {exc.args[0]!r}") from exc
    if (
        not isinstance(path, str)
        or not isinstance(detector, str)
        or not isinstance(code, str)
        or isinstance(line, bool)
        or isinstance(column, bool)
        or not isinstance(line, int)
        or not isinstance(column, int)
    ):
        raise BaselineError(f"baseline entry {index} has a field of the wrong type")
    return fingerprint_of(path, line, column, detector, code)


def load_baseline(path: Path) -> Baseline:
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise BaselineError(f"cannot read baseline {safe_ascii(str(path))}: {safe_ascii(str(exc.strerror or exc))}") from exc
    except UnicodeDecodeError as exc:
        raise BaselineError(f"baseline {safe_ascii(str(path))} is not valid UTF-8") from exc
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise BaselineError(f"baseline {safe_ascii(str(path))} is not valid JSON: {safe_ascii(exc.msg)}") from exc
    if (
        not isinstance(data, dict)
        or data.get("tool") != BASELINE_TOOL
        or data.get("version") != BASELINE_VERSION
        or not isinstance(data.get("entries"), list)
    ):
        raise BaselineError(
            f"{safe_ascii(str(path))} is not a version {BASELINE_VERSION} hidden-char-scan baseline"
        )
    return Baseline({_entry_fingerprint(e, i) for i, e in enumerate(data["entries"], 1)})


def baseline_payload(findings: list[Finding]) -> dict[str, object]:
    seen: set[str] = set()
    entries: list[dict[str, object]] = []
    for finding in findings:
        key = finding.fingerprint()
        if key in seen:
            continue
        seen.add(key)
        entries.append(
            {
                "path": key.rsplit(":", 4)[0],
                "line": finding.line,
                "column": finding.column,
                "detector": finding.code,
                "code": finding.label(),
            }
        )
    entries.sort(key=lambda e: (e["path"], e["line"], e["column"], e["detector"], e["code"]))
    return {
        "tool": BASELINE_TOOL,
        "version": BASELINE_VERSION,
        "note": (
            "Known, accepted findings. Not a way to hide new ones: an entry stops "
            "matching when its path, line, column, detector, or code changes. "
            "Review this file like code."
        ),
        "entries": entries,
    }


def write_baseline(path: Path, findings: list[Finding]) -> int:
    """Write a baseline for ``findings`` and return the number of entries."""

    payload = baseline_payload(findings)
    text = json.dumps(payload, indent=2, ensure_ascii=True) + "\n"
    try:
        path.write_text(text, encoding="utf-8")
    except OSError as exc:
        raise BaselineError(
            f"cannot write baseline {safe_ascii(str(path))}: {safe_ascii(str(exc.strerror or exc))}"
        ) from exc
    return len(payload["entries"])  # type: ignore[arg-type]
