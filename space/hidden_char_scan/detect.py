"""Detectors for hidden, bidirectional, and confusable Unicode characters.

Design notes:

* Only characters that are not printable ASCII (plus tab and newlines) are
  examined, found with one regular-expression pass. Plain ASCII text costs
  almost nothing and no per-character objects are created.
* Every string that ends up in a finding (name, why) is passed through
  :func:`safe_ascii`, so a report never contains the character it reports.
"""

from __future__ import annotations

import re
import unicodedata
from bisect import bisect_right
from collections.abc import Iterator
from dataclasses import asdict, dataclass, replace
from pathlib import PurePath

from hidden_char_scan.tables import (
    ALLOWED_CONTROLS,
    BIDI_CONTROLS,
    BIDI_MARKS,
    BLANK_LOOKALIKES,
    CJK_SCRIPTS,
    CODE_EXTENSIONS,
    CODE_NAMES,
    CONFUSABLE_TO_LATIN,
    DEPRECATED_FORMAT,
    ESCAPE_EXTENSIONS,
    GREEK_QUESTION_MARK,
    INDIC_VIRAMA_SCRIPTS,
    NAMED_INVISIBLE,
    PROSE_EXTENSIONS,
    RTL_SCRIPTS,
    SLASH_LOOKALIKES,
    UNUSUAL_SPACES,
    ZWNJ_LEGITIMATE_SCRIPTS,
    block_script,
    codepoint_label,
    fullwidth_symbol_to_ascii,
    fullwidth_to_ascii,
    is_emoji_like,
    is_fullwidth_latin,
    is_fullwidth_symbol,
    is_letter,
    is_math_alphanumeric,
    is_math_digit,
    is_noncharacter,
    is_tag_character,
    is_variation_selector,
    official_name,
    script_of,
)

SEVERITY_ORDER = {"info": 0, "medium": 1, "high": 2}

# Detector codes used in reports and tests.
CODE_BIDI = "BIDI"
CODE_INVISIBLE = "INVISIBLE"
CODE_UNUSUAL_SPACE = "UNUSUAL_SPACE"
CODE_BOM = "BOM"
CODE_TAG = "TAG"
CODE_VARIATION_SELECTOR = "VARIATION_SELECTOR"
CODE_DEPRECATED = "DEPRECATED"
CODE_CONTROL = "CONTROL"
CODE_MIXED_SCRIPT = "MIXED_SCRIPT"
CODE_CONFUSABLE = "CONFUSABLE"
CODE_BLANK = "BLANK_LOOKALIKE"
CODE_ENCODING = "ENCODING"
CODE_COMBINING = "COMBINING"
CODE_NONCHARACTER = "NONCHARACTER"
CODE_REPLACEMENT = "REPLACEMENT"
CODE_ESCAPED = "ESCAPED"

ALL_CODES = (
    CODE_BIDI,
    CODE_INVISIBLE,
    CODE_UNUSUAL_SPACE,
    CODE_BOM,
    CODE_TAG,
    CODE_VARIATION_SELECTOR,
    CODE_DEPRECATED,
    CODE_CONTROL,
    CODE_CONFUSABLE,
    CODE_MIXED_SCRIPT,
    CODE_COMBINING,
    CODE_BLANK,
    CODE_ENCODING,
    CODE_NONCHARACTER,
    CODE_REPLACEMENT,
    CODE_ESCAPED,
)

# Detectors whose characters are also reported when they are written as an
# escape sequence (\\uXXXX) in JSON, TOML, or YAML. These are the hidden and
# control characters. Lookalike letters, combining marks, unusual spaces, and
# U+FFFD are left out: written as an escape they are visible in review.
ESCAPABLE_CODES = frozenset(
    {
        CODE_BIDI,
        CODE_INVISIBLE,
        CODE_BOM,
        CODE_TAG,
        CODE_VARIATION_SELECTOR,
        CODE_DEPRECATED,
        CODE_CONTROL,
        CODE_BLANK,
        CODE_NONCHARACTER,
    }
)


def safe_ascii(value: str) -> str:
    """Return ``value`` with everything except printable ASCII as ``<U+XXXX>``."""

    out: list[str] = []
    for ch in value:
        cp = ord(ch)
        if 0x20 <= cp < 0x7F:
            out.append(ch)
        else:
            out.append(f"<U+{cp:04X}>")
    return "".join(out)


@dataclass(frozen=True)
class Finding:
    """One reported character (or mixed-script token) in a file.

    For ``ENCODING`` findings ``codepoint`` holds the raw invalid byte value
    (0x80..0xFF), not a Unicode code point.
    """

    line: int
    column: int
    code: str
    severity: str
    codepoint: int
    name: str
    why: str
    path: str | None = None
    # Sanitized snippet of the line (hidden characters shown as markers).
    context: str | None = None
    # For ``ESCAPED`` findings: the escape sequence exactly as written in the
    # file, for example ``\\u202e`` (always ASCII). ``None`` otherwise.
    escape: str | None = None

    def __post_init__(self) -> None:
        # Guarantee that report text never carries the reported character.
        object.__setattr__(self, "name", safe_ascii(self.name))
        object.__setattr__(self, "why", safe_ascii(self.why))
        if self.escape is not None:
            object.__setattr__(self, "escape", safe_ascii(self.escape))

    def label(self) -> str:
        if self.code == CODE_ENCODING:
            return f"0x{self.codepoint:02X}"
        return codepoint_label(self.codepoint)

    def to_json(self) -> dict[str, object]:
        payload = asdict(self)
        payload["codepoint"] = self.label()
        if payload["path"] is None:
            del payload["path"]
        else:
            payload["path"] = safe_ascii(payload["path"])
        if payload["context"] is None:
            del payload["context"]
        if payload["escape"] is None:
            del payload["escape"]
        return payload

    def fingerprint(self) -> str:
        """Stable ASCII identity: ``path:line:column:DETECTOR:U+XXXX`` (or ``0xNN``)."""

        return fingerprint_of(self.path, self.line, self.column, self.code, self.label())

    def with_path(self, path: str) -> Finding:
        return replace(self, path=path)

    def with_severity(self, severity: str) -> Finding:
        if severity == self.severity:
            return self
        return replace(self, severity=severity)


def fingerprint_of(
    path: str | None, line: int, column: int, detector: str, code_label: str
) -> str:
    """Build a finding fingerprint from ASCII-safe parts only.

    ``code_label`` is ``U+XXXX`` for a code point or ``0xNN`` for an invalid
    byte (``ENCODING`` findings). The path is rendered with ``<U+XXXX>``
    markers for anything outside printable ASCII and always uses ``/``.
    """

    shown = safe_ascii((path or "<input>").replace("\\", "/"))
    return f"{shown}:{line}:{column}:{detector}:{code_label}"


# --- Text indexing -------------------------------------------------------

_INTERESTING = re.compile(r"[^\x20-\x7e\t\n\r]")
_NEWLINE = re.compile(r"\r\n|\r|\n")


CONTEXT_RADIUS = 60


def context_marker(ch: str) -> str:
    """One character as printable ASCII, or a ``<U+XXXX>`` / ``<0xNN>`` marker."""

    cp = ord(ch)
    if 0x20 <= cp < 0x7F:
        return ch
    if 0xDC80 <= cp <= 0xDCFF:  # an invalid input byte kept by surrogateescape
        return f"<0x{cp - 0xDC00:02X}>"
    return f"<U+{cp:04X}>"


def _interesting(text: str) -> Iterator[int]:
    for match in _INTERESTING.finditer(text):
        yield match.start()


class _Lines:
    """Line and column lookup plus cached per-line script counts."""

    def __init__(self, text: str) -> None:
        self.text = text
        starts = [0]
        for match in _NEWLINE.finditer(text):
            starts.append(match.end())
        self.starts = starts
        self._stats: dict[int, tuple[int, int, int]] = {}

    def line_of(self, index: int) -> int:
        return bisect_right(self.starts, index)

    def locate(self, index: int) -> tuple[int, int]:
        line = self.line_of(index)
        return line, index - self.starts[line - 1] + 1

    def stats(self, line: int) -> tuple[int, int, int]:
        """Return (latin, cjk, other) letter counts for a line."""

        cached = self._stats.get(line)
        if cached is not None:
            return cached
        start = self.starts[line - 1]
        end = self.starts[line] if line < len(self.starts) else len(self.text)
        latin = cjk = other = 0
        for ch in self.text[start:end]:
            cp = ord(ch)
            if cp < 0x80:
                if ch.isalpha():
                    latin += 1
                continue
            script = script_of(cp)
            if script is None:
                continue
            if script == "Latin":
                latin += 1
            elif script in CJK_SCRIPTS:
                cjk += 1
            else:
                other += 1
        result = (latin, cjk, other)
        self._stats[line] = result
        return result


def _file_kind(path: str | None, text: str = "") -> str:
    """Return 'code', 'prose', or 'unknown' from the file name (and shebang)."""

    if path:
        name = PurePath(path).name.lower()
        suffix = PurePath(name).suffix
        if suffix == ".in":
            inner = PurePath(name[: -len(".in")]).suffix
            return "prose" if inner in PROSE_EXTENSIONS else "code"
        if suffix in CODE_EXTENSIONS:
            return "code"
        if suffix in PROSE_EXTENSIONS:
            return "prose"
        if not suffix and name in CODE_NAMES:
            return "code"
    if text.startswith("#!"):
        return "code"
    return "unknown"


# --- Character-class helpers ----------------------------------------------


def _is_ident_char(cp: int) -> bool:
    if cp == 0x5F:  # underscore
        return True
    if cp < 0x80:
        return chr(cp).isalnum()
    cat = unicodedata.category(chr(cp))
    return cat[0] in "LM" or cat == "Nd"


def _adjacent_to_identifier(text: str, index: int) -> bool:
    left = index - 1
    right = index + 1
    left_ok = left >= 0 and _is_ident_char(ord(text[left]))
    right_ok = right < len(text) and _is_ident_char(ord(text[right]))
    return left_ok or right_ok


def _is_latin_word_char(cp: int) -> bool:
    if cp == 0x5F:
        return True
    if cp < 0x80:
        return chr(cp).isalnum()
    return script_of(cp) == "Latin"


def _adjacent_to_latin_word(text: str, index: int) -> bool:
    left = index - 1
    right = index + 1
    if left >= 0 and _is_latin_word_char(ord(text[left])):
        return True
    return right < len(text) and _is_latin_word_char(ord(text[right]))


def _nearby_scripts(text: str, index: int, window: int = 80) -> set[str]:
    start = max(0, index - window)
    end = min(len(text), index + window + 1)
    scripts: set[str] = set()
    for ch in text[start:end]:
        if ord(ch) < 0x80:
            continue
        script = script_of(ord(ch))
        if script:
            scripts.add(script)
    return scripts


def _zwj_in_emoji_sequence(text: str, index: int) -> bool:
    """True if a ZWJ sits between emoji-like characters (skipping VS)."""

    def _skip(start: int, step: int) -> int | None:
        j = start
        while 0 <= j < len(text):
            cp = ord(text[j])
            if is_variation_selector(cp):
                j += step
                continue
            return cp
        return None

    left = _skip(index - 1, -1)
    right = _skip(index + 1, 1)
    if left is None or right is None:
        return False
    return is_emoji_like(left) and is_emoji_like(right)


KEYCAP_BASES = frozenset("0123456789#*")


def _vs16_in_keycap(text: str, index: int) -> bool:
    """True for U+FE0F in an emoji keycap: ``[0-9#*]`` U+FE0F U+20E3."""

    return (
        ord(text[index]) == 0xFE0F
        and index > 0
        and index + 1 < len(text)
        and text[index - 1] in KEYCAP_BASES
        and ord(text[index + 1]) == 0x20E3
    )


def _joiner_after_virama(text: str, index: int) -> bool:
    """True for ZWJ or ZWNJ directly after a virama in a Brahmic script.

    The virama is a mark with canonical combining class 9. It must follow a
    letter of the same script (marks such as a nukta may sit in between).
    This is how ZWJ and ZWNJ select half forms and explicit viramas in
    Devanagari, Bengali, and related scripts.
    """

    if index < 2:
        return False
    virama = text[index - 1]
    if unicodedata.combining(virama) != 9:
        return False
    script = block_script(ord(virama))
    if script not in INDIC_VIRAMA_SCRIPTS:
        return False
    j = index - 2
    while j >= 0 and unicodedata.category(text[j]) in ("Mn", "Mc"):
        if block_script(ord(text[j])) != script:
            return False
        j -= 1
    if j < 0:
        return False
    base = ord(text[j])
    return is_letter(base) and script_of(base) == script


def _vs_attached_to_emoji_or_symbol(text: str, index: int) -> bool:
    if index == 0:
        return False
    prev = ord(text[index - 1])
    if is_emoji_like(prev) or is_variation_selector(prev):
        return True
    return unicodedata.category(chr(prev)) in {"So", "Sk", "Sm"}


def _tag_in_emoji_tag_sequence(text: str, index: int) -> bool:
    """True if this tag character is part of a trailing emoji-tag sequence.

    A typical sequence is: pictographic base, then tag characters, then
    U+E007F CANCEL TAG. A tag is only treated as expected when a cancel tag
    ends the same run and an emoji-like base sits immediately before it.
    """

    start = index
    while start > 0 and is_tag_character(ord(text[start - 1])):
        start -= 1
    end = index
    while end + 1 < len(text) and is_tag_character(ord(text[end + 1])):
        end += 1
    if ord(text[end]) != 0xE007F or start == 0:
        return False
    base = ord(text[start - 1])
    return is_emoji_like(base) or is_variation_selector(base)


def _latin_context(lines: _Lines, index: int, kind: str) -> bool:
    """True when punctuation-like lookalikes are worth reporting here.

    In code files this is true unless the line is mostly non-Latin text. In
    prose it is true only on lines that are clearly Latin-dominant, so
    ordinary Greek, Russian, or CJK punctuation stays quiet.
    """

    latin, cjk, other = lines.stats(lines.line_of(index))
    nonlatin = cjk + other
    if kind == "code":
        return not nonlatin > latin
    return latin >= 2 and latin >= 2 * nonlatin


# --- Combining marks ------------------------------------------------------

_MARK_CATEGORIES = frozenset({"Mn", "Me", "Mc"})


def _combining_finding(
    text: str, index: int, lines: _Lines, *, kind: str, strict: bool
) -> tuple[str, str] | None:
    """Decide whether a combining mark is reportable.

    Returns ``(severity, why)`` or ``None``. Marks on a non-Latin letter are
    part of that script's normal orthography and are never reported.
    """

    cp = ord(text[index])
    j = index - 1
    while j >= 0:
        c = ord(text[j])
        if unicodedata.category(chr(c)) in _MARK_CATEGORIES or is_variation_selector(c):
            j -= 1
            continue
        break
    base_cp = ord(text[j]) if j >= 0 else None
    if base_cp in (0x0A, 0x0D):
        base_cp = None

    if base_cp is not None:
        if cp == 0x20E3 and (chr(base_cp) in "0123456789#*" or is_emoji_like(base_cp)):
            return None  # keycap sequence
        if is_emoji_like(base_cp):
            return None
        if is_letter(base_cp) and script_of(base_cp) != "Latin":
            return None  # normal orthography of another script

    if base_cp is not None:
        cluster = text[j : index + 1]
        composes = len(unicodedata.normalize("NFC", cluster)) == 1
        where = f"after {safe_ascii(chr(base_cp))!r}"
    else:
        composes = False
        where = "with no base character before it"

    if kind == "code":
        severity = "high" if strict else "medium"
        if composes:
            why = (
                f"Combining mark {where} in a source or config file. It "
                "composes to a normal letter but is not a plain ASCII character."
            )
        else:
            why = (
                f"Combining mark {where} that does not compose to a normal "
                "letter. It is easy to miss in review."
            )
    elif composes:
        severity = "medium" if strict else "info"
        why = (
            f"Combining mark {where} in running text. It composes to a normal "
            "accented letter, which is common in decomposed (NFD) text."
        )
    else:
        severity = "medium"
        why = (
            f"Combining mark {where} that does not compose to a normal letter."
        )
    return severity, why


# --- Character pass -------------------------------------------------------


def _scan_characters(
    text: str,
    lines: _Lines,
    *,
    kind: str,
    strict: bool,
    positions: list[int] | None = None,
) -> list[Finding]:
    out: list[Finding] = []

    for index in _interesting(text) if positions is None else positions:
        ch = text[index]
        cp = ord(ch)
        cat = unicodedata.category(ch)
        # Ordinary letters of any script are handled by the token pass.
        if cat[0] == "L" and cp not in BLANK_LOOKALIKES:
            continue

        def mk(
            code: str,
            severity: str,
            why: str,
            name: str | None = None,
            *,
            _index: int = index,
            _cp: int = cp,
        ) -> Finding:
            line, column = lines.locate(_index)
            return Finding(
                line, column, code, severity, _cp, name or official_name(_cp), why
            )

        # Bytes that were not valid UTF-8 (decoded with surrogateescape).
        if 0xDC80 <= cp <= 0xDCFF:
            byte = cp - 0xDC00
            out.append(
                Finding(
                    *lines.locate(index),
                    CODE_ENCODING,
                    "high" if strict else "medium",
                    byte,
                    f"INVALID UTF-8 BYTE 0x{byte:02X}",
                    f"Byte 0x{byte:02X} is not valid UTF-8 here. The file is not "
                    "clean UTF-8; the text around it was still scanned.",
                )
            )
            continue
        if cat == "Cs":
            out.append(
                mk(
                    CODE_CONTROL,
                    "medium",
                    "Lone surrogate code point, which is not valid text.",
                    "LONE SURROGATE",
                )
            )
            continue

        if cp == 0xFEFF:
            if index == 0:
                out.append(
                    mk(
                        CODE_BOM,
                        "medium" if strict else "info",
                        "UTF-8 byte order mark at the start of the file. "
                        "Harmless in many tools, but some parsers treat it as data.",
                        "BYTE ORDER MARK",
                    )
                )
            else:
                out.append(
                    mk(
                        CODE_BOM,
                        "high",
                        "U+FEFF appears after the start of the file, so it is "
                        "not a byte order mark. It is invisible and can split tokens.",
                        "ZERO WIDTH NO-BREAK SPACE",
                    )
                )
            continue

        if is_noncharacter(cp):
            out.append(
                mk(
                    CODE_NONCHARACTER,
                    "high" if (kind == "code" or strict) else "medium",
                    "Unicode noncharacter. It is reserved for internal use "
                    "and should not appear in exchanged text.",
                    "NONCHARACTER",
                )
            )
            continue

        if cp == 0xFFFD:
            out.append(
                mk(
                    CODE_REPLACEMENT,
                    "medium" if (kind == "code" or strict) else "info",
                    "Replacement character. Text was probably damaged by an "
                    "earlier encoding or decoding step.",
                )
            )
            continue

        if cp in BIDI_CONTROLS:
            out.append(
                mk(
                    CODE_BIDI,
                    "high",
                    "Bidirectional control character. It can change the visual "
                    "order of text on a line, so the file may not read the way "
                    "it looks.",
                    BIDI_CONTROLS[cp],
                )
            )
            continue

        if cp in DEPRECATED_FORMAT:
            out.append(
                mk(
                    CODE_DEPRECATED,
                    "high",
                    "Deprecated format control. It should not appear in new text.",
                    DEPRECATED_FORMAT[cp],
                )
            )
            continue

        if is_tag_character(cp):
            if _tag_in_emoji_tag_sequence(text, index):
                if strict:
                    out.append(
                        mk(
                            CODE_TAG,
                            "info",
                            "Tag character in an emoji tag sequence. Reported "
                            "in strict mode for review.",
                        )
                    )
            else:
                out.append(
                    mk(
                        CODE_TAG,
                        "high",
                        "Unexpected Unicode tag character. These are invisible "
                        "in most editors.",
                    )
                )
            continue

        if is_variation_selector(cp):
            if _vs16_in_keycap(text, index):
                if strict:
                    out.append(
                        mk(
                            CODE_VARIATION_SELECTOR,
                            "info",
                            "Variation selector in an emoji keycap sequence "
                            "(digit, # or *, then U+20E3), which is a normal "
                            "use. Reported in strict mode for review.",
                        )
                    )
            elif _vs_attached_to_emoji_or_symbol(text, index):
                if strict:
                    out.append(
                        mk(
                            CODE_VARIATION_SELECTOR,
                            "info",
                            "Variation selector after a symbol or emoji. "
                            "Reported in strict mode for review.",
                        )
                    )
            else:
                out.append(
                    mk(
                        CODE_VARIATION_SELECTOR,
                        "medium",
                        "Variation selector that is not attached to a symbol "
                        "or emoji. It is invisible and can sit after an "
                        "ordinary letter.",
                    )
                )
            continue

        if cp in BLANK_LOOKALIKES:
            out.append(
                mk(
                    CODE_BLANK,
                    "high",
                    "Character that looks like a blank or space in many "
                    "fonts, but is not a space.",
                    BLANK_LOOKALIKES[cp],
                )
            )
            continue

        if cp in BIDI_MARKS:
            if _nearby_scripts(text, index) & RTL_SCRIPTS:
                severity = "medium" if strict else "info"
                why = (
                    "Bidirectional mark near right-to-left text, which is a "
                    "common typographic use. Review if it was not intentional."
                )
            else:
                severity = "medium"
                why = (
                    "Bidirectional mark in text that does not appear to use a "
                    "right-to-left script. It is invisible and may be "
                    "unintentional."
                )
            out.append(mk(CODE_BIDI, severity, why, BIDI_MARKS[cp]))
            continue

        if cp in UNUSUAL_SPACES:
            in_word = _adjacent_to_latin_word(text, index)
            severity = "medium" if (in_word or kind == "code" or strict) else "info"
            out.append(
                mk(
                    CODE_UNUSUAL_SPACE,
                    severity,
                    "Non-ordinary space character. It can be hard to see in a "
                    "review and may split or join tokens.",
                    UNUSUAL_SPACES[cp],
                )
            )
            continue

        if cp == 0x200D:  # ZWJ
            if _joiner_after_virama(text, index):
                severity = "medium" if strict else "info"
                why = (
                    "Zero-width joiner after a virama, which is a normal way "
                    "to request a half form or conjunct in Indic scripts. "
                    "Reported at low severity."
                )
            elif _zwj_in_emoji_sequence(text, index):
                severity = "medium" if strict else "info"
                why = (
                    "Zero-width joiner in an emoji sequence, which is a normal "
                    "use. Reported at low severity so it does not drown out "
                    "other findings."
                )
            else:
                severity = (
                    "high"
                    if (kind == "code" or strict or not _nearby_scripts(text, index))
                    else "medium"
                )
                why = (
                    "Zero-width joiner that is not part of an emoji sequence. "
                    "It is invisible and can join or split graphemes."
                )
            out.append(mk(CODE_INVISIBLE, severity, why, "ZERO WIDTH JOINER"))
            continue

        if cp == 0x200C:  # ZWNJ
            if _joiner_after_virama(text, index):
                severity = "medium" if strict else "info"
                why = (
                    "Zero-width non-joiner after a virama, which is a normal "
                    "way to request an explicit virama form in Indic scripts. "
                    "Reported at low severity."
                )
            elif _nearby_scripts(text, index) & ZWNJ_LEGITIMATE_SCRIPTS:
                severity = "medium" if strict else "info"
                why = (
                    "Zero-width non-joiner near a script that commonly uses it "
                    "in ordinary typography. Review if it was not intentional."
                )
            else:
                severity = "high" if kind == "code" else "medium"
                why = (
                    "Zero-width non-joiner in text that does not appear to use "
                    "a script that normally needs it. It is invisible."
                )
            out.append(mk(CODE_INVISIBLE, severity, why, "ZERO WIDTH NON-JOINER"))
            continue

        if cp == 0x00AD:  # soft hyphen
            in_ident = _adjacent_to_identifier(text, index)
            if kind == "code":
                severity = "medium"
                why = (
                    "Soft hyphen in a source or config file. It is often "
                    "invisible and can split an identifier."
                )
            elif in_ident:
                severity = "medium" if strict else "info"
                why = (
                    "Soft hyphen in running text. This can be a normal "
                    "optional hyphen; review if it was not intentional."
                )
            else:
                severity = "medium"
                why = (
                    "Soft hyphen that is not between letters, which is an "
                    "unusual place for optional hyphenation."
                )
            out.append(mk(CODE_INVISIBLE, severity, why, "SOFT HYPHEN"))
            continue

        if cp in NAMED_INVISIBLE or cat == "Cf":
            severity = "high"
            if kind == "prose" and cp == 0x2060:
                severity = "medium"
            out.append(
                mk(
                    CODE_INVISIBLE,
                    severity,
                    "Invisible or format character. It does not display in "
                    "most editors and can change tokenization.",
                    NAMED_INVISIBLE.get(cp),
                )
            )
            continue

        if cp in (0x2028, 0x2029):
            out.append(
                mk(
                    CODE_CONTROL,
                    "medium",
                    "Unicode line or paragraph separator. It may break a "
                    "logical line without looking like an ordinary newline.",
                )
            )
            continue

        if cat == "Cc" and cp not in ALLOWED_CONTROLS:
            out.append(
                mk(
                    CODE_CONTROL,
                    "medium",
                    "Unexpected control character (other than tab or a normal "
                    "newline).",
                )
            )
            continue

        # Curated lookalike punctuation, digits, and slashes.
        lookalike: str | None = None
        if cp == GREEK_QUESTION_MARK:
            if _latin_context(lines, index, kind):
                lookalike = ";"
        elif is_fullwidth_symbol(cp):
            if _latin_context(lines, index, kind):
                lookalike = fullwidth_symbol_to_ascii(cp)
        elif cp in SLASH_LOOKALIKES:
            if kind == "code":
                lookalike = "/"
        if lookalike is not None:
            out.append(
                mk(
                    CODE_CONFUSABLE,
                    "high" if strict else "medium",
                    f"Character that looks like ASCII {lookalike!r} in many "
                    "fonts but is a different code point.",
                )
            )
            continue

        if cat in ("Mn", "Me"):
            decision = _combining_finding(text, index, lines, kind=kind, strict=strict)
            if decision is not None:
                out.append(mk(CODE_COMBINING, decision[0], decision[1]))
            continue

    return out


# --- Token pass (confusable and mixed-script letters) ----------------------


def _token_preview(text: str, start: int, end: int) -> str:
    raw = safe_ascii(text[start:end])
    if len(raw) > 48:
        return raw[:45] + "..."
    return raw


def _analyze_token(
    text: str,
    start: int,
    end: int,
    lines: _Lines,
    *,
    kind: str,
    strict: bool,
) -> list[Finding]:
    findings: list[Finding] = []
    letters: list[int] = []
    scripts_present: set[str] = set()
    has_ascii_digit = False
    for i in range(start, end):
        cp = ord(text[i])
        if is_letter(cp):
            letters.append(i)
            scripts_present.add(script_of(cp) or "Other")
        elif 0x30 <= cp <= 0x39:
            has_ascii_digit = True

    has_latin = "Latin" in scripts_present
    non_cjk_other = scripts_present - CJK_SCRIPTS - {"Latin"}
    severity = "high" if strict else "medium"
    preview = _token_preview(text, start, end)
    flagged: set[int] = set()

    def add(i: int, code: str, why: str) -> None:
        line, column = lines.locate(i)
        cp = ord(text[i])
        findings.append(
            Finding(line, column, code, severity, cp, official_name(cp), why)
        )
        flagged.add(i)

    for i in letters:
        cp = ord(text[i])
        fullwidth = is_fullwidth_latin(cp)
        math = is_math_alphanumeric(cp)
        if cp not in CONFUSABLE_TO_LATIN and not fullwidth and not math:
            continue
        script = script_of(cp) or "Other"
        if not has_latin and not fullwidth and not math:
            # An all-lookalike token is only suspicious on a Latin-dominant line.
            latin, _cjk, other = lines.stats(lines.line_of(i))
            if not (latin >= 2 and latin >= 2 * other):
                continue
        if math:
            why = (
                "Mathematical alphanumeric letter. It can look like an "
                "ordinary Latin character in many fonts."
            )
        elif fullwidth:
            why = (
                "Fullwidth Latin letter that looks like ASCII "
                f"{fullwidth_to_ascii(cp)!r}."
            )
        else:
            why = (
                f"{script} letter that looks like Latin "
                f"{CONFUSABLE_TO_LATIN[cp]!r} in many fonts, inside the token "
                f"{preview!r}."
            )
        add(i, CODE_CONFUSABLE, why)

    # Mathematical digits are Nd, not letters, so they need their own check.
    if has_latin or has_ascii_digit or kind == "code":
        for i in range(start, end):
            if is_math_digit(ord(text[i])):
                add(
                    i,
                    CODE_CONFUSABLE,
                    "Mathematical digit that looks like an ASCII digit in "
                    f"many fonts, inside the token {preview!r}.",
                )

    if has_latin and non_cjk_other:
        for i in letters:
            cp = ord(text[i])
            script = script_of(cp) or "Other"
            if script in CJK_SCRIPTS or script == "Latin" or i in flagged:
                continue
            add(
                i,
                CODE_MIXED_SCRIPT,
                f"Mixed-script token {preview!r}: {script} letter inside an "
                "otherwise Latin word or identifier.",
            )

    return findings


def _scan_tokens(
    text: str, lines: _Lines, *, kind: str, strict: bool
) -> list[Finding]:
    findings: list[Finding] = []
    covered_until = -1
    length = len(text)
    for index in _interesting(text):
        if index < covered_until:
            continue
        if not _is_ident_char(ord(text[index])):
            continue
        start = index
        while start > 0 and _is_ident_char(ord(text[start - 1])):
            start -= 1
        end = index + 1
        while end < length and _is_ident_char(ord(text[end])):
            end += 1
        covered_until = end
        findings.extend(
            _analyze_token(text, start, end, lines, kind=kind, strict=strict)
        )
    return findings


# --- Escape pass (JSON, TOML, YAML) ----------------------------------------

_ESCAPE_BODY = re.compile(r"u([0-9A-Fa-f]{4})|U([0-9A-Fa-f]{8})")
_LOW_SURROGATE_ESCAPE = re.compile(r"\\u([dD][c-fC-F][0-9A-Fa-f]{2})")


def escape_scope(name: str | None) -> bool:
    """True if ``name`` is a JSON, TOML, or YAML file (escape sequences are scanned)."""

    if not name:
        return False
    return PurePath(name).suffix.lower() in ESCAPE_EXTENSIONS


def _find_escapes(text: str) -> Iterator[tuple[int, int, int]]:
    """Yield ``(start, end, code point)`` for each ``\\u``/``\\U`` escape.

    A backslash only starts an escape when it is not itself escaped, so
    ``\\\\u202e`` (an escaped backslash, then ``u202e``) is not an escape.
    A JSON surrogate pair (``\\uD83D\\uDE00``) is one escape. A lone surrogate
    is yielded with its surrogate value. Values above U+10FFFF are ignored.
    """

    length = len(text)
    i = text.find("\\")
    while i >= 0:
        j = i
        while j < length and text[j] == "\\":
            j += 1
        if (j - i) % 2 == 1:
            match = _ESCAPE_BODY.match(text, j)
            if match is not None:
                cp = int(match.group(1) or match.group(2), 16)
                end = match.end()
                if 0xD800 <= cp <= 0xDBFF:
                    low = _LOW_SURROGATE_ESCAPE.match(text, end)
                    if low is not None:
                        lo = int(low.group(1), 16)
                        cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00)
                        end = low.end()
                if cp <= 0x10FFFF:
                    yield j - 1, end, cp
                j = end
        i = text.find("\\", j)


def _needs_check(cp: int) -> bool:
    """Escapes for plain ASCII, tab, and newlines can never be a finding."""

    return cp >= 0x7F or (cp < 0x20 and cp not in ALLOWED_CONTROLS)


def _scan_escapes(text: str, lines: _Lines, *, kind: str, strict: bool) -> list[Finding]:
    """Report escape sequences that stand for a character this tool flags.

    Each escape is checked with the same rules as the character it stands
    for: the escape is replaced by that character in a private copy of the
    text (escapes for ASCII and newlines are left as written, so line
    numbers do not move), the character pass runs on just those positions,
    and each result is reported as its own ``ESCAPED`` finding at the
    escape's location in the file. The copy is never returned or printed,
    and a run of escapes is never joined into a message.
    """

    escapes = [e for e in _find_escapes(text) if _needs_check(e[2])]
    if not escapes:
        return []
    pieces: list[str] = []
    positions: list[int] = []
    by_position: dict[int, tuple[int, int, int]] = {}
    lone: list[tuple[int, int, int]] = []
    pos = 0
    size = 0
    for start, end, cp in escapes:
        if 0xD800 <= cp <= 0xDFFF:
            lone.append((start, end, cp))
            continue
        chunk = text[pos:start]
        pieces.append(chunk)
        size += len(chunk)
        pieces.append(chr(cp))
        positions.append(size)
        by_position[size] = (start, end, cp)
        size += 1
        pos = end
    pieces.append(text[pos:])
    shadow = "".join(pieces)
    shadow_lines = _Lines(shadow)

    out: list[Finding] = []

    def escaped(start: int, end: int, cp: int, severity: str, code: str, name: str) -> Finding:
        literal = text[start:end]
        line, column = lines.locate(start)
        return Finding(
            line,
            column,
            CODE_ESCAPED,
            severity,
            cp,
            name,
            f"Escape sequence {literal} in the file text stands for "
            f"{codepoint_label(cp)}, which is reported as {code} when it is "
            "written directly. A program that reads this file gets the real "
            "character.",
            escape=literal,
        )

    for finding in _scan_characters(
        shadow, shadow_lines, kind=kind, strict=strict, positions=positions
    ):
        if finding.code not in ESCAPABLE_CODES:
            continue
        index = shadow_lines.starts[finding.line - 1] + finding.column - 1
        start, end, cp = by_position[index]
        out.append(escaped(start, end, cp, finding.severity, finding.code, finding.name))
    for start, end, cp in lone:
        out.append(
            escaped(
                start,
                end,
                cp,
                "high" if strict else "medium",
                CODE_CONTROL,
                "LONE SURROGATE",
            )
        )
    return out


def analyze_text(
    text: str,
    *,
    path: str | None = None,
    strict: bool = False,
    name_hint: str | None = None,
) -> list[Finding]:
    """Return findings for a Unicode string, in file order.

    ``path`` is used to choose code-vs-prose severity and to stamp each
    finding. Pass a filename when scanning a real file. ``name_hint`` only
    selects the code-vs-prose profile (for text that has no real path); it
    is never copied into the findings. Lone surrogates in
    U+DC80..U+DCFF are treated as invalid input bytes (see ``ENCODING``).
    For a JSON, TOML, or YAML name, ``\\uXXXX`` escapes that stand for a
    flagged character are reported too (``ESCAPED``).
    """

    lines = _Lines(text)
    kind = _file_kind(name_hint or path, text)
    findings = _scan_characters(text, lines, kind=kind, strict=strict)
    findings.extend(_scan_tokens(text, lines, kind=kind, strict=strict))
    if escape_scope(name_hint or path):
        findings.extend(_scan_escapes(text, lines, kind=kind, strict=strict))
    findings.sort(key=lambda f: (f.line, f.column, SEVERITY_ORDER.get(f.severity, 0)))
    if path:
        findings = [f.with_path(path) for f in findings]
    return findings


def attach_context(findings: list[Finding], text: str) -> list[Finding]:
    """Return findings with a sanitized snippet of their line attached.

    The snippet is the line around the finding (at most about 120 characters)
    with everything outside printable ASCII shown as ``<U+XXXX>`` or, for an
    invalid input byte, ``<0xNN>``. It never contains the raw character.
    """

    if not findings:
        return []
    lines = _Lines(text)
    out: list[Finding] = []
    for finding in findings:
        start = lines.starts[finding.line - 1]
        end = (
            lines.starts[finding.line]
            if finding.line < len(lines.starts)
            else len(text)
        )
        row = text[start:end].rstrip("\r\n")
        index = max(finding.column - 1, 0)
        lo = max(0, index - CONTEXT_RADIUS)
        hi = min(len(row), index + CONTEXT_RADIUS + 1)
        snippet = "".join(context_marker(ch) for ch in row[lo:hi])
        if lo > 0:
            snippet = "..." + snippet
        if hi < len(row):
            snippet += "..."
        out.append(replace(finding, context=snippet))
    return out


def filter_findings(
    findings: list[Finding],
    *,
    allowed_codepoints: set[int] | None = None,
) -> list[Finding]:
    """Drop findings whose code point is allow-listed.

    ``ENCODING`` findings carry a byte value, not a code point, and cannot be
    allow-listed by code point (use an allowed path instead).
    """

    if not allowed_codepoints:
        return list(findings)
    return [
        f
        for f in findings
        if f.code == CODE_ENCODING or f.codepoint not in allowed_codepoints
    ]
