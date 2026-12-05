"""Detector catalog: one place for codes and their one-line descriptions."""

from __future__ import annotations

from hidden_char_scan.detect import (
    CODE_BIDI,
    CODE_BLANK,
    CODE_BOM,
    CODE_COMBINING,
    CODE_CONFUSABLE,
    CODE_CONTROL,
    CODE_DEPRECATED,
    CODE_ENCODING,
    CODE_ESCAPED,
    CODE_INVISIBLE,
    CODE_MIXED_SCRIPT,
    CODE_NONCHARACTER,
    CODE_REPLACEMENT,
    CODE_TAG,
    CODE_UNUSUAL_SPACE,
    CODE_VARIATION_SELECTOR,
)

DETECTORS: tuple[tuple[str, str], ...] = (
    (CODE_BIDI, "bidirectional controls (overrides, embeddings, isolates, marks)"),
    (CODE_INVISIBLE, "invisible or format characters (ZWSP, ZWJ, soft hyphen, ...)"),
    (CODE_UNUSUAL_SPACE, "non-ordinary spaces (NBSP, thin space, ideographic space, ...)"),
    (CODE_BOM, "byte order mark (info at start of file; higher later in the file)"),
    (CODE_TAG, "unexpected Unicode tag characters"),
    (CODE_VARIATION_SELECTOR, "variation selectors not attached to a symbol or emoji"),
    (CODE_DEPRECATED, "deprecated format controls"),
    (
        CODE_CONTROL,
        "unexpected C0/C1 controls, line/paragraph separators, lone surrogates",
    ),
    (CODE_CONFUSABLE, "lookalike letters, digits, punctuation, or slashes (curated list)"),
    (CODE_MIXED_SCRIPT, "mixed-script tokens (Latin plus another letter script)"),
    (CODE_COMBINING, "combining marks on Latin letters, digits, or with no base"),
    (CODE_BLANK, "characters that look like a blank but are not a space"),
    (CODE_ENCODING, "bytes that are not valid UTF-8 (reported as 0xNN, not a code point)"),
    (CODE_NONCHARACTER, "Unicode noncharacters (U+FDD0..U+FDEF, U+nFFFE, U+nFFFF)"),
    (CODE_REPLACEMENT, "U+FFFD replacement character (earlier decoding damage)"),
    (
        CODE_ESCAPED,
        "JSON/TOML/YAML escape (\\uXXXX) for a character one of the above would flag",
    ),
)

DETECTOR_CODES: tuple[str, ...] = tuple(code for code, _ in DETECTORS)
