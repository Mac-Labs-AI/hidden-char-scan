"""Unicode tables and small helpers used by the detectors.

Built from well-known Unicode blocks and a curated confusable list so the
package can stay on the standard library (unicodedata) without shipping a
full UTS #39 database.
"""

from __future__ import annotations

import unicodedata
from functools import lru_cache

# --- Bidirectional controls (always high severity) ---
# Marks (LRM/RLM/ALM) are handled separately; they have legitimate uses
# in bidirectional prose.
BIDI_CONTROLS: dict[int, str] = {
    0x202A: "LEFT-TO-RIGHT EMBEDDING",
    0x202B: "RIGHT-TO-LEFT EMBEDDING",
    0x202C: "POP DIRECTIONAL FORMATTING",
    0x202D: "LEFT-TO-RIGHT OVERRIDE",
    0x202E: "RIGHT-TO-LEFT OVERRIDE",
    0x2066: "LEFT-TO-RIGHT ISOLATE",
    0x2067: "RIGHT-TO-LEFT ISOLATE",
    0x2068: "FIRST STRONG ISOLATE",
    0x2069: "POP DIRECTIONAL ISOLATE",
}

BIDI_MARKS: dict[int, str] = {
    0x200E: "LEFT-TO-RIGHT MARK",
    0x200F: "RIGHT-TO-LEFT MARK",
    0x061C: "ARABIC LETTER MARK",
}

# Deprecated format controls (Unicode has deprecated these).
DEPRECATED_FORMAT: dict[int, str] = {
    0x206A: "INHIBIT SYMMETRIC SWAPPING",
    0x206B: "ACTIVATE SYMMETRIC SWAPPING",
    0x206C: "INHIBIT ARABIC FORM SHAPING",
    0x206D: "ACTIVATE ARABIC FORM SHAPING",
    0x206E: "NATIONAL DIGIT SHAPES",
    0x206F: "NOMINAL DIGIT SHAPES",
}

# Invisible math operators (Cf).
INVISIBLE_MATH: dict[int, str] = {
    0x2061: "FUNCTION APPLICATION",
    0x2062: "INVISIBLE TIMES",
    0x2063: "INVISIBLE SEPARATOR",
    0x2064: "INVISIBLE PLUS",
}

# Format / invisible characters we call out by name. Others in category Cf
# are still reported via the generic format-character path.
NAMED_INVISIBLE: dict[int, str] = {
    0x00AD: "SOFT HYPHEN",
    0x034F: "COMBINING GRAPHEME JOINER",
    0x180E: "MONGOLIAN VOWEL SEPARATOR",
    0x200B: "ZERO WIDTH SPACE",
    0x200C: "ZERO WIDTH NON-JOINER",
    0x200D: "ZERO WIDTH JOINER",
    0x2060: "WORD JOINER",
    0xFEFF: "ZERO WIDTH NO-BREAK SPACE",  # BOM when at start of file
    0xFFF9: "INTERLINEAR ANNOTATION ANCHOR",
    0xFFFA: "INTERLINEAR ANNOTATION SEPARATOR",
    0xFFFB: "INTERLINEAR ANNOTATION TERMINATOR",
}
NAMED_INVISIBLE.update(INVISIBLE_MATH)

# Unusual space separators (category Zs except ordinary ASCII space).
UNUSUAL_SPACES: dict[int, str] = {
    0x00A0: "NO-BREAK SPACE",
    0x1680: "OGHAM SPACE MARK",
    0x2000: "EN QUAD",
    0x2001: "EM QUAD",
    0x2002: "EN SPACE",
    0x2003: "EM SPACE",
    0x2004: "THREE-PER-EM SPACE",
    0x2005: "FOUR-PER-EM SPACE",
    0x2006: "SIX-PER-EM SPACE",
    0x2007: "FIGURE SPACE",
    0x2008: "PUNCTUATION SPACE",
    0x2009: "THIN SPACE",
    0x200A: "HAIR SPACE",
    0x202F: "NARROW NO-BREAK SPACE",
    0x205F: "MEDIUM MATHEMATICAL SPACE",
    0x3000: "IDEOGRAPHIC SPACE",
}

# Letter-like characters that render like a blank in many fonts.
BLANK_LOOKALIKES: dict[int, str] = {
    0x2800: "BRAILLE PATTERN BLANK",
    0x115F: "HANGUL CHOSEONG FILLER",
    0x1160: "HANGUL JUNGSEONG FILLER",
    0x3164: "HANGUL FILLER",
    0xFFA0: "HALFWIDTH HANGUL FILLER",
}

# Allowed ordinary whitespace / line endings; never flagged as CONTROL.
ALLOWED_CONTROLS = frozenset({0x09, 0x0A, 0x0D})  # tab, LF, CR

# Scripts that commonly use ZWNJ (and sometimes ZWJ) in ordinary typography.
ZWNJ_LEGITIMATE_SCRIPTS = frozenset(
    {
        "Arabic",
        "Hebrew",
        "Syriac",
        "Thaana",
        "Devanagari",
        "Bengali",
        "Gurmukhi",
        "Gujarati",
        "Oriya",
        "Tamil",
        "Telugu",
        "Kannada",
        "Malayalam",
        "Sinhala",
        "Myanmar",
        "Khmer",
        "Mongolian",
    }
)

RTL_SCRIPTS = frozenset(
    {
        "Arabic",
        "Hebrew",
        "Syriac",
        "Thaana",
        "Nko",
        "Adlam",
        "Mandaic",
        "Samaritan",
        "Phoenician",
        "Lydian",
    }
)

# Scripts whose letters are frequently mixed into Latin tokens as lookalikes.
CONFUSABLE_SCRIPTS = frozenset(
    {"Cyrillic", "Greek", "Coptic", "Cherokee", "Armenian"}
)

# Scripts that commonly appear next to Latin in legitimate identifiers or
# technical prose and are not treated as mixed-script findings.
CJK_SCRIPTS = frozenset(
    {"Han", "Hiragana", "Katakana", "Hangul", "Bopomofo"}
)

# Curated map of letters that closely resemble a Latin letter.
# Value is the Latin lookalike (a single ASCII or Latin character).
CONFUSABLE_TO_LATIN: dict[int, str] = {}


def _confusables(pairs: list[tuple[str, str]]) -> None:
    """Map each source character to the Latin lookalike of matching case.

    If ``latin`` is a single character, every character in ``src`` maps to
    it. If ``src`` and ``latin`` are the same length, they are paired
    one-to-one (use this for upper+lower pairs such as ``Аа`` / ``Aa``).
    """

    for src, latin in pairs:
        if len(src) == len(latin) and len(src) > 1:
            for left, right in zip(src, latin, strict=True):
                CONFUSABLE_TO_LATIN[ord(left)] = right
        else:
            for ch in src:
                CONFUSABLE_TO_LATIN[ord(ch)] = latin


_confusables(
    [
        # Cyrillic
        ("Аа", "Aa"),
        ("В", "B"),
        ("Сс", "Cc"),
        ("Ее", "Ee"),
        ("Н", "H"),
        ("Іі", "Ii"),
        ("Јј", "Jj"),
        ("Кк", "Kk"),
        ("М", "M"),
        ("Оо", "Oo"),
        ("Рр", "Pp"),
        ("Ѕѕ", "Ss"),
        ("Т", "T"),
        ("Хх", "Xx"),
        ("Уу", "Yy"),
        ("Үү", "Yy"),
        ("Ғғ", "Ff"),
        # Greek (capital forms and a few small letters that are easily confused)
        ("Α", "A"),
        ("Β", "B"),
        ("Ϲϲ", "Cc"),  # lunate sigma
        ("Ε", "E"),
        ("Η", "H"),
        ("Ιι", "Ii"),
        ("Κ", "K"),
        ("Μ", "M"),
        ("Ν", "N"),
        ("Οο", "Oo"),
        ("Ρρ", "Pp"),
        ("Τ", "T"),
        ("Υ", "Y"),
        ("Χχ", "Xx"),
        ("Ζ", "Z"),
        ("ν", "v"),
        ("η", "n"),
        # Armenian (a few well-known lookalikes)
        ("Ա", "U"),
        ("Տ", "S"),
        ("օ", "o"),
        ("ո", "n"),
        ("ս", "u"),
        ("հ", "h"),
        ("ց", "g"),
        ("ք", "p"),
        # Cherokee (selected capitals that resemble Latin)
        ("Ꭺ", "A"),
        ("Ᏼ", "B"),
        ("Ꮯ", "C"),
        ("Ꭰ", "D"),
        ("Ꭼ", "E"),
        ("Ꮋ", "H"),
        ("Ꭸ", "K"),
        ("Ꮮ", "L"),
        ("Ꮇ", "M"),
        ("Ꮑ", "N"),
        ("Ꮎ", "O"),  # close-ish; still useful
        ("Ꮲ", "P"),
        ("Ꭱ", "R"),
        ("Ꮪ", "S"),
        ("Ꭲ", "T"),
        ("Ꮃ", "W"),
        ("Ꮠ", "Z"),
    ]
)

# Inclusive (start, end, script) ranges covering letters we need to classify.
# Unlisted letter code points fall back to "Other".
_SCRIPT_RANGES: tuple[tuple[int, int, str], ...] = (
    (0x0041, 0x005A, "Latin"),
    (0x00AA, 0x00AA, "Latin"),  # feminine ordinal indicator
    (0x00B5, 0x00B5, "Latin"),  # micro sign, as in 10 microseconds
    (0x00BA, 0x00BA, "Latin"),  # masculine ordinal indicator
    (0x0061, 0x007A, "Latin"),
    (0x00C0, 0x00D6, "Latin"),
    (0x00D8, 0x00F6, "Latin"),
    (0x00F8, 0x024F, "Latin"),
    (0x0250, 0x02AF, "Latin"),  # IPA extensions, treated as Latin-ish
    (0x02B0, 0x02FF, "Latin"),  # spacing modifier letters
    (0x2071, 0x2071, "Latin"),
    (0x207F, 0x207F, "Latin"),
    (0x2090, 0x209C, "Latin"),
    (0x1D00, 0x1D7F, "Latin"),
    (0x1E00, 0x1EFF, "Latin"),
    (0x2C60, 0x2C7F, "Latin"),
    (0xA720, 0xA7FF, "Latin"),
    (0xAB30, 0xAB6F, "Latin"),
    (0xFF21, 0xFF3A, "Latin"),
    (0xFF41, 0xFF5A, "Latin"),
    (0x0370, 0x03FF, "Greek"),
    (0x1F00, 0x1FFF, "Greek"),
    (0x2C80, 0x2CFF, "Coptic"),
    (0x0400, 0x04FF, "Cyrillic"),
    (0x0500, 0x052F, "Cyrillic"),
    (0x1C80, 0x1C8F, "Cyrillic"),
    (0x2DE0, 0x2DFF, "Cyrillic"),
    (0xA640, 0xA69F, "Cyrillic"),
    (0x1E030, 0x1E08F, "Cyrillic"),
    (0x0530, 0x058F, "Armenian"),
    (0xFB13, 0xFB17, "Armenian"),
    (0x10A0, 0x10FF, "Georgian"),
    (0x1C90, 0x1CBF, "Georgian"),
    (0x2D00, 0x2D2F, "Georgian"),
    (0x13A0, 0x13FF, "Cherokee"),
    (0xAB70, 0xABBF, "Cherokee"),
    (0x0590, 0x05FF, "Hebrew"),
    (0xFB1D, 0xFB4F, "Hebrew"),
    (0x0600, 0x06FF, "Arabic"),
    (0x0750, 0x077F, "Arabic"),
    (0x08A0, 0x08FF, "Arabic"),
    (0xFB50, 0xFDFF, "Arabic"),
    (0xFE70, 0xFEFF, "Arabic"),
    (0x0870, 0x089F, "Arabic"),
    (0x0700, 0x074F, "Syriac"),
    (0x0780, 0x07BF, "Thaana"),
    (0x07C0, 0x07FF, "Nko"),
    (0x0800, 0x083F, "Samaritan"),
    (0x0840, 0x085F, "Mandaic"),
    (0x1E900, 0x1E95F, "Adlam"),
    (0x0900, 0x097F, "Devanagari"),
    (0x0980, 0x09FF, "Bengali"),
    (0x0A00, 0x0A7F, "Gurmukhi"),
    (0x0A80, 0x0AFF, "Gujarati"),
    (0x0B00, 0x0B7F, "Oriya"),
    (0x0B80, 0x0BFF, "Tamil"),
    (0x0C00, 0x0C7F, "Telugu"),
    (0x0C80, 0x0CFF, "Kannada"),
    (0x0D00, 0x0D7F, "Malayalam"),
    (0x0D80, 0x0DFF, "Sinhala"),
    (0x0E00, 0x0E7F, "Thai"),
    (0x0E80, 0x0EFF, "Lao"),
    (0x0F00, 0x0FFF, "Tibetan"),
    (0x1000, 0x109F, "Myanmar"),
    (0x1780, 0x17FF, "Khmer"),
    (0x1800, 0x18AF, "Mongolian"),
    (0x3040, 0x309F, "Hiragana"),
    (0x30A0, 0x30FF, "Katakana"),
    (0x31F0, 0x31FF, "Katakana"),
    (0xFF66, 0xFF9D, "Katakana"),
    (0x3005, 0x3006, "Han"),
    (0x3400, 0x4DBF, "Han"),
    (0x4E00, 0x9FFF, "Han"),
    (0xF900, 0xFAFF, "Han"),
    (0x20000, 0x2A6DF, "Han"),
    (0x2A700, 0x2B73F, "Han"),
    (0x2B740, 0x2B81F, "Han"),
    (0x2B820, 0x2CEAF, "Han"),
    (0x2CEB0, 0x2EBEF, "Han"),
    (0x30000, 0x3134F, "Han"),
    (0x1100, 0x11FF, "Hangul"),
    (0x3130, 0x318F, "Hangul"),
    (0xA960, 0xA97F, "Hangul"),
    (0xAC00, 0xD7AF, "Hangul"),
    (0xD7B0, 0xD7FF, "Hangul"),
    (0xFFA1, 0xFFDC, "Hangul"),
    (0x3100, 0x312F, "Bopomofo"),
    (0x31A0, 0x31BF, "Bopomofo"),
)


@lru_cache(maxsize=65536)
def script_of(cp: int) -> str | None:
    """Return a writing-script name for a letter, or None if not a letter."""
    category = unicodedata.category(chr(cp))
    if not category.startswith("L"):
        return None
    # Linear scan is fine: the table is small and we only call this on letters.
    for start, end, name in _SCRIPT_RANGES:
        if start <= cp <= end:
            return name
    return "Other"


@lru_cache(maxsize=4096)
def block_script(cp: int) -> str | None:
    """Return the script whose block contains ``cp`` (letters and marks alike).

    Unlike :func:`script_of` this does not require a letter, so it also names
    the script of a combining mark such as a virama.
    """
    for start, end, name in _SCRIPT_RANGES:
        if start <= cp <= end:
            return name
    return None


# Brahmic scripts where ZWJ or ZWNJ after a virama selects a conjunct,
# half form, or explicit virama form (Unicode Standard, chapter 12).
INDIC_VIRAMA_SCRIPTS = frozenset(
    {
        "Devanagari",
        "Bengali",
        "Gurmukhi",
        "Gujarati",
        "Oriya",
        "Tamil",
        "Telugu",
        "Kannada",
        "Malayalam",
        "Sinhala",
    }
)

# File types whose text format turns \uXXXX (and \UXXXXXXXX) escapes into
# characters: JSON (including MCP server descriptors), TOML, and YAML.
ESCAPE_EXTENSIONS = frozenset({".json", ".jsonc", ".json5", ".toml", ".yaml", ".yml"})


def is_letter(cp: int) -> bool:
    return unicodedata.category(chr(cp)).startswith("L")


def official_name(cp: int) -> str:
    try:
        return unicodedata.name(chr(cp))
    except ValueError:
        return "UNKNOWN"


def codepoint_label(cp: int) -> str:
    return f"U+{cp:04X}"


# Approximate Extended_Pictographic / emoji-related ranges used only to tell
# a legitimate emoji ZWJ or variation-selector sequence from a lone mark.
_EMOJI_RANGES: tuple[tuple[int, int], ...] = (
    (0x00A9, 0x00A9),
    (0x00AE, 0x00AE),
    (0x203C, 0x203C),
    (0x2049, 0x2049),
    (0x2122, 0x2122),
    (0x2139, 0x2139),
    (0x2190, 0x21FF),
    (0x2300, 0x23FF),
    (0x2460, 0x24FF),
    (0x25A0, 0x25FF),
    (0x2600, 0x27BF),
    (0x2934, 0x2935),
    (0x2B00, 0x2BFF),
    (0x3030, 0x3030),
    (0x303D, 0x303D),
    (0x3297, 0x3297),
    (0x3299, 0x3299),
    (0x1F000, 0x1FFFF),
)


def is_emoji_like(cp: int) -> bool:
    if 0x1F3FB <= cp <= 0x1F3FF:  # Fitzpatrick skin-tone modifiers
        return True
    if 0x1F1E6 <= cp <= 0x1F1FF:  # regional indicators
        return True
    if cp in {0x200D, 0xFE0E, 0xFE0F, 0x20E3}:
        return True
    for start, end in _EMOJI_RANGES:
        if start <= cp <= end:
            return True
    return False


def is_variation_selector(cp: int) -> bool:
    return (0xFE00 <= cp <= 0xFE0F) or (0xE0100 <= cp <= 0xE01EF)


def is_tag_character(cp: int) -> bool:
    # Deprecated language tags, plus the tag block still used in some emoji
    # sequences (flag tags). Lone / unexpected tags are reported; emoji-tag
    # sequences are handled by the detector.
    return cp == 0xE0001 or (0xE0020 <= cp <= 0xE007F)


def is_math_alphanumeric(cp: int) -> bool:
    # Mathematical Alphanumeric Symbols, and a few extra letterlike forms.
    return (0x1D400 <= cp <= 0x1D7FF) or cp in {
        0x2102,
        0x210A,
        0x210B,
        0x210C,
        0x210D,
        0x210E,
        0x210F,
        0x2110,
        0x2111,
        0x2112,
        0x2113,
        0x2115,
        0x2119,
        0x211A,
        0x211B,
        0x211C,
        0x211D,
        0x2124,
        0x2128,
        0x212C,
        0x212D,
        0x212F,
        0x2130,
        0x2131,
        0x2133,
        0x2134,
    }


def is_fullwidth_latin(cp: int) -> bool:
    return (0xFF21 <= cp <= 0xFF3A) or (0xFF41 <= cp <= 0xFF5A)


def fullwidth_to_ascii(cp: int) -> str | None:
    if 0xFF21 <= cp <= 0xFF3A:
        return chr(ord("A") + (cp - 0xFF21))
    if 0xFF41 <= cp <= 0xFF5A:
        return chr(ord("a") + (cp - 0xFF41))
    return None


# File-type buckets used to adjust severity (code vs prose).
CODE_EXTENSIONS = frozenset(
    {
        ".py", ".pyi", ".pyw", ".sh", ".bash", ".zsh", ".ksh", ".fish",
        ".json", ".jsonc", ".json5",
        ".service", ".socket", ".timer", ".mount", ".path", ".target",
        ".slice", ".scope", ".netdev", ".network", ".link", ".automount",
        ".spec", ".changes", ".desktop", ".in", ".mc", ".policy",
        ".apparmor", ".rules", ".conf", ".kiwi",
        ".c", ".h", ".cc", ".cpp", ".hpp", ".rs", ".go", ".java",
        ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".rb", ".pl",
        ".lua", ".sql", ".xml", ".xsl", ".xsd", ".toml", ".ini", ".cfg",
        ".yml", ".yaml", ".cmake", ".mk",
        # Added in 0.1.1: other common source, build, and config types that a
        # directory walk used to pass over without listing them.
        ".kt", ".kts", ".groovy", ".gradle", ".scala", ".sc",
        ".swift", ".m", ".mm", ".cxx", ".hxx", ".hh", ".cu", ".cuh",
        ".cs", ".csx", ".fs", ".fsx", ".vb",
        ".php", ".phtml", ".pm", ".rake", ".gemspec", ".erb",
        ".dart", ".vue", ".svelte", ".astro", ".ejs", ".hbs",
        ".ps1", ".psm1", ".psd1", ".bat", ".cmd",
        ".tf", ".tfvars", ".hcl", ".nix", ".bzl", ".bazel",
        ".r", ".jl", ".ex", ".exs", ".erl", ".hrl", ".hs", ".elm",
        ".ml", ".mli", ".clj", ".cljs", ".edn", ".lisp", ".el", ".scm", ".rkt",
        ".nim", ".zig", ".sol", ".vim", ".pyx", ".pxd",
        ".proto", ".graphql", ".gql", ".j2", ".jinja", ".tmpl", ".tpl",
        ".properties", ".m4", ".ac", ".am",
    }
)

PROSE_EXTENSIONS = frozenset(
    {
        ".md", ".markdown", ".mdown", ".rst", ".txt", ".text", ".adoc",
        ".html", ".htm",
    }
)

# Extensionless file names that are source or build files.
CODE_NAMES = frozenset(
    {
        "makefile", "dockerfile", "vagrantfile", "jenkinsfile", "rakefile",
        "gnumakefile", "containerfile", "gemfile", "podfile", "brewfile",
        "justfile", "procfile",
    }
)

# Extensionless file names that are ordinary documents.
PROSE_NAMES = frozenset(
    {
        "readme", "changelog", "news", "license", "copying", "authors",
        "install",
    }
)

# Extra extensions that are scanned by default but get no severity tweak.
EXTRA_SCAN_EXTENSIONS = frozenset({".css", ".scss", ".sass", ".less", ".patch", ".diff"})


# --- Curated lookalike punctuation (not a full confusables database) ---
GREEK_QUESTION_MARK = 0x037E  # looks like ASCII semicolon
SLASH_LOOKALIKES: dict[int, str] = {
    0x2215: "DIVISION SLASH",
    0x2044: "FRACTION SLASH",
}


def is_noncharacter(cp: int) -> bool:
    """Unicode noncharacters: U+FDD0..U+FDEF and U+nFFFE / U+nFFFF."""
    return 0xFDD0 <= cp <= 0xFDEF or (cp & 0xFFFE) == 0xFFFE


def is_fullwidth_symbol(cp: int) -> bool:
    """Fullwidth ASCII punctuation and digits (not letters): U+FF01..U+FF5E."""
    return 0xFF01 <= cp <= 0xFF5E and not is_fullwidth_latin(cp)


def fullwidth_symbol_to_ascii(cp: int) -> str:
    return chr(cp - 0xFEE0)


def is_math_digit(cp: int) -> bool:
    return 0x1D7CE <= cp <= 0x1D7FF


# File signatures of common binary formats. Used only to decide whether a
# staged or changed file that contains NUL bytes is a real binary (listed as
# skipped) or text that should not pass as clean.
BINARY_SIGNATURES: tuple[tuple[bytes, str], ...] = (
    (b"\x89PNG\r\n\x1a\n", "PNG image"),
    (b"\xff\xd8\xff", "JPEG image"),
    (b"GIF87a", "GIF image"),
    (b"GIF89a", "GIF image"),
    (b"%PDF-", "PDF document"),
    (b"PK\x03\x04", "ZIP archive"),
    (b"PK\x05\x06", "ZIP archive"),
    (b"\x1f\x8b", "gzip data"),
    (b"BZh", "bzip2 data"),
    (b"\xfd7zXZ\x00", "xz data"),
    (b"\x28\xb5\x2f\xfd", "zstd data"),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip archive"),
    (b"\x7fELF", "ELF binary"),
    (b"MZ", "Windows executable"),
    (b"\xcf\xfa\xed\xfe", "Mach-O binary"),
    (b"\xce\xfa\xed\xfe", "Mach-O binary"),
    (b"\xca\xfe\xba\xbe", "Java class or Mach-O binary"),
    (b"\x00asm", "WebAssembly module"),
    (b"wOFF", "WOFF font"),
    (b"wOF2", "WOFF2 font"),
    (b"\x00\x01\x00\x00\x00", "TrueType font"),
    (b"OTTO", "OpenType font"),
    (b"\x00\x00\x01\x00", "ICO image"),
    (b"BM", "BMP image"),
    (b"SQLite format 3\x00", "SQLite database"),
    (b"\xed\xab\xee\xdb", "RPM package"),
    (b"!<arch>\n", "ar archive"),
)

