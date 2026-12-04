from __future__ import annotations

from hidden_char_scan.detect import (
    CODE_BIDI,
    CODE_BLANK,
    CODE_BOM,
    CODE_CONFUSABLE,
    CODE_CONTROL,
    CODE_DEPRECATED,
    CODE_INVISIBLE,
    CODE_MIXED_SCRIPT,
    CODE_TAG,
    CODE_UNUSUAL_SPACE,
    CODE_VARIATION_SELECTOR,
    analyze_text,
    filter_findings,
)


def codes(text: str, **kwargs) -> list[str]:
    return [f.code for f in analyze_text(text, **kwargs)]


def by_code(text: str, code: str, **kwargs):
    return [f for f in analyze_text(text, **kwargs) if f.code == code]


def test_clean_ascii_has_no_findings() -> None:
    text = "Hello world.\nThis is ordinary documentation.\n"
    assert analyze_text(text) == []


def test_zwsp_is_invisible_and_located() -> None:
    text = "change\u200blog"
    findings = by_code(text, CODE_INVISIBLE)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.codepoint == 0x200B
    assert finding.line == 1
    assert finding.column == 7
    assert finding.severity == "high"
    assert "U+200B" in finding.label()
    assert finding.name == "ZERO WIDTH SPACE"


def test_zwj_in_emoji_is_info() -> None:
    text = "ok \U0001f469\u200d\U0001f4bb done\n"
    findings = by_code(text, CODE_INVISIBLE)
    assert len(findings) == 1
    assert findings[0].codepoint == 0x200D
    assert findings[0].severity == "info"


def test_zwj_in_emoji_is_medium_in_strict() -> None:
    text = "ok \U0001f469\u200d\U0001f4bb done\n"
    findings = by_code(text, CODE_INVISIBLE, strict=True)
    assert findings[0].severity == "medium"


def test_lone_zwj_is_not_info() -> None:
    text = "foo\u200dbar"
    findings = by_code(text, CODE_INVISIBLE)
    assert len(findings) == 1
    assert findings[0].codepoint == 0x200D
    assert findings[0].severity in {"medium", "high"}


def test_zwnj_near_arabic_is_info() -> None:
    # Arabic letters around a ZWNJ are a normal typographic case.
    text = "\u0645\u064a\u200c\u0644"
    findings = by_code(text, CODE_INVISIBLE)
    assert len(findings) == 1
    assert findings[0].codepoint == 0x200C
    assert findings[0].severity == "info"


def test_zwnj_in_latin_is_elevated() -> None:
    text = "foo\u200cbar"
    findings = by_code(text, CODE_INVISIBLE)
    assert findings[0].codepoint == 0x200C
    assert findings[0].severity in {"medium", "high"}


def test_rlo_is_high_bidi() -> None:
    text = "return not \u202eFalse\n"
    findings = by_code(text, CODE_BIDI)
    assert len(findings) == 1
    assert findings[0].codepoint == 0x202E
    assert findings[0].severity == "high"
    assert findings[0].name == "RIGHT-TO-LEFT OVERRIDE"
    assert findings[0].column == 12


def test_all_bidi_controls_are_high() -> None:
    controls = [0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069]
    for cp in controls:
        findings = analyze_text(f"x{chr(cp)}y")
        bidi = [f for f in findings if f.code == CODE_BIDI]
        assert bidi, f"expected BIDI for U+{cp:04X}"
        assert bidi[0].severity == "high"
        assert bidi[0].codepoint == cp


def test_lrm_without_rtl_is_medium() -> None:
    findings = by_code("left\u200emark", CODE_BIDI)
    assert findings[0].codepoint == 0x200E
    assert findings[0].severity == "medium"


def test_rlm_near_hebrew_is_info() -> None:
    text = "\u05d0\u05d1\u200f"
    findings = by_code(text, CODE_BIDI)
    assert findings[0].codepoint == 0x200F
    assert findings[0].severity == "info"


def test_cyrillic_a_in_latin_word() -> None:
    text = "p\u0430ssword = 1\n"
    findings = by_code(text, CODE_CONFUSABLE)
    assert len(findings) == 1
    assert findings[0].codepoint == 0x0430
    assert findings[0].severity == "medium"
    assert findings[0].line == 1
    assert findings[0].column == 2
    assert "Latin" in findings[0].why


def test_greek_omicron_in_latin_word() -> None:
    text = "t\u03b9tle\n"  # Greek iota in "title"
    findings = by_code(text, CODE_CONFUSABLE)
    assert findings[0].codepoint == 0x03B9


def test_russian_paragraph_is_clean() -> None:
    text = "Это обычный абзац на русском языке.\nПароль был изменён вчера.\n"
    assert analyze_text(text) == []


def test_pure_cyrillic_lookalike_on_latin_line() -> None:
    # "ра" is Cyrillic lookalikes sitting on an English line.
    text = "Set the flag to \u0440\u0430 and continue.\n"
    findings = by_code(text, CODE_CONFUSABLE)
    assert {f.codepoint for f in findings} == {0x0440, 0x0430}


def test_latin_plus_cjk_is_not_mixed_script() -> None:
    text = "getUser\u7528\u6237Name\n"
    assert by_code(text, CODE_MIXED_SCRIPT) == []
    assert by_code(text, CODE_CONFUSABLE) == []


def test_mixed_script_non_lookalike() -> None:
    # Cyrillic zhe is not in the lookalike map, but it still mixes scripts.
    text = "token\u0436value\n"
    findings = by_code(text, CODE_MIXED_SCRIPT)
    assert len(findings) == 1
    assert findings[0].codepoint == 0x0436
    assert findings[0].severity == "medium"


def test_fullwidth_latin_is_confusable() -> None:
    text = "OPE\uff2e"  # fullwidth N
    findings = by_code(text, CODE_CONFUSABLE)
    assert findings[0].codepoint == 0xFF2E
    assert "N" in findings[0].why


def test_math_alphanumeric_is_confusable() -> None:
    # Mathematical bold capital A
    text = "value \U0001d400 = 1\n"
    findings = by_code(text, CODE_CONFUSABLE)
    assert findings[0].codepoint == 0x1D400


def test_tag_character_is_high() -> None:
    text = "plain\U000e0020word"
    findings = by_code(text, CODE_TAG)
    assert len(findings) == 1
    assert findings[0].severity == "high"
    assert findings[0].codepoint == 0xE0020


def test_variation_selector_after_letter() -> None:
    text = "status\ufe0eok"
    findings = by_code(text, CODE_VARIATION_SELECTOR)
    assert findings[0].severity == "medium"
    assert findings[0].codepoint == 0xFE0E
    assert findings[0].column == 7


def test_variation_selector_after_emoji_not_flagged_by_default() -> None:
    text = "ok \u2600\ufe0f ok\n"
    assert by_code(text, CODE_VARIATION_SELECTOR) == []
    strict = by_code(text, CODE_VARIATION_SELECTOR, strict=True)
    assert len(strict) == 1
    assert strict[0].severity == "info"


def test_deprecated_format_control() -> None:
    findings = by_code("x\u206ay", CODE_DEPRECATED)
    assert findings[0].severity == "high"
    assert findings[0].codepoint == 0x206A


def test_leading_bom_is_info() -> None:
    text = "\ufeffHello\n"
    findings = by_code(text, CODE_BOM)
    assert len(findings) == 1
    assert findings[0].severity == "info"
    assert findings[0].column == 1


def test_embedded_bom_is_high() -> None:
    text = "Hello\ufeffworld"
    findings = by_code(text, CODE_BOM)
    assert findings[0].severity == "high"
    assert findings[0].column == 6


def test_nbsp_is_info_in_prose() -> None:
    text = "Hello\u00a0world"
    findings = by_code(text, CODE_UNUSUAL_SPACE, path="notes.md")
    # Adjacent to letters, so medium even in prose.
    assert findings[0].codepoint == 0x00A0
    assert findings[0].severity == "medium"


def test_nbsp_between_sentences_info_in_prose() -> None:
    text = "Hello.\u00a0 World"
    findings = by_code(text, CODE_UNUSUAL_SPACE, path="notes.md")
    assert findings[0].severity == "info"


def test_soft_hyphen_in_code_is_medium() -> None:
    text = "change\u00adlog = 1\n"
    findings = by_code(text, CODE_INVISIBLE, path="mod.py")
    assert findings[0].codepoint == 0x00AD
    assert findings[0].severity == "medium"


def test_soft_hyphen_in_prose_is_info() -> None:
    text = "hyphen\u00adation in a paragraph.\n"
    findings = by_code(text, CODE_INVISIBLE, path="notes.md")
    assert findings[0].severity == "info"


def test_hangul_filler_is_blank_lookalike() -> None:
    findings = by_code("hidden\u3164gap", CODE_BLANK)
    assert findings[0].codepoint == 0x3164
    assert findings[0].severity == "high"


def test_unexpected_control_is_flagged() -> None:
    findings = by_code("ok\x01no", CODE_CONTROL)
    assert findings[0].codepoint == 0x01
    assert findings[0].severity == "medium"


def test_tab_and_newlines_are_not_controls() -> None:
    assert analyze_text("a\tb\n c\r\n") == []


def test_line_and_column_with_crlf() -> None:
    text = "one\r\ntw\u200bo\n"
    findings = by_code(text, CODE_INVISIBLE)
    assert findings[0].line == 2
    assert findings[0].column == 3


def test_filter_allowlist() -> None:
    text = "a\u00a0b\u200bc"
    findings = analyze_text(text)
    kept = filter_findings(findings, allowed_codepoints={0x00A0, 0x200B})
    assert kept == []


def test_confusable_severity_rises_in_strict() -> None:
    text = "p\u0430ssword\n"
    normal = by_code(text, CODE_CONFUSABLE)
    strict = by_code(text, CODE_CONFUSABLE, strict=True)
    assert normal[0].severity == "medium"
    assert strict[0].severity == "high"


def test_reports_do_not_need_raw_bidi_in_why() -> None:
    why = by_code("x\u202ey", CODE_BIDI)[0].why
    assert "\u202e" not in why
