"""Gradio Space for hidden-char-scan.

Reports characters already present in the input. Does not generate, encode,
insert, or rewrite hidden characters. Designed to run on a free cpu-basic
Space; it does not use a GPU.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import gradio as gr

from demo import (
    DEFAULT_FAIL_ON,
    FAIL_ON_CHOICES,
    MAX_UPLOAD_BYTES,
    SAMPLES,
    SourceState,
    load_sample,
    render_results_html,
    render_sample_cards_html,
    run_scan,
)

ROOT = Path(__file__).resolve().parent
CSS = (ROOT / "theme.css").read_text(encoding="utf-8")


def _logo_svg(css_class: str) -> str:
    """Inline the project icon (brand/logo-icon.svg) as decorative markup."""
    svg = (ROOT / "brand" / "logo-icon.svg").read_text(encoding="utf-8").strip()
    svg = svg.replace("<title>hidden-char-scan</title>", "")
    svg = svg.replace(' role="img" aria-label="hidden-char-scan"', "")
    return svg.replace("<svg ", f'<svg class="{css_class}" aria-hidden="true" focusable="false" ', 1)


LOGO_KICKER = _logo_svg("hcs-logo")
LOGO_FOOTER = _logo_svg("hcs-logo hcs-logo-sm")

COPPER = gr.themes.Color(
    c50="#F8F0E4",
    c100="#F0E0C8",
    c200="#E4C89A",
    c300="#D8B074",
    c400="#CE9A5A",
    c500="#C4894A",
    c600="#A8723C",
    c700="#8A5C30",
    c800="#6B4726",
    c900="#4C321B",
    c950="#2A1B0E",
    name="copper",
)
INK = gr.themes.Color(
    c50="#F4EFE6",
    c100="#E4DBD0",
    c200="#C9C0B4",
    c300="#A89F93",
    c400="#8F867A",
    c500="#6E665C",
    c600="#53483E",
    c700="#3A332C",
    c800="#26201B",
    c900="#1F1A16",
    c950="#161310",
    name="ink",
)

THEME = (
    gr.themes.Base(
        primary_hue=COPPER,
        secondary_hue=INK,
        neutral_hue=INK,
        font=[gr.themes.GoogleFont("IBM Plex Sans"), "system-ui", "sans-serif"],
        font_mono=[gr.themes.GoogleFont("IBM Plex Mono"), "ui-monospace", "monospace"],
        radius_size=gr.themes.sizes.radius_sm,
        spacing_size=gr.themes.sizes.spacing_md,
    )
    .set(
        body_background_fill="#161310",
        body_background_fill_dark="#161310",
        body_text_color="#F4EFE6",
        body_text_color_dark="#F4EFE6",
        body_text_color_subdued="#C9C0B4",
        body_text_color_subdued_dark="#C9C0B4",
        background_fill_primary="#161310",
        background_fill_primary_dark="#161310",
        background_fill_secondary="#1F1A16",
        background_fill_secondary_dark="#1F1A16",
        border_color_accent="#C4894A",
        border_color_accent_dark="#C4894A",
        border_color_primary="#3A332C",
        border_color_primary_dark="#3A332C",
        color_accent="#C4894A",
        color_accent_soft="rgba(196, 137, 74, 0.16)",
        color_accent_soft_dark="rgba(196, 137, 74, 0.16)",
        link_text_color="#C4894A",
        link_text_color_dark="#C4894A",
        link_text_color_hover="#D49A5C",
        link_text_color_hover_dark="#D49A5C",
        block_background_fill="#1F1A16",
        block_background_fill_dark="#1F1A16",
        block_border_color="#3A332C",
        block_border_color_dark="#3A332C",
        block_label_text_color="#C9C0B4",
        block_label_text_color_dark="#C9C0B4",
        block_title_text_color="#F4EFE6",
        block_title_text_color_dark="#F4EFE6",
        block_info_text_color="#8F867A",
        block_info_text_color_dark="#8F867A",
        input_background_fill="#161310",
        input_background_fill_dark="#161310",
        input_border_color="#3A332C",
        input_border_color_dark="#3A332C",
        input_border_color_focus="#C4894A",
        input_border_color_focus_dark="#C4894A",
        input_placeholder_color="#8F867A",
        input_placeholder_color_dark="#8F867A",
        button_primary_background_fill="#C4894A",
        button_primary_background_fill_dark="#C4894A",
        button_primary_background_fill_hover="#D49A5C",
        button_primary_background_fill_hover_dark="#D49A5C",
        button_primary_text_color="#161310",
        button_primary_text_color_dark="#161310",
        button_secondary_background_fill="#1F1A16",
        button_secondary_background_fill_dark="#1F1A16",
        button_secondary_text_color="#F4EFE6",
        button_secondary_text_color_dark="#F4EFE6",
        button_secondary_border_color="#3A332C",
        button_secondary_border_color_dark="#3A332C",
        shadow_drop="none",
        shadow_drop_lg="none",
    )
)

HEADER_HTML = f"""
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Cormorant+Garamond:ital,wght@0,500;0,600;1,500;1,600&amp;family=IBM+Plex+Mono:wght@400;500&amp;family=IBM+Plex+Sans:ital,wght@0,400;0,500;0,600;1,400&amp;display=swap">
<div id="hcs-header">
  <div class="hcs-masthead">
    <div class="hcs-lockup">
      <p class="hcs-kicker">{LOGO_KICKER}<span>Mac Labs AI</span></p>
      <h1 class="hcs-title" aria-label="hidden-char-scan"><span class="wm-lead">hidden-char-</span><span class="wm-scan">scan</span></h1>
      <p class="hcs-lede">A Python detector for hidden format characters, bidirectional controls, and lookalike letters already present in text.</p>
      <ul class="hcs-pills">
        <li>MIT License</li>
        <li>Python 3.11+</li>
        <li>Standard library</li>
        <li>16 detectors</li>
        <li>Detector only</li>
      </ul>
      <p class="hcs-note">This demo only reports characters already in the input. It does not rewrite files, and it is not a general security auditor. Sixteen detectors include ESCAPED, which reports <code>\\uXXXX</code> escapes for hidden or control characters already present in JSON, TOML, or YAML. A command-line tool, a portable agent skill, and an optional MCP server ship in the package (<code>pip install hidden-char-scan==0.1.1</code>, Python 3.11+); this page is only the demo.</p>
    </div>
    <aside class="hcs-specimen" aria-label="Anatomy of a finding">
      <p class="hcs-specimen-kicker">Anatomy of a finding</p>
      <p class="hcs-specimen-cp">U+200B</p>
      <p class="hcs-specimen-name">Zero Width Space</p>
      <div class="hcs-specimen-diagram" aria-hidden="true">
        <span class="hcs-spec-tok">review</span>
        <span class="hcs-spec-gap">
          <span class="hcs-spec-ibar"></span>
          <span class="hcs-spec-gap-label">U+200B</span>
        </span>
        <span class="hcs-spec-tok">tools</span>
      </div>
      <dl class="hcs-specimen-meta">
        <div>
          <dt>Detector</dt>
          <dd>INVISIBLE</dd>
        </div>
        <div>
          <dt>Severity</dt>
          <dd>high</dd>
        </div>
        <div>
          <dt>Printed as</dt>
          <dd class="hcs-cp">U+200B</dd>
        </div>
      </dl>
      <p class="hcs-specimen-note">A typographic specimen of the report, not the raw character. Findings are always written as <span class="hcs-cp">U+XXXX</span> or <span class="hcs-cp">0xFF</span>, so a bidirectional control cannot scramble the output.</p>
    </aside>
  </div>
</div>
"""

FOOTER_HTML = f"""
<div id="hcs-footer-copy">
  <p class="hcs-footer-sig">{LOGO_FOOTER}<span>Mackenzie O&#8217;Brien, Mac Labs AI. MIT License. The scanner never emits raw bidirectional, invisible, or confusable characters in its findings. Source code: <a href="https://github.com/Mac-Labs-AI/hidden-char-scan">github.com/Mac-Labs-AI/hidden-char-scan</a>. Project page: <a href="https://mac-labs-ai.github.io/hidden-char-scan/">mac-labs-ai.github.io/hidden-char-scan</a>. Hack Week 26: <a href="https://hackweek.opensuse.org/26/projects/hidden-char-scan">hackweek.opensuse.org/26/projects/hidden-char-scan</a>.</span></p>
</div>
"""

SAMPLE_CHOICES = [(f"{s['label']}\n{s['blurb']}", s["id"]) for s in SAMPLES]

EMPTY_RESULTS = render_results_html(
    run_scan("", None, False, DEFAULT_FAIL_ON, SourceState())[0]
)

EXTRA_RADIO_CSS = """
#hcs-sample-radio {
  margin-bottom: 0.5rem;
}
#hcs-sample-radio fieldset,
#hcs-sample-radio .wrap,
#hcs-sample-radio .form {
  background: transparent !important;
  border: 0 !important;
}
#hcs-sample-radio span[data-testid="block-info"],
#hcs-sample-radio .info {
  color: #8F867A !important;
  font-size: 0.85rem !important;
  margin-bottom: 0.7rem;
}
#hcs-sample-radio .label-wrap {
  margin-bottom: 0.15rem;
}
#hcs-sample-radio .label-wrap span {
  font-family: "IBM Plex Mono", ui-monospace, monospace !important;
  font-size: 0.7rem !important;
  letter-spacing: 0.14em !important;
  text-transform: uppercase !important;
  color: #C4894A !important;
}
#hcs-sample-radio .wrap {
  display: block !important;
}
#hcs-sample-radio input[type="radio"] {
  position: absolute;
  opacity: 0;
  pointer-events: none;
}
#hcs-sample-radio .wrap {
  display: grid !important;
  grid-template-columns: repeat(5, minmax(0, 1fr));
  gap: 0.5rem;
}
@media (max-width: 960px) {
  #hcs-sample-radio .wrap { grid-template-columns: repeat(2, minmax(0, 1fr)) !important; }
}
#hcs-sample-radio label {
  display: flex !important;
  flex-direction: column;
  align-items: flex-start !important;
  gap: 0.3rem;
  text-align: left !important;
  background: #161310 !important;
  color: #F4EFE6 !important;
  border: 1px solid #3A332C !important;
  border-radius: 6px !important;
  padding: 0.7rem 0.75rem 0.75rem !important;
  cursor: pointer;
  white-space: pre-line;
  line-height: 1.3;
  font-size: 0.75rem !important;
  color: #8F867A !important;
  min-height: 5.6rem;
  margin: 0 !important;
}
#hcs-sample-radio label:hover {
  background: #26201B !important;
  border-color: #53483E !important;
}
#hcs-sample-radio label:has(input:checked),
#hcs-sample-radio input:checked + label,
#hcs-sample-radio label.selected {
  border-color: #C4894A !important;
  background: rgba(196, 137, 74, 0.16) !important;
  box-shadow: inset 0 0 0 1px #C4894A;
}
#hcs-sample-radio label {
  font-weight: 400;
}

#hcs-sample-radio label::first-line {
  font-family: "IBM Plex Sans", system-ui, sans-serif !important;
  font-weight: 500 !important;
  font-size: 0.92rem !important;
  color: #F4EFE6 !important;
}
#hcs-upload,
#hcs-upload .block,
#hcs-upload .wrap,
#hcs-upload [data-testid="file"],
#hcs-upload [data-testid="file-upload"] {
  min-height: 0 !important;
}
#hcs-upload .wrap,
#hcs-upload [data-testid="file-upload"],
#hcs-upload .center-container,
#hcs-upload .upload-container {
  padding: 0.55rem 0.75rem !important;
  min-height: 0 !important;
}
#hcs-upload svg,
#hcs-upload img {
  width: 18px !important;
  height: 18px !important;
}
#hcs-upload .or,
#hcs-upload .or-wrap {
  margin: 0.15rem 0 !important;
  font-size: 0.72rem !important;
  color: #8F867A !important;
}
#hcs-options {
  margin-top: 0.35rem;
}
#hcs-options .block {
  background: transparent !important;
  border: 0 !important;
  box-shadow: none !important;
}
#hcs-scan-btn {
  align-self: end;
}
"""


def _build_css() -> str:
    return CSS + "\n" + EXTRA_RADIO_CSS + "\n" + (ROOT / "polish.css").read_text(encoding="utf-8")


def _results_and_preview(result, state: SourceState) -> tuple[str, str, dict[str, Any], str, str]:
    preview = result.preview if result.preview else (state.preview or "")
    selected = state.sample_id if state.kind == "fixture" else None
    filename = state.filename or "pasted.txt"
    return preview, render_results_html(result), state.to_dict(), render_sample_cards_html(selected), filename


def on_sample(
    sample_id: str | None,
    strict: bool,
    fail_on: str,
    state: dict[str, Any] | None,
):
    del state
    if not sample_id:
        result, new_state = run_scan("", None, bool(strict), fail_on, SourceState())
        return _results_and_preview(result, new_state)
    preview, new_state, _blurb = load_sample(sample_id, strict=bool(strict))
    result, new_state = run_scan(preview, None, bool(strict), fail_on, new_state)
    return _results_and_preview(result, new_state)


def on_scan(
    text: str | None,
    upload: Any,
    strict: bool,
    fail_on: str,
    filename: str | None,
    state: dict[str, Any] | None,
):
    current = SourceState.from_dict(state) if isinstance(state, dict) else (state or SourceState())
    name = (filename or "").strip()
    if name:
        current.filename = name
    result, new_state = run_scan(text, upload, bool(strict), fail_on, current)
    return _results_and_preview(result, new_state)


def build_app() -> gr.Blocks:
    with gr.Blocks(
        elem_id="hcs-app",
        title="hidden-char-scan",
        analytics_enabled=False,
    ) as demo:
        state = gr.State(SourceState().to_dict())
        gr.HTML(HEADER_HTML, elem_id="hcs-header-block")

        with gr.Column(elem_id="hcs-scan-panel"):
            cards = gr.HTML(
                render_sample_cards_html(),
                elem_id="hcs-cards",
            )
            picks: dict[str, Any] = {}
            with gr.Column(elem_classes=["hcs-picks-wrap"], elem_id="hcs-picks-wrap"):
                for _sample in SAMPLES:
                    picks[_sample["id"]] = gr.Button(
                        value=_sample["id"],
                        elem_id=f"hcs-pick-{_sample['id']}",
                        elem_classes=["hcs-pick"],
                    )
            gr.HTML(
                (
                    '<div class="hcs-text-kicker">'
                    '<p class="hcs-text-label">Text to scan</p>'
                    '<p class="hcs-text-help">Choose a sample or paste text. Hidden characters in samples are shown as &lt;U+XXXX&gt; markers so the page stays readable. To demo ESCAPED, use the JSON Unicode escape sample, or paste text and set the filename to a .json, .toml, or .yaml name.</p>'
                    '</div>'
                ),
                elem_id="hcs-text-kicker",
            )
            text = gr.Textbox(
                label="Text to scan",
                show_label=False,
                container=False,
                placeholder="Paste text to scan",
                lines=5,
                max_lines=20,
                elem_id="hcs-text",
            )
            gr.HTML(
                f'<p class="hcs-upload-kicker">Or upload a small text file (up to {MAX_UPLOAD_BYTES // 1024} KiB)</p>',
                elem_id="hcs-upload-kicker",
            )
            upload = gr.File(
                label="Upload a small text file",
                show_label=False,
                height=64,
                file_count="single",
                file_types=[
                    ".md",
                    ".txt",
                    ".py",
                    ".json",
                    ".spec",
                    ".service",
                    ".desktop",
                    ".toml",
                    ".yml",
                    ".yaml",
                    ".sh",
                    ".in",
                    ".changes",
                    ".xml",
                ],
                type="filepath",
                elem_id="hcs-upload",
            )
            with gr.Row(elem_id="hcs-options", equal_height=True):
                with gr.Column(scale=0, min_width=140, elem_id="hcs-strict-col"):
                    strict = gr.Checkbox(
                        label="Strict mode",
                        value=False,
                        container=False,
                        elem_id="hcs-strict",
                    )
                with gr.Column(scale=0, min_width=180, elem_id="hcs-fail-col"):
                    fail_on = gr.Dropdown(
                        label="Fail on",
                        choices=list(FAIL_ON_CHOICES),
                        value=DEFAULT_FAIL_ON,
                        container=True,
                        show_label=True,
                        elem_id="hcs-fail-on",
                    )
                with gr.Column(scale=1, min_width=180, elem_id="hcs-filename-col"):
                    filename = gr.Textbox(
                        label="Filename",
                        value="pasted.txt",
                        placeholder="config.json",
                        container=True,
                        show_label=True,
                        elem_id="hcs-filename",
                    )
                with gr.Column(scale=0, min_width=140, elem_id="hcs-scan-col"):
                    scan_btn = gr.Button("Scan", variant="primary", elem_id="hcs-scan-btn")
            gr.HTML(
                '<p class="hcs-options-note">Strict mode matches the command-line --strict flag. Fail on defaults to medium, same as the CLI. Info-only findings still appear below. Filename is used when you paste text; samples and uploads use their own names. A .json, .toml, or .yaml name includes the ESCAPED detector.</p>',
                elem_id="hcs-options-note",
            )

        with gr.Column(elem_id="hcs-results-panel"):
            results = gr.HTML(value=EMPTY_RESULTS, elem_id="hcs-results")

        gr.HTML(FOOTER_HTML, elem_id="hcs-footer")

        outputs = [text, results, state, cards, filename]

        def _on_pick(sample_id: str, strict_value: bool, fail_on_value: str, state_value: dict[str, Any] | None):
            return on_sample(sample_id, strict_value, fail_on_value, state_value)

        for _sid, pick in picks.items():
            pick.click(
                _on_pick,
                inputs=[gr.State(_sid), strict, fail_on, state],
                outputs=outputs,
                show_progress="hidden",
            )
        scan_btn.click(on_scan, inputs=[text, upload, strict, fail_on, filename, state], outputs=outputs)
        upload.upload(on_scan, inputs=[text, upload, strict, fail_on, filename, state], outputs=outputs)
        demo.load(
            fn=None,
            js="""
() => {
  const pick = (id) => {
    if (!id) return;
    const host = document.getElementById("hcs-pick-" + id);
    if (!host) return;
    const real = host.tagName === "BUTTON" ? host : host.querySelector("button");
    if (real) real.click();
  };
  window.hcsPick = pick;
  document.addEventListener("click", (ev) => {
    const path = (ev.composedPath && ev.composedPath()) || [ev.target];
    let card = null;
    for (const n of path) {
      if (!n) continue;
      if (n.classList && n.classList.contains("hcs-card")) { card = n; break; }
      if (n.closest) { card = n.closest(".hcs-card"); if (card) break; }
    }
    if (!card) return;
    ev.preventDefault();
    pick(card.getAttribute("data-sample"));
  }, true);
}
""",
        )

    return demo


demo = build_app()

if __name__ == "__main__":
    # theme and css belong on launch() in Gradio 6. Hugging Face Spaces
    # runs this file as main. Do not hardcode server_name; Spaces must bind
    # on 0.0.0.0, and Gradio handles that in the Space environment.
    demo.launch(theme=THEME, css=_build_css())
