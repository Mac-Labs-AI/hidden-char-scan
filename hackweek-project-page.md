# hidden-char-scan: catch hidden and confusable Unicode in files agents read

Title on the Hack Week 26 form: **hidden-char-scan**

Project logo (shown next to the title): `docs/brand/logo-icon-square-512.png` in the repository (https://github.com/Mac-Labs-AI/hidden-char-scan/blob/main/docs/brand/logo-icon-square-512.png). The SVG sources and other sizes are in `docs/brand/`.

Author: Mackenzie O'Brien (Mac Labs AI)

Suggested tags: `python`, `unicode`, `security`, `ai`, `mcp`, `quality`

Theme: Hack Week 26, "Hack to the Future"

The project is registered at https://hackweek.opensuse.org/26/projects/hidden-char-scan. The sections below are the writeup prepared for that page. The public source repository is https://github.com/Mac-Labs-AI/hidden-char-scan.

---

## Description

AI coding agents and review tools routinely read markdown, RPM spec files, systemd unit files, JSON (including MCP tool descriptors), and source code. Those files are usually reviewed as ordinary text. Some Unicode characters do not show up clearly in a terminal or a diff: invisible format characters, bidirectional controls that can change the visual order of a line, and lookalike letters from another alphabet inside an otherwise Latin word.

**hidden-char-scan** is an MIT-licensed Python 3.11+ command-line tool that reports those characters when they are already present in a file. It is a detector, not a rewriter, and it is not a general security auditor. The implementation stays on the standard library (plus pytest for tests).

The tool recurses directories, skips binaries and (by default) VCS or cache directories, and writes a human report, JSON, or SARIF 2.1.0. It can scan only the files git reports as changed, read standard input, show a sanitized snippet of the line around each finding, and use a baseline file so a build fails only on new findings (the baseline is for known, accepted findings, not for hiding them). Findings include a detector code, severity, line and column, code point, and a short explanation. Reports print code points as `U+202E` rather than emitting the raw character, so a bidirectional control cannot scramble the output. `--allow`, a TOML config file (found by walking up to the repository root), `--fail-on`, `--strict`, and a file-size limit are supported so the default run stays useful: known-legitimate cases such as a zero-width joiner in an emoji sequence, or a full paragraph of Russian, are not treated as failures.

For people and automation that run it, the repository includes a GitHub Actions example, a pre-commit hook, and an optional MCP server (read-only `scan_paths` and `scan_text` tools) plus a portable agent skill, so an AI agent can run the same detector from a shell or over MCP. The MCP server is part of this project; it is not listed in any registry.

The Hack Week project page is at https://hackweek.opensuse.org/26/projects/hidden-char-scan. The project site is at https://mac-labs-ai.github.io/hidden-char-scan/ , and a live demo runs on a free CPU Hugging Face Space at https://huggingface.co/spaces/mackenzietechdocs/hidden-char-scan : choose a prepared sample or paste text, and findings come back as `U+XXXX` code points. The demo only reports what is already in the input. This project is a practical quality check for files that both humans and agents read. It is a good fit for packaging, documentation, systemd units, and MCP tool descriptions in the openSUSE and SUSE world.

## Goals for this Hack Week

- Ship an installable Python package (published on PyPI: `pip install hidden-char-scan`) with a `hidden-char-scan` console script.
- Cover the main detectors: invisible and format characters, bidirectional controls, mixed-script and confusable letters, combining marks on Latin text, a short curated list of lookalike punctuation and digits, unexpected tag characters, misplaced variation selectors, deprecated controls, noncharacters, and bytes that are not valid UTF-8, with severity that does not drown real findings in noise.
- Never skip a problem file silently: invalid UTF-8 is still scanned and reported, and unreadable files, directories, and oversize named files are errors with a distinct exit status.
- Scan the file types agents actually read: markdown, RPM spec and `.changes` files, systemd units, `.desktop` files, JSON (MCP tool descriptors), plain text, and Python or shell source, including extensionless scripts with a shebang line.
- Provide human, `--json`, and SARIF output, `--fail-on`, `--strict`, allowlists for code points and paths, a sanitized context snippet on each finding, and a baseline for known accepted findings.
- Fit into workflows: a GitHub Actions example, a pre-commit hook, scans of only staged or changed files, and standard input.
- Make it easy for an agent to run: a documented `--json` command line, a portable agent skill, and an optional stdlib-only, detect-only MCP server (`scan_paths`, `scan_text`).
- Land pytest coverage and fixture files that contain the actual code points under test, plus clean fixtures that must pass.
- Write a short README (install, usage, what it flags, what it does not do) and publish the code under the MIT license in a public repository (https://github.com/Mac-Labs-AI/hidden-char-scan), with a GitHub Pages project site at https://mac-labs-ai.github.io/hidden-char-scan/ and a live Gradio demo on a free CPU Hugging Face Space.

## Resources

### Created materials

- openSUSE Hack Week 26 project page: https://hackweek.opensuse.org/26/projects/hidden-char-scan
- Project site (GitHub Pages): https://mac-labs-ai.github.io/hidden-char-scan/
- PyPI package: https://pypi.org/project/hidden-char-scan/
- Live demo (Hugging Face Space, free CPU): https://huggingface.co/spaces/mackenzietechdocs/hidden-char-scan
- Source repository: https://github.com/Mac-Labs-AI/hidden-char-scan
- README (install, usage, what it flags, and what it does not do): https://github.com/Mac-Labs-AI/hidden-char-scan/blob/main/README.md
- MIT license: https://github.com/Mac-Labs-AI/hidden-char-scan/blob/main/LICENSE
- Study proposal: https://github.com/Mac-Labs-AI/hidden-char-scan/blob/main/study/proposal.md
- Portable agent skill: https://github.com/Mac-Labs-AI/hidden-char-scan/blob/main/skills/hidden-char-scan/SKILL.md
- Agent notes: https://github.com/Mac-Labs-AI/hidden-char-scan/blob/main/AGENTS.md
- Optional MCP server config examples: https://github.com/Mac-Labs-AI/hidden-char-scan/tree/main/examples/mcp
- GitHub Actions example: https://github.com/Mac-Labs-AI/hidden-char-scan/blob/main/examples/github-actions/hidden-char-scan.yml
- pre-commit example: https://github.com/Mac-Labs-AI/hidden-char-scan/blob/main/examples/pre-commit-config.yaml
- Repository CI: https://github.com/Mac-Labs-AI/hidden-char-scan/tree/main/.github/workflows
- Gradio Space source: https://github.com/Mac-Labs-AI/hidden-char-scan/tree/main/space
- Tests and fixtures: https://github.com/Mac-Labs-AI/hidden-char-scan/tree/main/tests
- Project logo (SVG sources and PNG sizes): https://github.com/Mac-Labs-AI/hidden-char-scan/tree/main/docs/brand

### What you need to run it

- Python 3.11 or newer; standard-library Unicode data (`unicodedata`). No large Unicode database dependency.
- pytest for the test suite (`pip install -e ".[dev]"`).
- Collaborators welcome: more file-type profiles, a broader lookalike list, packaging for openSUSE, or review of false positives on real packages and docs.
- Related reading: the Unicode Standard (format and bidirectional characters) and Unicode Technical Standard #39 (Unicode Security Mechanisms). This tool uses a curated subset rather than shipping a full confusable database.
