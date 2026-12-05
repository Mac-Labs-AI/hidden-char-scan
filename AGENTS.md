# Agent notes

The portable skill for running this tool is
[skills/hidden-char-scan/SKILL.md](skills/hidden-char-scan/SKILL.md). It is the
single source of truth for how an agent installs and runs the scanner, reads the
`--json` report, and interprets exit codes. Read it instead of guessing.

Quick start (Python 3.11+, standard library only). Install with
`pip install hidden-char-scan==0.1.1`, then:

```bash
hidden-char-scan --json PATH [PATH ...]
# or: python -m hidden_char_scan --json PATH [PATH ...]
```

Exit 0 is clean, 1 is a finding at the `--fail-on` level, 2 is an error
(not fully scanned; with `--require-scan`, also a run that scanned no files). The tool only detects; it never edits files, and it must not
be used to create or insert hidden characters.

Project: [project page](https://mac-labs-ai.github.io/hidden-char-scan/),
[live demo](https://huggingface.co/spaces/mackenzietechdocs/hidden-char-scan),
[source](https://github.com/Mac-Labs-AI/hidden-char-scan),
[openSUSE Hack Week 26](https://hackweek.opensuse.org/26/projects/hidden-char-scan).
