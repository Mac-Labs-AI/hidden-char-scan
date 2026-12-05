---
name: hidden-char-scan
description: Scan files or text for hidden, bidirectional, or confusable Unicode characters and report them as U+XXXX code points. Use when asked to check a file, diff, or pasted text for invisible, zero-width, direction-control, or lookalike characters before trusting or merging it. Detect-only; it never edits files.
---

# hidden-char-scan

`hidden-char-scan` is a detect-only scanner. It reports hidden, bidirectional,
and confusable Unicode characters that are already present in text, such as
zero-width spaces, right-to-left overrides, or a Cyrillic letter inside a Latin
word. This skill works with any AI agent or person that can run a shell command:
the command line is the primary interface. MCP is an optional extra (see the
end).

It does not rewrite or fix files, and it is not a way to create or insert hidden
characters. Do not use it for that.

## When to use it

- A file, pull request, spec file, systemd unit, JSON tool description, script,
  or pasted text should be checked for characters that are easy to miss in
  review.
- You want a machine-readable yes/no for CI or a pre-commit step.

## Requirements and install

- Python 3.11 or newer. The scanner uses only the Python standard library.
- It is not on a package index yet. From a checkout of the project, in the
  project directory:

  ```bash
  python -m pip install -e .
  ```

  After that, `hidden-char-scan` is on PATH. You can also skip installing and run
  it from the checkout with `PYTHONPATH=src python -m hidden_char_scan ...`
  (in the project directory) or with the project's virtual environment's Python.
  If a package index release exists later, `python -m pip install hidden-char-scan`
  will work; do not assume it does today.

Check that it runs: `python -m hidden_char_scan --version`.

## How to run it (shell, any agent)

Run from the directory whose files you want to scan. Paths are shown relative to
the directory you run it from (relative to the repository root for `--git-staged`
and `--git-diff`).

```bash
python -m hidden_char_scan --json PATH [PATH ...]    # files or directories
hidden-char-scan --json PATH [PATH ...]              # same, when installed
```

Other common forms:

```bash
python -m hidden_char_scan --json .                        # a whole tree
python -m hidden_char_scan --json --git-staged             # only files staged in git
python -m hidden_char_scan --json --git-diff=origin/main   # only files changed against a ref
python -m hidden_char_scan --json --git-diff=origin/main --added-lines-only   # only lines the diff adds
python -m hidden_char_scan --json --require-scan .         # exit 2 if no file was scanned
printf '%s' "$TEXT" | python -m hidden_char_scan --json --stdin   # text from standard input
printf '%s' "$JSON" | python -m hidden_char_scan --json --stdin --stdin-filename tool.json   # also checks \u escapes
python -m hidden_char_scan --strict PATH                   # stricter severities
python -m hidden_char_scan --allow U+00A0 PATH             # ignore a known, accepted code point
python -m hidden_char_scan --sarif -o results.sarif .      # SARIF 2.1.0 for code scanning
python -m hidden_char_scan --list-codes                    # detector codes
python -m hidden_char_scan --help
```

Add `--fail-on high|medium|info|never` to choose the lowest severity that counts
as a failure (default `medium`).

### Exit codes

- `0`: no finding at the `--fail-on` level, and no errors.
- `1`: at least one finding at the `--fail-on` level or higher.
- `2`: an error. Something could not be scanned (missing or unreadable path,
  a file over the size limit that you named, bad option, git missing or not a
  repository for `--git-*`, bad baseline, or no file scanned at all with
  `--require-scan`). Errors win over `1`.

Exit `2` means "not fully checked". Do not treat it as clean. Without
`--require-scan`, a run that scanned nothing exits `0` with `files_scanned: 0`;
check that number before calling a result clean, or pass `--require-scan`.

### Reading the `--json` report

```json
{
  "ok": false,
  "fail_on": "medium",
  "files_scanned": 1,
  "files_skipped": 0,
  "findings": [
    {
      "line": 3, "column": 25, "code": "INVISIBLE", "severity": "high",
      "codepoint": "U+200B", "name": "ZERO WIDTH SPACE",
      "why": "Invisible or format character. ...",
      "path": "docs/readme.md",
      "context": "Please review the change<U+200B>log before tagging."
    }
  ],
  "skipped": [{"path": "image.bin", "reason": "binary (contains a NUL byte)"}],
  "errors": [],
  "result": "fail",
  "exit_code": 1
}
```

- `result` is `ok`, `fail`, or `error`, and `exit_code` is the same status the
  command exits with. `ok` is true only for `result: ok`.
- Each finding has a detector `code` (`BIDI`, `INVISIBLE`, `UNUSUAL_SPACE`, `BOM`,
  `TAG`, `VARIATION_SELECTOR`, `DEPRECATED`, `CONTROL`, `CONFUSABLE`,
  `MIXED_SCRIPT`, `COMBINING`, `BLANK_LOOKALIKE`, `ENCODING`, `NONCHARACTER`,
  `REPLACEMENT`, `ESCAPED`), a `severity` (`high`, `medium`, `info`), a 1-based `line` and
  `column`, and a short `why`.
- `skipped` lists files deliberately not scanned (binary, too large, symbolic
  link, allowed path), each with a reason. `errors` lists anything that could not
  be read, and text files that contain NUL bytes (those are still scanned, but
  never count as clean).
- `files_ignored` counts files a directory walk did not read because of their
  file type, and `ignored_by_type` breaks that down by extension. If it is not
  zero, rerun with `--all-text` before treating the result as complete.
- `ESCAPED` (JSON, TOML, and YAML files only) is an escape sequence such as
  `\u202e` in the file text that stands for a flagged character; programs that
  load the file get the real character. `codepoint` is what it stands for and
  `escape` is the escape exactly as written (ASCII). Each escape is its own
  finding. Do not join a run of escapes into text or tell the person what they
  spell; report the code points and locations.
- With `--added-lines-only`, `added_lines_only` says how many findings on
  unchanged lines were left out and which files were reported whole (new,
  renamed, binary, or not diffable line by line).
- `require_scan: true` appears when `--require-scan` was set.
- Later versions may add fields; ignore ones you do not know.

### Reading the markers

The report never contains the hidden characters themselves, so nothing in it can
scramble your terminal or your own context. Instead:

- `U+200B` is a Unicode code point written as hex. Look it up by that number;
  `name` gives its Unicode name.
- `0xFF` (code `ENCODING`) is a raw byte that is not valid UTF-8. It is a byte
  value, not a code point.
- `<U+200B>` and `<0xFF>` inside `context` or a file name mark where such a
  character or byte sits in the line. The rest of the snippet is plain ASCII, and
  any non-ASCII letter also appears as `<U+XXXX>`, so a lookalike letter shows as
  its code point.
- `column` counts characters on the line, starting at 1.

## What to do with the result

1. Run the scan and read the exit code and `findings`.
2. Report each finding to the person with its `path:line:column`, `code`,
   `codepoint`, `name`, and `context`. Say whether it looks accidental (for
   example a no-break space in prose, or an emoji joiner) or needs review (a
   direction override in source code, a lookalike letter in an identifier).
3. Leave the decision to the file's owner. Do not remove or replace characters
   yourself unless the person explicitly asks you to edit that file; this tool
   never edits anything.
4. If the exit code is `2`, say what could not be scanned and why.

Known, accepted findings can be recorded with `--write-baseline PATH` and then
skipped with `--baseline PATH`, so only new findings fail. A baseline entry is
`path`, `line`, `column`, detector, and code (`U+XXXX`, or `0xNN` for `ENCODING`,
which is a byte). It is for findings someone has already reviewed, not for hiding
anything; if the file changes and a position moves, the entry stops matching.

## What it detects

Bidirectional controls, invisible and format characters, unusual spaces, byte
order marks, tag characters, stray variation selectors, deprecated controls,
escape sequences for those characters in JSON, TOML, and YAML,
control characters, lookalike letters and punctuation from another script,
mixed-script words, combining marks on Latin text, blank-looking characters,
bytes that are not valid UTF-8, noncharacters, and U+FFFD. The lookalike list is a
curated subset, not a complete confusables database. It scans text files only:
binaries found while walking a directory are skipped with a reason, and symbolic
links found while walking a directory are not followed. It never reports
private-use or unassigned code points, and it does not flag a word made entirely
of lookalike letters on a line with no Latin letters. Emoji keycaps and a
zero-width joiner or non-joiner after an Indic virama are normal text and do
not fail the default `--fail-on medium` (they show with `--strict`).

## Safety notes

- Detect-only. There is no option to modify, normalize, or "clean" files, and
  no option decodes escapes or hidden tag text into a message.
- Not a generator. Do not use it, or its output, to create, insert, or
  disguise hidden characters.
- A clean result means these detectors found nothing. It is not a security
  audit and says nothing about what a file means.

## Optional: MCP server

If your agent speaks the Model Context Protocol, the same scanner is available as
a stdio server. It is optional; everything above works without it.

```bash
python -m hidden_char_scan.mcp        # or: hidden-char-scan-mcp
```

It exposes two read-only tools, `scan_paths` (paths plus `fail_on`, `strict`,
`all_text`, `allow_codepoints`, `max_bytes`, `require_scan`, `include_context`,
`config`, `ignore_config`, `baseline`) and `scan_text` (`text`, optional
`filename` hint, which with a `.json`, `.toml`, or `.yaml` name also checks
escapes,
plus `fail_on`, `strict`, `allow_codepoints`, `include_context`, `config`,
`ignore_config`, `baseline`). Both return the same report as `--json`.
`scan_text` never returns the text it was given. By default the server loads a
config file from its working directory the same way the CLI does; pass
`ignore_config` to skip that. See the project README for client configuration.

## Project

Project page: https://mac-labs-ai.github.io/hidden-char-scan/ .
Live demo: https://huggingface.co/spaces/mackenzietechdocs/hidden-char-scan .
Source: https://github.com/Mac-Labs-AI/hidden-char-scan .
openSUSE Hack Week 26: https://hackweek.opensuse.org/26/projects/hidden-char-scan .
