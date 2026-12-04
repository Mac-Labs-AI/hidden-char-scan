"""Command-line interface for hidden-char-scan."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from hidden_char_scan import __version__
from hidden_char_scan.config import (
    FAIL_ON_LEVELS,
    ConfigError,
    find_default_config,
    load_toml_file,
    merge_config,
)
from hidden_char_scan.baseline import (
    BaselineError,
    BaselineStats,
    load_baseline,
    write_baseline,
)
from hidden_char_scan.catalog import DETECTORS
from hidden_char_scan.gitscope import (
    GitScopeError,
    diff_files,
    staged_index,
    within,
    within_entries,
)
from hidden_char_scan.report import exit_status, format_json, format_text
from hidden_char_scan.sarif import format_sarif
from hidden_char_scan.scan import (
    ScanResult,
    scan_bytes,
    scan_index_entries,
    scan_named_files,
    scan_paths,
)

DETECTOR_HELP = "Detector codes\n" + "\n".join(
    f"  {code:<20} {description}" for code, description in DETECTORS
)

EXAMPLES = """
Examples
  hidden-char-scan docs/ src/                scan directories
  hidden-char-scan --json src/               machine-readable report (agents)
  hidden-char-scan --git-staged              only files staged for commit
  hidden-char-scan --git-diff=origin/main    only files changed against a ref
  some-command | hidden-char-scan --stdin    scan standard input (shown as <stdin>)
  hidden-char-scan --sarif -o results.sarif  SARIF 2.1.0 for code scanning
  hidden-char-scan --write-baseline hcs-baseline.json .
  hidden-char-scan --baseline hcs-baseline.json .

Exit status: 0 no finding at --fail-on, 1 finding at --fail-on or higher,
2 error (usage, git, unreadable input, bad baseline).
"""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hidden-char-scan",
        description=(
            "Scan text files for hidden, bidirectional, or confusable Unicode "
            "characters that are easy to miss in review."
        ),
        epilog=(
            EXAMPLES.strip("\n")
            + "\n\nThis tool only reports characters already present in files."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "paths",
        nargs="*",
        type=Path,
        help=(
            "Files or directories to scan (default: current directory). "
            "A lone - reads standard input. With --git-staged or --git-diff, "
            "paths limit which changed files are scanned."
        ),
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Write a JSON report to standard output.",
    )
    parser.add_argument(
        "--sarif",
        action="store_true",
        help=(
            "Write a SARIF 2.1.0 report instead of text or JSON. Rule ids are "
            "the detector codes. Cannot be combined with --json."
        ),
    )
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        metavar="PATH",
        help="Write the report to PATH instead of standard output.",
    )
    parser.add_argument(
        "--no-context",
        action="store_true",
        dest="no_context",
        help=(
            "Leave out the sanitized line snippet (the line around each "
            "finding, hidden characters shown as U+XXXX markers)."
        ),
    )
    scope = parser.add_argument_group("what to scan")
    scope.add_argument(
        "--stdin",
        action="store_true",
        help="Read text from standard input. It is shown as <stdin>. Same as a lone - path.",
    )
    scope.add_argument(
        "--stdin-filename",
        metavar="NAME",
        dest="stdin_filename",
        help=(
            "File name to treat standard input as when choosing code or prose "
            "severity (for example example.py). Never shown in the report."
        ),
    )
    scope.add_argument(
        "--git-staged",
        action="store_true",
        dest="git_staged",
        help=(
            "Scan only files staged in git (added, copied, modified, renamed). "
            "The index (staged) content is read, not later unstaged edits. "
            "Exit 2 if git is missing or this is not a repository."
        ),
    )
    scope.add_argument(
        "--git-diff",
        nargs="?",
        const="HEAD",
        default=None,
        metavar="REF",
        dest="git_diff",
        help=(
            "Scan only files changed against REF (default HEAD, which covers "
            "staged and unstaged changes); REF may be A..B or A...B. Write "
            "--git-diff=REF to be unambiguous. Exit 2 if git is missing, this "
            "is not a repository, or REF does not exist."
        ),
    )
    baseline = parser.add_argument_group(
        "baseline (known, accepted findings; not a way to hide new ones)"
    )
    baseline.add_argument(
        "--baseline",
        type=Path,
        metavar="PATH",
        help=(
            "Ignore findings listed in this baseline file, so only new ones "
            "count. Matches path, line, column, detector, and code (U+XXXX; "
            "for ENCODING, the byte 0xNN)."
        ),
    )
    baseline.add_argument(
        "--write-baseline",
        type=Path,
        metavar="PATH",
        dest="write_baseline",
        help=(
            "Write the current findings to PATH as a baseline and exit 0 "
            "(exit 2 on errors, and then nothing is written). Review the file."
        ),
    )
    parser.add_argument(
        "--fail-on",
        choices=FAIL_ON_LEVELS,
        default=None,
        dest="fail_on",
        help=(
            "Exit with status 1 when a finding at this severity or higher is "
            "present (default: medium; info when --strict is set)."
        ),
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help=(
            "Raise severity for some otherwise-low findings (for example a "
            "leading BOM, NBSP, or emoji ZWJ) and fail on info unless "
            "--fail-on is set."
        ),
    )
    parser.add_argument(
        "--allow",
        action="append",
        default=[],
        metavar="CODEPOINT",
        help="Ignore a code point globally (repeatable). Example: --allow U+00A0.",
    )
    parser.add_argument(
        "--allow-path",
        action="append",
        default=[],
        metavar="GLOB",
        dest="allow_path",
        help="Ignore files whose path matches this glob (repeatable).",
    )
    parser.add_argument(
        "--max-bytes",
        type=int,
        default=None,
        metavar="N",
        dest="max_bytes",
        help=(
            "Skip files larger than N bytes (default: 33554432, i.e. 32 MiB; "
            "0 means no limit). A skipped file is listed in the report; a "
            "file named on the command line that is too large is an error."
        ),
    )
    parser.add_argument(
        "--config",
        type=Path,
        help=(
            "TOML config file (default: hidden-char-scan.toml or "
            ".hidden-char-scan.toml in the current directory or a parent, "
            "stopping at a directory that contains .git)."
        ),
    )
    parser.add_argument(
        "--no-skip-vcs",
        action="store_true",
        help="Do not skip VCS and tool-cache directories such as .git or node_modules.",
    )
    parser.add_argument(
        "--all-text",
        action="store_true",
        help="Scan any valid UTF-8 text file, not only known source and document extensions.",
    )
    parser.add_argument(
        "--list-codes",
        action="store_true",
        help="List detector codes and exit.",
    )
    parser.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="With the text report, print only findings and errors (no summary).",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"hidden-char-scan {__version__}",
    )
    return parser


def _read_stdin(max_bytes: int) -> bytes:
    stream = getattr(sys.stdin, "buffer", None)
    limit = max_bytes + 1 if max_bytes > 0 else -1
    if stream is not None:
        return stream.read(limit)
    return sys.stdin.read(limit).encode("utf-8", errors="surrogateescape")


def _emit(text: str, output: Path | None) -> bool:
    if output is None:
        sys.stdout.write(text)
        return True
    try:
        output.write_text(text, encoding="utf-8")
    except OSError as exc:
        sys.stderr.write(
            f"hidden-char-scan: cannot write {output}: {exc.strerror or exc}\n"
        )
        return False
    return True


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list_codes:
        sys.stdout.write(DETECTOR_HELP + "\n")
        return 0

    named = list(args.paths)
    use_stdin = args.stdin or any(str(p) == "-" for p in named)
    named = [p for p in named if str(p) != "-"]
    use_git = args.git_staged or args.git_diff is not None
    if args.json and args.sarif:
        parser.error("--json and --sarif cannot be used together")
    if args.git_staged and args.git_diff is not None:
        parser.error("--git-staged and --git-diff cannot be used together")
    if use_git and use_stdin:
        parser.error("standard input cannot be combined with --git-staged or --git-diff")
    if args.baseline is not None and args.write_baseline is not None:
        parser.error("--baseline and --write-baseline cannot be used together")
    if args.stdin_filename and not use_stdin:
        parser.error("--stdin-filename needs --stdin (or a - path)")

    try:
        if args.config is not None:
            base = load_toml_file(args.config)
        else:
            found = find_default_config()
            base = load_toml_file(found) if found else None
        config = merge_config(
            base,
            fail_on=args.fail_on,
            strict=True if args.strict else None,
            skip_vcs=False if args.no_skip_vcs else None,
            all_text=True if args.all_text else None,
            max_bytes=args.max_bytes,
            allow_codepoints=args.allow,
            allow_paths=args.allow_path,
        )
    except ConfigError as exc:
        sys.stderr.write(f"hidden-char-scan: {exc}\n")
        return 2

    baseline = None
    baseline_path = args.baseline
    if baseline_path is None and args.write_baseline is None and config.baseline:
        baseline_path = Path(config.baseline)
    if baseline_path is not None:
        try:
            baseline = load_baseline(baseline_path)
        except BaselineError as exc:
            sys.stderr.write(f"hidden-char-scan: {exc}\n")
            return 2

    context = not args.no_context
    result: ScanResult
    if use_git:
        try:
            if args.git_staged:
                root, entries = staged_index(Path.cwd(), max_bytes=config.max_bytes)
            else:
                root, files = diff_files(Path.cwd(), args.git_diff)
        except GitScopeError as exc:
            sys.stderr.write(f"hidden-char-scan: {exc}\n")
            return 2
        if args.git_staged:
            entries = within_entries(entries, named)
            # Paths are shown relative to the repository root. Content comes
            # from the index, not the working tree.
            result = scan_index_entries(entries, config, cwd=root, context=context)
        else:
            files = within(files, named)
            result = scan_named_files(files, config, cwd=root, context=context)
    else:
        if named or not use_stdin:
            paths = named if named else [Path(".")]
            result = scan_paths(paths, config, context=context)
        else:
            result = ScanResult()
        if use_stdin:
            scan_bytes(
                _read_stdin(config.max_bytes),
                config,
                name_hint=args.stdin_filename,
                context=context,
                result=result,
            )

    fail_on = config.effective_fail_on()

    stats: BaselineStats | None = None
    if baseline is not None:
        result.findings, stats = baseline.apply(result.findings)

    if args.sarif:
        text = format_sarif(result, baseline=stats)
    elif args.json:
        text = format_json(result, fail_on=fail_on, baseline=stats)
    else:
        text = format_text(result, fail_on=fail_on, quiet=args.quiet, baseline=stats)
    if not _emit(text, args.output):
        return 2

    if args.write_baseline is not None:
        if result.errors:
            sys.stderr.write(
                "hidden-char-scan: not writing the baseline because some "
                "inputs could not be scanned\n"
            )
            return 2
        try:
            count = write_baseline(args.write_baseline, result.findings)
        except BaselineError as exc:
            sys.stderr.write(f"hidden-char-scan: {exc}\n")
            return 2
        sys.stderr.write(
            f"hidden-char-scan: wrote {count} baseline "
            f"entr{'y' if count == 1 else 'ies'} to {args.write_baseline}\n"
        )
        return 0

    return exit_status(result, fail_on)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
