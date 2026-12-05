"""Walk paths, skip binaries, and run the detectors.

Nothing is dropped silently: files that cannot be read, directories that
cannot be listed, and named paths that are missing are recorded as errors
(exit status 2); files that are deliberately not scanned (binary, too large,
symbolic links, allowed paths) are recorded as skipped with a reason.
"""

from __future__ import annotations

import fnmatch
from collections import Counter
import os
import stat as stat_mod
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from hidden_char_scan.config import ScanConfig
from hidden_char_scan.gitscope import IndexEntry
from hidden_char_scan.detect import (
    Finding,
    analyze_text,
    attach_context,
    filter_findings,
)
from hidden_char_scan.tables import (
    BINARY_SIGNATURES,
    CODE_EXTENSIONS,
    CODE_NAMES,
    EXTRA_SCAN_EXTENSIONS,
    PROSE_EXTENSIONS,
    PROSE_NAMES,
)

DEFAULT_EXTENSIONS = frozenset(
    CODE_EXTENSIONS | PROSE_EXTENSIONS | EXTRA_SCAN_EXTENSIONS
)
DEFAULT_NAMES = frozenset(CODE_NAMES | PROSE_NAMES)

SKIP_DIR_NAMES = frozenset(
    {
        ".git", ".hg", ".svn", ".bzr", ".jj",
        "__pycache__", ".venv", "venv", "node_modules",
        ".tox", ".nox", ".mypy_cache", ".pytest_cache", ".ruff_cache",
        ".eggs", ".idea", ".vscode",
    }
)


@dataclass
class SkippedFile:
    path: str
    reason: str


@dataclass
class ScanResult:
    findings: list[Finding] = field(default_factory=list)
    files_scanned: int = 0
    skipped: list[SkippedFile] = field(default_factory=list)
    errors: list[SkippedFile] = field(default_factory=list)
    # Files seen while walking a directory whose type is not scanned by
    # default (see --all-text), counted by extension. Not listed one by one.
    ignored: Counter[str] = field(default_factory=Counter)
    # True when --require-scan (require_scan) was set for this run.
    require_scan: bool = False
    # Set by --added-lines-only: findings left out because they are on lines
    # the diff did not add or change, and files reported whole instead.
    added_lines_only: bool = False
    outside_added_lines: int = 0
    whole_file: list[SkippedFile] = field(default_factory=list)

    @property
    def files_skipped(self) -> int:
        return len(self.skipped)

    @property
    def files_ignored(self) -> int:
        return sum(self.ignored.values())


@dataclass
class Discovery:
    """Files to read, as (path, named_explicitly) pairs, plus problems found."""

    files: list[tuple[Path, bool]] = field(default_factory=list)
    skipped: list[SkippedFile] = field(default_factory=list)
    errors: list[SkippedFile] = field(default_factory=list)
    ignored: Counter[str] = field(default_factory=Counter)


@dataclass
class ReadResult:
    text: str | None = None
    skip_reason: str | None = None
    error: str | None = None
    oversize: bool = False
    # The data contains NUL bytes. ``text`` stays None (as in 0.1.0) and
    # ``binary_text`` holds a UTF-8 (surrogateescape) decoding so the caller
    # can still scan it as text.
    binary: bool = False
    binary_text: str | None = None
    # Name of a recognized binary file format, from its first bytes.
    binary_format: str | None = None


def _rel_display(path: Path, cwd: Path) -> str:
    """Show ``path`` relative to ``cwd`` without resolving symbolic links."""

    absolute = Path(os.path.abspath(path))
    for base in (Path(os.path.abspath(cwd)), cwd):
        try:
            return str(absolute.relative_to(base))
        except ValueError:
            continue
    try:
        return str(path.resolve().relative_to(cwd.resolve()))
    except (ValueError, OSError):
        return str(path)


def display_path(path: Path, cwd: Path) -> str:
    """The path as it appears in reports when scanning from ``cwd``."""

    return _rel_display(path, cwd)


def _os_reason(exc: OSError) -> str:
    return exc.strerror or type(exc).__name__


def path_is_allowed(display_path: str, patterns: list[str]) -> bool:
    if not patterns:
        return False
    posix = display_path.replace("\\", "/")
    name = PurePosixPath(posix).name
    for pattern in patterns:
        pat = pattern.replace("\\", "/")
        if fnmatch.fnmatch(posix, pat) or fnmatch.fnmatch(name, pat):
            return True
        if pat.endswith("/**"):
            prefix = pat[:-3].rstrip("/")
            if posix == prefix or posix.startswith(prefix + "/"):
                return True
    return False


def should_skip_dir(name: str, *, skip_vcs: bool) -> bool:
    if not skip_vcs:
        # Bytecode and test caches are never source, even without --no-skip-vcs.
        return name in {"__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache"}
    return name in SKIP_DIR_NAMES or name.endswith(".egg-info")


def _has_shebang(path: Path) -> bool:
    try:
        with path.open("rb") as fh:
            return fh.read(2) == b"#!"
    except OSError:
        return False


def is_text_type(path: Path | str | None) -> bool:
    """True if the name has a source or document extension (or a known name)."""

    if not path:
        return False
    pure = PurePosixPath(str(path).replace("\\", "/"))
    suffix = pure.suffix.lower()
    if suffix in DEFAULT_EXTENSIONS:
        return True
    return suffix == "" and pure.name.lower() in DEFAULT_NAMES


def binary_format_of(data: bytes) -> str | None:
    """Name of a recognized binary file format, from the first bytes, if any."""

    for signature, name in BINARY_SIGNATURES:
        if data.startswith(signature):
            return name
    return None


def is_target_file(path: Path, *, all_text: bool) -> bool:
    """True if a file found while walking a directory should be scanned."""

    if all_text:
        return True
    suffix = path.suffix.lower()
    if suffix in DEFAULT_EXTENSIONS:
        return True
    if suffix == "":
        if path.name.lower() in DEFAULT_NAMES:
            return True
        # Extensionless scripts: only those that start with a shebang.
        return _has_shebang(path)
    return False


def read_text_file(path: Path, max_bytes: int = 0) -> ReadResult:
    """Read and decode a file.

    * NUL bytes mark the data as binary (``binary=True``). The text is still
      decoded so callers can scan it when the file is a source or document
      type, or was named explicitly (see :func:`_handle_binary`).
    * A UTF-16 or UTF-32 byte order mark selects that encoding.
    * Everything else is decoded as UTF-8 with ``surrogateescape`` so invalid
      bytes are kept (as U+DC80..U+DCFF) and reported by the ``ENCODING``
      detector instead of hiding the rest of the file.
    * ``max_bytes`` > 0 limits how much is read; larger files are flagged
      ``oversize`` and not decoded.
    """

    try:
        with path.open("rb") as fh:
            data = fh.read(max_bytes + 1) if max_bytes > 0 else fh.read()
    except OSError as exc:
        return ReadResult(error=f"cannot read file: {_os_reason(exc)}")
    return decode_bytes(data, max_bytes)


def decode_bytes(data: bytes, max_bytes: int = 0) -> ReadResult:
    """Decode file or stdin bytes with the same rules as :func:`read_text_file`."""

    if max_bytes > 0 and len(data) > max_bytes:
        return ReadResult(
            skip_reason=f"larger than {max_bytes} bytes (see --max-bytes)",
            oversize=True,
        )
    if data.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        try:
            return ReadResult(text=data.decode("utf-32"))
        except UnicodeDecodeError:
            return ReadResult(
                error="starts with a UTF-32 byte order mark but is not valid UTF-32"
            )
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            return ReadResult(text=data.decode("utf-16"))
        except UnicodeDecodeError:
            return ReadResult(
                error="starts with a UTF-16 byte order mark but is not valid UTF-16"
            )
    if b"\x00" in data:
        return ReadResult(
            skip_reason="binary (contains a NUL byte)",
            binary=True,
            binary_text=data.decode("utf-8", errors="surrogateescape"),
            binary_format=binary_format_of(data),
        )
    return ReadResult(text=data.decode("utf-8", errors="surrogateescape"))


def discover(
    paths: list[Path],
    *,
    skip_vcs: bool,
    all_text: bool,
    cwd: Path | None = None,
) -> Discovery:
    cwd = cwd or Path.cwd()
    disc = Discovery()
    seen: set[Path] = set()

    def add(file_path: Path, explicit: bool) -> None:
        try:
            resolved = file_path.resolve()
        except OSError:
            resolved = file_path
        if resolved in seen:
            return
        seen.add(resolved)
        disc.files.append((file_path, explicit))

    for path in paths:
        display = _rel_display(path, cwd)
        try:
            st = os.stat(path)  # follows a symlink that was named explicitly
        except FileNotFoundError:
            disc.errors.append(SkippedFile(display, "path does not exist"))
            continue
        except OSError as exc:
            disc.errors.append(SkippedFile(display, f"cannot access path: {_os_reason(exc)}"))
            continue

        if stat_mod.S_ISREG(st.st_mode):
            add(path, True)
            continue
        if not stat_mod.S_ISDIR(st.st_mode):
            disc.errors.append(
                SkippedFile(display, "not a regular file or directory")
            )
            continue

        def on_error(exc: OSError, _cwd: Path = cwd) -> None:
            name = Path(exc.filename) if exc.filename else path
            disc.errors.append(
                SkippedFile(
                    _rel_display(name, _cwd),
                    f"cannot read directory: {_os_reason(exc)}",
                )
            )

        for dirpath_str, dirnames, filenames in os.walk(
            path, onerror=on_error, followlinks=False
        ):
            dirpath = Path(dirpath_str)
            kept: list[str] = []
            for name in sorted(dirnames):
                child = dirpath / name
                if child.is_symlink():
                    disc.skipped.append(
                        SkippedFile(
                            _rel_display(child, cwd),
                            "symbolic link to a directory (not followed)",
                        )
                    )
                elif not should_skip_dir(name, skip_vcs=skip_vcs):
                    kept.append(name)
            dirnames[:] = kept
            for name in sorted(filenames):
                file_path = dirpath / name
                if file_path.is_symlink():
                    if is_target_file(file_path, all_text=all_text):
                        disc.skipped.append(
                            SkippedFile(
                                _rel_display(file_path, cwd),
                                "symbolic link (not followed)",
                            )
                        )
                    continue
                if file_path.is_file():
                    if is_target_file(file_path, all_text=all_text):
                        add(file_path, False)
                    else:
                        disc.ignored[file_path.suffix.lower() or "(no extension)"] += 1
    return disc


def collect_files(paths: list[Path], *, skip_vcs: bool, all_text: bool) -> list[Path]:
    """Return the files a scan of ``paths`` would read (no content is read)."""

    disc = discover(paths, skip_vcs=skip_vcs, all_text=all_text)
    return [p for p, _explicit in disc.files]


def _scan_decoded(
    text: str,
    display: str,
    config: ScanConfig,
    result: ScanResult,
    *,
    context: bool,
    name_hint: str | None = None,
) -> None:
    result.files_scanned += 1
    findings = analyze_text(
        text, path=display, strict=config.strict, name_hint=name_hint
    )
    findings = filter_findings(findings, allowed_codepoints=config.allow_codepoints)
    if context:
        findings = attach_context(findings, text)
    result.findings.extend(findings)


NUL_SCANNED_REASON = (
    "contains NUL bytes, so it is not clean text; it was scanned as text and "
    "is reported as an error so it cannot pass as clean"
)


def _handle_binary(
    read: ReadResult,
    display: str,
    config: ScanConfig,
    result: ScanResult,
    *,
    origin: str,
    context: bool,
    type_name: str | None = None,
    name_hint: str | None = None,
) -> None:
    """Decide what to do with data that contains NUL bytes.

    ``origin`` is ``walk`` (found while walking a directory), ``explicit``
    (named on the command line or in a tool call), ``git`` (listed by
    ``--git-staged`` or ``--git-diff``), or ``stdin``.

    * A source or document type (by extension, well-known name, or a ``#!``
      line) is scanned as text, and the file is also an error, so the run
      can never end as a clean OK.
    * Anything else named explicitly or read from standard input is an
      error. It is scanned as text too unless it starts with the signature
      of a known binary format.
    * A changed or staged file from git is scanned and reported as an error
      the same way, unless it is a recognized binary format (an image,
      archive, font, ...), which is listed as skipped.
    * Files found while walking a directory (only with ``--all-text``, or
      with a non-text extension) are listed as skipped, as before.
    """

    text = read.binary_text
    assert text is not None
    text_type = is_text_type(type_name or display) or text.startswith("#!")
    known = read.binary_format
    if text_type or (origin in ("explicit", "git", "stdin") and known is None):
        _scan_decoded(text, display, config, result, context=context, name_hint=name_hint)
        result.errors.append(SkippedFile(display, NUL_SCANNED_REASON))
        return
    if origin in ("explicit", "stdin"):
        result.errors.append(
            SkippedFile(
                display,
                f"binary ({known}, contains NUL bytes); named explicitly, so this is an error",
            )
        )
        return
    if origin == "git":
        result.skipped.append(SkippedFile(display, f"binary ({known})"))
        return
    result.skipped.append(SkippedFile(display, read.skip_reason or "binary (contains a NUL byte)"))


def _scan_discovered(
    files: list[tuple[Path, bool]],
    config: ScanConfig,
    result: ScanResult,
    *,
    cwd: Path,
    context: bool,
    from_git: bool = False,
) -> None:
    for file_path, explicit in files:
        display = _rel_display(file_path, cwd)
        if path_is_allowed(display, config.allow_paths):
            result.skipped.append(SkippedFile(display, "allowed path"))
            continue
        read = read_text_file(file_path, config.max_bytes)
        if read.error is not None:
            result.errors.append(SkippedFile(display, read.error))
            continue
        if read.binary:
            origin = "git" if from_git else ("explicit" if explicit else "walk")
            _handle_binary(read, display, config, result, origin=origin, context=context)
            continue
        if read.skip_reason is not None:
            if read.oversize and explicit:
                # A file named on the command line must not be passed over
                # quietly, or CI could miss it.
                result.errors.append(
                    SkippedFile(
                        display,
                        f"{read.skip_reason}; named explicitly, so this is an error",
                    )
                )
            else:
                result.skipped.append(SkippedFile(display, read.skip_reason))
            continue
        assert read.text is not None
        _scan_decoded(read.text, display, config, result, context=context)


def scan_paths(
    paths: list[Path],
    config: ScanConfig,
    *,
    cwd: Path | None = None,
    context: bool = True,
) -> ScanResult:
    cwd = cwd or Path.cwd()
    result = ScanResult()
    disc = discover(paths, skip_vcs=config.skip_vcs, all_text=config.all_text, cwd=cwd)
    result.skipped.extend(disc.skipped)
    result.errors.extend(disc.errors)
    result.ignored.update(disc.ignored)
    _scan_discovered(disc.files, config, result, cwd=cwd, context=context)
    return result


def scan_named_files(
    files: list[Path],
    config: ScanConfig,
    *,
    cwd: Path | None = None,
    context: bool = True,
    result: ScanResult | None = None,
    from_git: bool = True,
) -> ScanResult:
    """Scan exactly these files (each treated as named explicitly).

    Used for lists produced by git. A symbolic link or directory in the list
    (for example a submodule) is recorded as skipped, never followed.
    """

    cwd = cwd or Path.cwd()
    result = result if result is not None else ScanResult()
    todo: list[tuple[Path, bool]] = []
    for path in files:
        display = _rel_display(path, cwd)
        if path.is_symlink():
            result.skipped.append(SkippedFile(display, "symbolic link (not followed)"))
        elif path.is_dir():
            result.skipped.append(SkippedFile(display, "directory or submodule (not scanned)"))
        elif not path.exists():
            result.errors.append(SkippedFile(display, "path does not exist"))
        else:
            todo.append((path, True))
    _scan_discovered(todo, config, result, cwd=cwd, context=context, from_git=from_git)
    return result


NOTHING_SCANNED_PATH = "<no files>"
NOTHING_SCANNED_REASON = (
    "no files were scanned and --require-scan (require_scan) is set, so "
    "this run cannot pass as clean"
)


def enforce_require_scan(result: ScanResult, config: ScanConfig) -> ScanResult:
    """With ``require_scan``, record an error when no file was scanned.

    The error makes the exit status 2 and the JSON ``result`` ``error``.
    Without ``require_scan`` nothing changes (the run is OK with a note).
    """

    result.require_scan = config.require_scan
    if config.require_scan and result.files_scanned == 0:
        result.errors.append(SkippedFile(NOTHING_SCANNED_PATH, NOTHING_SCANNED_REASON))
    return result


def limit_to_added_lines(
    result: ScanResult, lines_by_path: dict[str, "set[int] | str"]
) -> ScanResult:
    """Keep only findings on added or changed lines (``--added-lines-only``).

    ``lines_by_path`` maps a displayed path to the set of added line numbers,
    or to a reason string when the file is reported whole (a new file, a
    binary diff, a file git could not diff, ...). A finding whose path is
    not in the map is always kept, so nothing is dropped by accident.
    """

    result.added_lines_only = True
    kept: list[Finding] = []
    for finding in result.findings:
        allowed = lines_by_path.get(finding.path or "")
        if allowed is None or isinstance(allowed, str) or finding.line in allowed:
            kept.append(finding)
        else:
            result.outside_added_lines += 1
    result.findings = kept
    for path, value in sorted(lines_by_path.items()):
        if isinstance(value, str):
            result.whole_file.append(SkippedFile(path, value))
    return result


STDIN_NAME = "<stdin>"
TEXT_NAME = "<text>"


def scan_bytes(
    data: bytes,
    config: ScanConfig,
    *,
    display: str = STDIN_NAME,
    name_hint: str | None = None,
    context: bool = True,
    result: ScanResult | None = None,
    origin: str = "stdin",
) -> ScanResult:
    """Scan in-memory bytes (standard input, or a staged blob) as one input."""

    result = result if result is not None else ScanResult()
    read = decode_bytes(data, config.max_bytes)
    if read.error is not None:
        result.errors.append(SkippedFile(display, read.error))
    elif read.binary:
        _handle_binary(
            read,
            display,
            config,
            result,
            origin=origin,
            context=context,
            type_name=name_hint if origin == "stdin" else display,
            name_hint=name_hint,
        )
    elif read.skip_reason is not None:
        if read.oversize:
            result.errors.append(
                SkippedFile(
                    display,
                    f"{read.skip_reason}; read explicitly, so this is an error",
                )
            )
        else:
            result.skipped.append(SkippedFile(display, read.skip_reason))
    else:
        assert read.text is not None
        _scan_decoded(
            read.text, display, config, result, context=context, name_hint=name_hint
        )
    return result


def scan_text(
    text: str,
    config: ScanConfig,
    *,
    display: str = TEXT_NAME,
    name_hint: str | None = None,
    context: bool = True,
    result: ScanResult | None = None,
) -> ScanResult:
    """Scan a Python string. Lone surrogates are allowed and are reported."""

    result = result if result is not None else ScanResult()
    size = len(text.encode("utf-8", errors="surrogatepass"))
    if config.max_bytes > 0 and size > config.max_bytes:
        result.errors.append(
            SkippedFile(
                display,
                f"larger than {config.max_bytes} bytes (see max_bytes); "
                "read explicitly, so this is an error",
            )
        )
        return result
    _scan_decoded(text, display, config, result, context=context, name_hint=name_hint)
    return result


def scan_index_entries(
    entries: list[IndexEntry],
    config: ScanConfig,
    *,
    cwd: Path | None = None,
    context: bool = True,
    result: ScanResult | None = None,
) -> ScanResult:
    """Scan staged index blobs (used by ``--git-staged``).

    Symlinks and gitlinks/submodules are skipped, never followed. An oversize
    staged file is an error, the same as a file named on the command line.
    """

    cwd = cwd or Path.cwd()
    result = result if result is not None else ScanResult()
    for entry in entries:
        display = _rel_display(entry.path, cwd)
        if entry.is_symlink:
            result.skipped.append(SkippedFile(display, "symbolic link (not followed)"))
            continue
        if entry.is_gitlink:
            result.skipped.append(SkippedFile(display, "directory or submodule (not scanned)"))
            continue
        if path_is_allowed(display, config.allow_paths):
            result.skipped.append(SkippedFile(display, "allowed path"))
            continue
        if entry.error is not None:
            result.errors.append(SkippedFile(display, entry.error))
            continue
        if entry.skip_reason is not None:
            if "larger than" in entry.skip_reason:
                result.errors.append(
                    SkippedFile(
                        display,
                        f"{entry.skip_reason}; named explicitly, so this is an error",
                    )
                )
            else:
                result.skipped.append(SkippedFile(display, entry.skip_reason))
            continue
        if entry.content is None:
            result.errors.append(SkippedFile(display, "could not read the staged blob"))
            continue
        scan_bytes(
            entry.content, config, display=display, context=context, result=result, origin="git"
        )
    return result
