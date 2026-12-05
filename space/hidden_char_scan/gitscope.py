"""List the files git reports as changed, for ``--git-staged`` and ``--git-diff``.

File *names* come from git. For ``--git-diff``, the working-tree copy of each
file is scanned. For ``--git-staged``, the *index* (staged) blob is scanned, so
later unstaged edits are not part of the report. Anything that goes wrong (git
is not installed, the directory is not a repository, the revision does not
exist) is a :class:`GitScopeError`, which the command line turns into exit
status 2. It never falls back to scanning everything.
"""

from __future__ import annotations

import os
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

from hidden_char_scan.detect import safe_ascii

GIT_TIMEOUT_SECONDS = 60


class GitScopeError(RuntimeError):
    """git could not produce the list of changed files."""


def _run(args: list[str], cwd: Path) -> bytes:
    try:
        proc = subprocess.run(
            ["git", *args],
            cwd=cwd,
            capture_output=True,
            timeout=GIT_TIMEOUT_SECONDS,
            check=False,
        )
    except FileNotFoundError as exc:
        raise GitScopeError("git was not found; install git or scan paths directly") from exc
    except subprocess.TimeoutExpired as exc:
        raise GitScopeError(f"git timed out after {GIT_TIMEOUT_SECONDS} seconds") from exc
    except OSError as exc:
        raise GitScopeError(f"could not run git: {exc.strerror or exc}") from exc
    if proc.returncode != 0:
        detail = proc.stderr.decode("utf-8", errors="replace").strip().splitlines()
        message = safe_ascii(detail[-1]) if detail else f"exit status {proc.returncode}"
        raise GitScopeError(f"git {args[0]} failed: {message}")
    return proc.stdout


def repository_root(cwd: Path) -> Path:
    """Return the top-level directory of the repository containing ``cwd``."""

    try:
        out = _run(["rev-parse", "--show-toplevel"], cwd)
    except GitScopeError as exc:
        if "not a git repository" in str(exc):
            raise GitScopeError(
                "not inside a git repository; --git-staged and --git-diff need one"
            ) from exc
        raise
    text = os.fsdecode(out).strip()
    if not text:
        raise GitScopeError("not inside a git repository (a bare repository has no files)")
    return Path(text)


def _check_revision(rev: str, root: Path) -> None:
    if not rev or rev.startswith("-"):
        raise GitScopeError("invalid git revision")
    sides = [rev]
    for sep in ("...", ".."):
        if sep in rev:
            sides = rev.split(sep, 1)
            break
    for side in sides:
        target = (side or "HEAD") + "^{commit}"
        try:
            _run(["rev-parse", "--verify", "--quiet", target], root)
        except GitScopeError as exc:
            raise GitScopeError(
                f"{safe_ascii(side)!r} is not a git revision "
                "(to give a path after --git-diff, write --git-diff=REF or put the path first)"
            ) from exc


def _names(out: bytes, root: Path) -> list[Path]:
    names = [n for n in out.split(b"\0") if n]
    return [root / os.fsdecode(n) for n in names]


SYMLINK_MODE = "120000"
GITLINK_MODE = "160000"


@dataclass
class IndexEntry:
    """One staged path, with its index blob (or a skip/error instead)."""

    path: Path
    mode: str
    sha: str
    content: bytes | None = None
    skip_reason: str | None = None
    error: str | None = None

    @property
    def is_symlink(self) -> bool:
        return self.mode == SYMLINK_MODE

    @property
    def is_gitlink(self) -> bool:
        return self.mode == GITLINK_MODE


def _index_stage0(root: Path) -> dict[str, tuple[str, str]]:
    """Map repository-relative path -> (mode, sha) for stage 0 (normal index)."""

    out = _run(["ls-files", "--stage", "-z"], root)
    staged: dict[str, tuple[str, str]] = {}
    unmerged: set[str] = set()
    for rec in out.split(b"\0"):
        if not rec:
            continue
        try:
            meta, path_b = rec.split(b"\t", 1)
            mode_b, sha_b, stage_b = meta.split(b" ")
        except ValueError as exc:
            raise GitScopeError("unexpected git ls-files --stage output") from exc
        path = os.fsdecode(path_b)
        if stage_b != b"0":
            unmerged.add(path)
            continue
        staged[path] = (mode_b.decode("ascii"), sha_b.decode("ascii"))
    for path in unmerged:
        staged.pop(path, None)
        staged[path] = ("", "")  # sentinel: unmerged
    return staged


def _fetch_blobs(root: Path, shas: list[str], *, max_bytes: int) -> dict[str, bytes | str]:
    """Return sha -> content, or sha -> error string. Skip fetching oversize blobs."""

    if not shas:
        return {}
    unique = list(dict.fromkeys(shas))
    # First learn sizes so a huge staged file is not loaded into memory.
    try:
        proc = subprocess.run(
            ["git", "cat-file", "--batch-check"],
            cwd=root,
            input=b"".join(s.encode("ascii") + b"\n" for s in unique),
            capture_output=True,
            timeout=GIT_TIMEOUT_SECONDS,
            check=False,
        )
    except FileNotFoundError as exc:
        raise GitScopeError("git was not found; install git or scan paths directly") from exc
    except (subprocess.TimeoutExpired, OSError) as exc:
        raise GitScopeError(f"could not run git cat-file: {exc}") from exc
    if proc.returncode != 0:
        detail = proc.stderr.decode("utf-8", errors="replace").strip().splitlines()
        message = safe_ascii(detail[-1]) if detail else f"exit status {proc.returncode}"
        raise GitScopeError(f"git cat-file failed: {message}")
    want: list[str] = []
    result: dict[str, bytes | str] = {}
    lines = proc.stdout.splitlines()
    if len(lines) != len(unique):
        raise GitScopeError("git cat-file --batch-check returned an unexpected number of lines")
    for sha, line in zip(unique, lines, strict=True):
        text = line.decode("ascii", errors="replace")
        if text.endswith(" missing") or " missing" in text:
            result[sha] = "staged object is missing from the git database"
            continue
        parts = text.split()
        if len(parts) < 3 or parts[1] != "blob":
            result[sha] = f"staged object is not a blob ({safe_ascii(text[:60])})"
            continue
        try:
            size = int(parts[2])
        except ValueError:
            result[sha] = "staged object size was not a number"
            continue
        if max_bytes > 0 and size > max_bytes:
            result[sha] = f"OVERSIZE:{size}"
            continue
        want.append(sha)
    if want:
        try:
            proc = subprocess.run(
                ["git", "cat-file", "--batch"],
                cwd=root,
                input=b"".join(s.encode("ascii") + b"\n" for s in want),
                capture_output=True,
                timeout=GIT_TIMEOUT_SECONDS,
                check=False,
            )
        except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as exc:
            raise GitScopeError(f"could not run git cat-file: {exc}") from exc
        if proc.returncode != 0:
            raise GitScopeError("git cat-file --batch failed")
        data = proc.stdout
        pos = 0
        for sha in want:
            nl = data.find(b"\n", pos)
            if nl < 0:
                raise GitScopeError("truncated git cat-file --batch output")
            header = data[pos:nl].decode("ascii", errors="replace")
            parts = header.split()
            if len(parts) < 3 or parts[1] != "blob":
                raise GitScopeError(f"unexpected git cat-file header: {safe_ascii(header[:60])}")
            size = int(parts[2])
            start = nl + 1
            end = start + size
            if end > len(data):
                raise GitScopeError("truncated git cat-file --batch content")
            result[sha] = data[start:end]
            # A trailing newline follows each blob.
            pos = end + 1 if end < len(data) and data[end:end + 1] == b"\n" else end
    return result


def staged_index(cwd: Path, *, max_bytes: int = 0) -> tuple[Path, list[IndexEntry]]:
    """Return (repository root, staged entries with their index content).

    Only added, copied, modified, and renamed index paths are included.
    Deleted paths are omitted. Content comes from the index, not the work tree.
    """

    root = repository_root(cwd)
    out = _run(["diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z"], root)
    names = [os.fsdecode(n) for n in out.split(b"\0") if n]
    if not names:
        return root, []
    index = _index_stage0(root)
    pending: list[tuple[str, str, str]] = []  # rel, mode, sha
    entries: list[IndexEntry] = []
    fetch_shas: list[str] = []
    for rel in names:
        path = root / rel
        info = index.get(rel)
        if info is None:
            entries.append(
                IndexEntry(path, "", "", error="path is staged but missing from the index")
            )
            continue
        mode, sha = info
        if not mode:
            entries.append(IndexEntry(path, "", "", error="unmerged path (resolve the conflict first)"))
            continue
        if mode in {SYMLINK_MODE, GITLINK_MODE}:
            entries.append(IndexEntry(path, mode, sha))
            continue
        pending.append((rel, mode, sha))
        fetch_shas.append(sha)
    blobs = _fetch_blobs(root, fetch_shas, max_bytes=max_bytes)
    for rel, mode, sha in pending:
        path = root / rel
        blob = blobs.get(sha)
        if isinstance(blob, bytes):
            entries.append(IndexEntry(path, mode, sha, content=blob))
        elif isinstance(blob, str) and blob.startswith("OVERSIZE:"):
            entries.append(
                IndexEntry(
                    path,
                    mode,
                    sha,
                    skip_reason=f"larger than {max_bytes} bytes (see --max-bytes)",
                )
            )
        else:
            entries.append(
                IndexEntry(
                    path,
                    mode,
                    sha,
                    error=blob if isinstance(blob, str) else "could not read the staged blob",
                )
            )
    return root, entries


def staged_files(cwd: Path) -> tuple[Path, list[Path]]:
    """Return (repository root, files added, copied, modified, or renamed in the index)."""

    root = repository_root(cwd)
    out = _run(["diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z"], root)
    return root, _names(out, root)


def diff_files(cwd: Path, ref: str = "HEAD") -> tuple[Path, list[Path]]:
    """Return (repository root, files changed relative to ``ref``).

    ``ref`` may also be ``A..B`` or ``A...B``. Deleted files are left out.
    """

    root = repository_root(cwd)
    _check_revision(ref, root)
    out = _run(["diff", "--name-only", "--diff-filter=ACMR", "-z", ref, "--"], root)
    return root, _names(out, root)


def within(files: list[Path], scopes: list[Path]) -> list[Path]:
    """Keep files that equal or sit under one of ``scopes`` (all if none given)."""

    if not scopes:
        return files
    resolved = [s.resolve() for s in scopes]
    kept: list[Path] = []
    for f in files:
        rf = f.parent.resolve() / f.name
        if any(rf == s or s in rf.parents for s in resolved):
            kept.append(f)
    return kept


def within_entries(entries: list[IndexEntry], scopes: list[Path]) -> list[IndexEntry]:
    """Keep index entries whose path equals or sits under one of ``scopes``."""

    if not scopes:
        return entries
    allowed = set(within([e.path for e in entries], scopes))
    return [e for e in entries if e.path in allowed]


# --- Added lines (--added-lines-only) --------------------------------------

_HUNK = re.compile(rb"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")
_LONE_CR = re.compile(rb"\r(?!\n)")

WHOLE_NEW_FILE = "new file in the diff, so every line is new"
WHOLE_BINARY = "git shows it as a binary change, so lines cannot be matched"
WHOLE_NO_HUNKS = "the diff has no changed lines (for example only a mode change)"
WHOLE_LONE_CR = (
    "contains a carriage return without a line feed, so git line numbers may "
    "not match the report"
)
WHOLE_UNREADABLE = "could not be diffed line by line"


def _worktree_base(ref: str, root: Path) -> str:
    """The revision to compare the working tree against for ``--git-diff=REF``.

    ``A..B`` compares against ``A`` and ``A...B`` against the merge base of
    ``A`` and ``B``. The working tree (the content that is scanned) is always
    the new side, so line numbers match the report. Lines changed after ``B``
    in the working tree count as added, which can only add findings.
    """

    if "..." in ref:
        left, right = ref.split("...", 1)
        out = _run(["merge-base", left or "HEAD", right or "HEAD"], root)
        return os.fsdecode(out).strip()
    if ".." in ref:
        return ref.split("..", 1)[0] or "HEAD"
    return ref


def _parse_added(out: bytes) -> set[int] | str:
    added: set[int] = set()
    headers = 0
    hunks = 0
    for line in out.split(b"\n"):
        if line.startswith(b"diff --git "):
            headers += 1
            continue
        if line.startswith(b"new file mode"):
            return WHOLE_NEW_FILE
        if line.startswith((b"Binary files ", b"GIT binary patch")):
            return WHOLE_BINARY
        match = _HUNK.match(line)
        if match is None:
            continue
        hunks += 1
        start = int(match.group(1))
        count = 1 if match.group(2) is None else int(match.group(2))
        added.update(range(start, start + count))
    if headers != 1:
        return WHOLE_UNREADABLE if headers else WHOLE_NO_HUNKS
    if not hunks:
        return WHOLE_NO_HUNKS
    return added


def added_lines(
    root: Path,
    paths: list[Path],
    *,
    staged: bool,
    ref: str | None = None,
    contents: dict[Path, bytes] | None = None,
) -> dict[Path, set[int] | str]:
    """Map each path to the line numbers the diff adds or changes.

    The value is a set of 1-based line numbers in the scanned content (the
    index blob for ``staged``, else the working-tree file), from
    ``git diff --unified=0`` hunks. Instead of a set, the value is a reason
    string when the whole file must be reported: a new file, a binary
    change, no hunks, a git failure, or line endings git and the scanner
    count differently. Renames are not followed (``--no-renames``), so a
    renamed file is a new file and is reported whole.
    """

    base = None if staged else _worktree_base(ref or "HEAD", root)
    common = [
        "diff",
        "--unified=0",
        "--no-color",
        "--no-ext-diff",
        "--no-textconv",
        "--no-renames",
    ]
    lines: dict[Path, set[int] | str] = {}
    for path in paths:
        try:
            rel = path.relative_to(root).as_posix()
        except ValueError:
            lines[path] = WHOLE_UNREADABLE
            continue
        spec = f":(literal){rel}"
        args = [*common, "--cached", "--", spec] if staged else [*common, base, "--", spec]
        try:
            out = _run(args, root)
        except GitScopeError:
            lines[path] = WHOLE_UNREADABLE
            continue
        value = _parse_added(out)
        if not isinstance(value, str):
            data = (contents or {}).get(path)
            if data is None:
                try:
                    data = path.read_bytes()
                except OSError:
                    data = b""
            if _LONE_CR.search(data):
                value = WHOLE_LONE_CR
        lines[path] = value
    return lines
