"""Configuration loading and CLI/config merge."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from hidden_char_scan.detect import safe_ascii

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - Python 3.11+ is required
    tomllib = None  # type: ignore[assignment]

CONFIG_FILENAMES = ("hidden-char-scan.toml", ".hidden-char-scan.toml")
FAIL_ON_LEVELS = ("high", "medium", "info", "never")
DEFAULT_MAX_BYTES = 32 * 1024 * 1024  # 0 disables the limit


class ConfigError(ValueError):
    """Invalid configuration or command-line value."""


@dataclass
class ScanConfig:
    fail_on: str = "medium"
    strict: bool = False
    skip_vcs: bool = True
    all_text: bool = False
    max_bytes: int = DEFAULT_MAX_BYTES
    allow_codepoints: set[int] = field(default_factory=set)
    allow_paths: list[str] = field(default_factory=list)
    # Baseline file of known, accepted findings (relative to the working directory).
    baseline: str | None = None
    # True if the user (or a config file) set fail_on explicitly.
    fail_on_explicit: bool = False
    # Treat a run that scanned no files as an error (exit 2).
    require_scan: bool = False

    def effective_fail_on(self) -> str:
        if self.fail_on_explicit:
            return self.fail_on
        if self.strict:
            return "info"
        return self.fail_on


def parse_codepoint(value: str) -> int:
    """Parse U+200B, 0x200B, 200B, or a decimal code point."""

    raw = value.strip()
    if not raw:
        raise ConfigError("empty code point")
    if raw.lower().startswith("u+"):
        raw = raw[2:]
        try:
            return int(raw, 16)
        except ValueError as exc:
            raise ConfigError(f"invalid code point: {safe_ascii(value)}") from exc
    if raw.lower().startswith("0x"):
        try:
            return int(raw, 16)
        except ValueError as exc:
            raise ConfigError(f"invalid code point: {safe_ascii(value)}") from exc
    if re.fullmatch(r"[0-9A-Fa-f]{4,6}", raw) and not raw.isdigit():
        return int(raw, 16)
    if raw.isdigit():
        return int(raw, 10)
    # Accept bare hex such as 200B
    if re.fullmatch(r"[0-9A-Fa-f]+", raw):
        return int(raw, 16)
    raise ConfigError(f"invalid code point: {safe_ascii(value)}")


def _check_max_bytes(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ConfigError("max_bytes must be a non-negative integer (0 means no limit)")
    return value


def _as_list(value: object, what: str) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, list) and all(isinstance(item, str) for item in value):
        return list(value)
    raise ConfigError(f"{what} must be a string or a list of strings")


def load_toml_file(path: Path) -> ScanConfig:
    if tomllib is None:  # pragma: no cover
        raise ConfigError("tomllib is required to read a config file")
    shown = safe_ascii(str(path))
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ConfigError(
            f"cannot read config file {shown}: {safe_ascii(exc.strerror or type(exc).__name__)}"
        ) from exc
    except UnicodeDecodeError as exc:
        raise ConfigError(
            f"config file {shown} is not valid UTF-8 (byte 0x{exc.object[exc.start]:02X} "
            f"at offset {exc.start})"
        ) from exc
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"invalid TOML in {shown}: {safe_ascii(str(exc))}") from exc
    if not isinstance(data, dict):
        raise ConfigError(f"invalid config file {shown}")

    cfg = ScanConfig()
    if "fail_on" in data:
        level = data["fail_on"]
        if not isinstance(level, str) or level not in FAIL_ON_LEVELS:
            raise ConfigError(
                f"fail_on must be one of {', '.join(FAIL_ON_LEVELS)}"
            )
        cfg.fail_on = level
        cfg.fail_on_explicit = True
    if "strict" in data:
        if not isinstance(data["strict"], bool):
            raise ConfigError("strict must be a boolean")
        cfg.strict = data["strict"]
    if "skip_vcs" in data:
        if not isinstance(data["skip_vcs"], bool):
            raise ConfigError("skip_vcs must be a boolean")
        cfg.skip_vcs = data["skip_vcs"]
    if "all_text" in data:
        if not isinstance(data["all_text"], bool):
            raise ConfigError("all_text must be a boolean")
        cfg.all_text = data["all_text"]
    if "require_scan" in data:
        if not isinstance(data["require_scan"], bool):
            raise ConfigError("require_scan must be a boolean")
        cfg.require_scan = data["require_scan"]

    if "max_bytes" in data:
        cfg.max_bytes = _check_max_bytes(data["max_bytes"])

    for key in ("allow_codepoints", "allow"):
        if key in data and not isinstance(data[key], dict):
            values = _as_list(data[key], key)
            for item in values:
                cfg.allow_codepoints.add(parse_codepoint(item))
            break
    if "allow_paths" in data:
        cfg.allow_paths.extend(_as_list(data["allow_paths"], "allow_paths"))
    if "baseline" in data:
        if not isinstance(data["baseline"], str) or not data["baseline"]:
            raise ConfigError("baseline must be a non-empty string (a file path)")
        cfg.baseline = data["baseline"]
    return cfg


def find_default_config(start: Path | None = None) -> Path | None:
    """Look for a config file in ``start`` and then in each parent directory.

    The search stops after the first directory that contains a ``.git``
    entry (a repository root, so that repository's own config is used if
    present) or at the filesystem root.
    """

    current = (start or Path.cwd()).resolve()
    while True:
        for name in CONFIG_FILENAMES:
            candidate = current / name
            if candidate.is_file():
                return candidate
        if (current / ".git").exists():
            return None
        parent = current.parent
        if parent == current:
            return None
        current = parent


def merge_config(
    base: ScanConfig | None,
    *,
    fail_on: str | None = None,
    strict: bool | None = None,
    skip_vcs: bool | None = None,
    all_text: bool | None = None,
    max_bytes: int | None = None,
    allow_codepoints: list[str] | None = None,
    allow_paths: list[str] | None = None,
    require_scan: bool | None = None,
) -> ScanConfig:
    cfg = ScanConfig() if base is None else ScanConfig(
        fail_on=base.fail_on,
        strict=base.strict,
        skip_vcs=base.skip_vcs,
        all_text=base.all_text,
        max_bytes=base.max_bytes,
        allow_codepoints=set(base.allow_codepoints),
        allow_paths=list(base.allow_paths),
        baseline=base.baseline,
        fail_on_explicit=base.fail_on_explicit,
        require_scan=base.require_scan,
    )
    if fail_on is not None:
        if fail_on not in FAIL_ON_LEVELS:
            raise ConfigError(
                f"fail_on must be one of {', '.join(FAIL_ON_LEVELS)}"
            )
        cfg.fail_on = fail_on
        cfg.fail_on_explicit = True
    if strict is not None:
        cfg.strict = strict
    if skip_vcs is not None:
        cfg.skip_vcs = skip_vcs
    if all_text is not None:
        cfg.all_text = all_text
    if max_bytes is not None:
        cfg.max_bytes = _check_max_bytes(max_bytes)
    if allow_codepoints:
        for item in allow_codepoints:
            cfg.allow_codepoints.add(parse_codepoint(item))
    if allow_paths:
        cfg.allow_paths.extend(allow_paths)
    if require_scan is not None:
        cfg.require_scan = require_scan
    return cfg
