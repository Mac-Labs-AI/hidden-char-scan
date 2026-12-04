from __future__ import annotations

from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def fixtures_dir() -> Path:
    return FIXTURES


SRC = Path(__file__).resolve().parent.parent / "src"


@pytest.fixture
def child_env() -> dict[str, str]:
    """Environment for subprocess runs that must import the in-tree package."""

    import os

    env = dict(os.environ)
    env["PYTHONPATH"] = str(SRC) + os.pathsep + env.get("PYTHONPATH", "")
    return env
