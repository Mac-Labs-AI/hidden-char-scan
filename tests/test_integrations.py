"""Shipped examples, the agent skill, and the docs that point at them."""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

from hidden_char_scan.cli import main
from hidden_char_scan.config import load_toml_file

ROOT = Path(__file__).resolve().parent.parent
# Files that live only in the git repository, not in the source distribution.
# Distro packagers run the tests from the unpacked sdist, so tests that read
# these skip there. In a git checkout a missing file is still a failure.
REPO_ONLY = {
    ROOT / "hackweek-project-page.md",
    ROOT / ".github" / "workflows" / "test.yml",
    ROOT / ".github" / "workflows" / "scan.yml",
}
IN_CHECKOUT = (ROOT / ".git").exists()


def _need(path: Path) -> None:
    if path in REPO_ONLY and not IN_CHECKOUT and not path.exists():
        pytest.skip(f"{path.name} is only in the git repository, not the sdist")
SKILL = ROOT / "skills" / "hidden-char-scan" / "SKILL.md"
DOC_FILES = [
    ROOT / "README.md",
    ROOT / "AGENTS.md",
    SKILL,
    ROOT / "hackweek-project-page.md",
    ROOT / "hidden-char-scan.example.toml",
    ROOT / ".pre-commit-hooks.yaml",
    ROOT / "examples" / "pre-commit-config.yaml",
    ROOT / "examples" / "github-actions" / "hidden-char-scan.yml",
    ROOT / "examples" / "mcp" / "mcp-servers.json",
    ROOT / "examples" / "mcp" / "mcp-servers-console-script.json",
]


@pytest.mark.parametrize("path", DOC_FILES, ids=lambda p: p.name)
def test_shipped_text_is_plain_ascii_and_clean(path: Path) -> None:
    _need(path)
    assert main(["--quiet", str(path)]) == 0


@pytest.mark.parametrize("path", DOC_FILES, ids=lambda p: p.name)
def test_no_machine_names_home_paths_or_vendor_links(path: Path) -> None:
    _need(path)
    text = path.read_text(encoding="utf-8").lower()
    # The project's own live demo Space is the only Hugging Face Space link allowed.
    text = text.replace("https://huggingface.co/spaces/mackenzietechdocs/hidden-char-scan", "")
    for needle in ("/home/", "/users/", "c:\\users", "grok", "hf.co", "huggingface.co/spaces"):
        assert needle not in text, (path.name, needle)
    # The project's own public repository URL is the only GitHub link allowed.
    text = text.replace("https://github.com/mac-labs-ai/hidden-char-scan", "")
    assert "github.com/" not in text


def test_github_action_example_installs_and_fails_at_fail_on() -> None:
    text = (ROOT / "examples" / "github-actions" / "hidden-char-scan.yml").read_text()
    assert "pip install" in text
    assert "hidden-char-scan --fail-on medium" in text
    assert "--sarif" in text and "upload-sarif" in text
    assert "if: always()" in text  # SARIF is uploaded even when the scan step fails
    assert "continue-on-error" not in text  # the job must really fail
    assert "--git-diff=" in text
    assert "--allow-path" in text  # documented for this repo; not in the default command
    default_cmd = [
        line for line in text.splitlines()
        if line.strip().startswith("run: hidden-char-scan --fail-on medium --sarif")
    ]
    assert default_cmd and "--allow-path" not in default_cmd[0]
    assert "git fetch" in text and "github.base_ref" in text


def test_repo_workflows_are_separate_from_the_example() -> None:
    _need(ROOT / ".github" / "workflows" / "test.yml")
    _need(ROOT / ".github" / "workflows" / "scan.yml")
    example = (ROOT / "examples" / "github-actions" / "hidden-char-scan.yml").read_text()
    test_wf = (ROOT / ".github" / "workflows" / "test.yml").read_text()
    scan_wf = (ROOT / ".github" / "workflows" / "scan.yml").read_text()
    assert "pip install -e \".[dev]\"" in test_wf or 'pip install -e ".[dev]"' in test_wf
    assert "python -m pytest" in test_wf
    assert "3.11" in test_wf and "3.12" in test_wf
    assert "-m pip install ." in scan_wf
    # The install must not leave setuptools output in the scanned tree.
    assert '"$RUNNER_TEMP/hcs-install"' in scan_wf
    assert "rm -rf build ./*.egg-info src/*.egg-info" in scan_wf
    assert "if: always()" in scan_wf and "upload-sarif" in scan_wf
    assert "continue-on-error" not in scan_wf
    assert "baseline" not in scan_wf.split("run:")[-1].lower() or "--baseline" not in scan_wf
    assert "--baseline" not in scan_wf
    allowed = [
        "tests/fixtures/**",
        "space/examples/**",
        "src/hidden_char_scan/tables.py",
        "space/hidden_char_scan/tables.py",
        "tests/test_detectors.py",
    ]
    for path in allowed:
        assert f"--allow-path '{path}'" in scan_wf
    assert scan_wf.count("--allow-path") == 5  # command only; comments do not repeat the flag
    # The example copied by downstream projects must stay un-allow-listed.
    default_cmd = [
        line for line in example.splitlines()
        if line.strip().startswith("run: hidden-char-scan --fail-on medium --sarif")
    ]
    assert default_cmd and "--allow-path" not in default_cmd[0]
    assert not (ROOT / "hidden-char-scan.toml").exists()
    assert not (ROOT / ".hidden-char-scan.toml").exists()


def test_pre_commit_files() -> None:
    hooks = (ROOT / ".pre-commit-hooks.yaml").read_text()
    assert "id: hidden-char-scan" in hooks and "entry: hidden-char-scan" in hooks
    assert "language: python" in hooks and "types: [text]" in hooks
    example = (ROOT / "examples" / "pre-commit-config.yaml").read_text()
    assert "repo: local" in example and "entry: hidden-char-scan" in example


@pytest.mark.parametrize("name", ["mcp-servers.json", "mcp-servers-console-script.json"])
def test_mcp_config_snippets_use_placeholders(name: str) -> None:
    data = json.loads((ROOT / "examples" / "mcp" / name).read_text())
    server = data["mcpServers"]["hidden-char-scan"]
    assert server["command"].startswith("/ABSOLUTE/PATH/") or server["command"] == "hidden-char-scan-mcp"
    if "args" in server and server["args"]:
        assert server["args"] == ["-m", "hidden_char_scan.mcp"]


def test_example_toml_is_valid_and_baseline_line_is_accepted(tmp_path: Path) -> None:
    text = (ROOT / "hidden-char-scan.example.toml").read_text()
    assert "# baseline =" in text
    path = tmp_path / "cfg.toml"
    path.write_text(text.replace('# baseline = "', 'baseline = "'), encoding="utf-8")
    assert load_toml_file(path).baseline == "hidden-char-scan-baseline.json"


def test_skill_frontmatter_is_minimal_and_portable() -> None:
    text = SKILL.read_text(encoding="utf-8")
    assert text.startswith("---\n")
    front, _, body = text[4:].partition("\n---\n")
    keys = [line.split(":", 1)[0] for line in front.splitlines() if line and not line.startswith(" ")]
    assert keys == ["name", "description"]
    assert "name: hidden-char-scan" in front
    assert body.strip().startswith("# hidden-char-scan")


def test_skill_covers_the_cli_contract_without_mcp() -> None:
    body = SKILL.read_text(encoding="utf-8")
    cli_part = " ".join(body.split("## Optional: MCP server")[0].split())
    for needle in (
        "python -m hidden_char_scan --json",
        "hidden-char-scan --json",
        "Python 3.11",
        "standard library",
        "pip install -e .",
        "`0`:",
        "`1`:",
        "`2`:",
        "U+200B",
        "0xFF",
        "<U+200B>",
        "never contains the hidden characters",
        "never edits",
        "not a way to create or insert hidden characters",
        "--git-staged",
        "--stdin",
    ):
        assert needle in cli_part, needle
    assert "MCP is an optional extra" in body
    # MCP is not required to follow the skill: it is only in the final section.
    assert "mcp" not in cli_part.lower().replace("mcp is an optional extra", "").replace("mcp tool", "")
    assert "pypi.org" not in body.lower()


def test_skill_json_example_matches_real_output(tmp_path: Path, child_env) -> None:
    body = SKILL.read_text(encoding="utf-8")
    example = json.loads(re.search(r"```json\n(.*?)```", body, re.S).group(1))
    target = tmp_path / "doc.md"
    target.write_text("Please review the change\u200blog before tagging.\n", encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, "-m", "hidden_char_scan", "--json", str(target)],
        capture_output=True, check=False, env=child_env, cwd=tmp_path,
    )
    assert proc.returncode == 1
    real = json.loads(proc.stdout)
    assert set(example) <= set(real) | {"skipped"}
    assert set(example["findings"][0]) <= set(real["findings"][0])
    assert real["result"] == example["result"] and real["exit_code"] == example["exit_code"]


def test_readme_links_skill_examples_and_mcp() -> None:
    readme = (ROOT / "README.md").read_text()
    assert "skills/hidden-char-scan/SKILL.md" in readme
    assert "examples/github-actions/hidden-char-scan.yml" in readme
    assert "python -m hidden_char_scan.mcp" in readme
    assert "has not been submitted to any MCP\nregistry" in readme
    agents = (ROOT / "AGENTS.md").read_text()
    assert "skills/hidden-char-scan/SKILL.md" in agents
    assert SKILL.exists()


def test_help_lists_new_flags(capsys) -> None:
    with pytest.raises(SystemExit):
        main(["--help"])
    out = capsys.readouterr().out
    for flag in (
        "--sarif", "--git-staged", "--git-diff", "--stdin", "--stdin-filename",
        "--baseline", "--write-baseline", "--no-context", "--output",
    ):
        assert flag in out, flag
    assert "Exit status: 0" in out


def test_no_fix_or_write_options_exist(capsys) -> None:
    with pytest.raises(SystemExit):
        main(["--help"])
    out = capsys.readouterr().out
    for flag in ("--fix", "--write ", "--replace", "--rewrite", "--insert", "--generate"):
        assert flag not in out


def test_project_documents_scan_clean_with_baseline_free_default() -> None:
    assert main(["--quiet", str(ROOT / "README.md"), str(SKILL), str(ROOT / "AGENTS.md")]) == 0
