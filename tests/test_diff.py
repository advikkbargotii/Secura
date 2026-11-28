"""PR diff tests: old findings stay silent, new ones are reported."""

import shutil
import subprocess

from typer.testing import CliRunner

from secura.cli import app
from secura.core.models import FindingStatus, Severity
from secura.scan.runner import scan

runner = CliRunner()


def git(cwd, *args):
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True)


def _repo(tmp_path, demo_copy):
    repo = tmp_path / "repo"
    repo.mkdir()
    shutil.copytree(demo_copy, repo / "agent")
    git(repo, "init", "-q", "-b", "main")
    git(repo, "-c", "user.email=t@example.com", "-c", "user.name=t", "add", ".")
    git(repo, "-c", "user.email=t@example.com", "-c", "user.name=t", "commit", "-qm", "base")
    return repo


def test_pr_adding_fetch_reports_only_new_path(tmp_path, demo_copy):
    repo = _repo(tmp_path, demo_copy)
    agent = repo / "agent"
    shutil.copy(agent / "pr-adds-fetch.mcp.json", agent / ".mcp.json")

    report = scan(agent, base="HEAD")
    new = [f for f in report.findings if f.status == FindingStatus.NEW]
    assert new and all(f.severity == Severity.HIGH for f in new)
    assert all("fetch" in [s.tool for s in f.path] for f in new)
    assert any([s.tool for s in f.path] == ["github", "filesystem", "fetch"] for f in new)

    result = runner.invoke(app, ["scan", str(agent), "--base", "HEAD"])
    assert result.exit_code == 1


def test_unchanged_pr_is_silent(tmp_path, demo_copy):
    repo = _repo(tmp_path, demo_copy)
    agent = repo / "agent"
    shutil.copy(agent / "pr-adds-fetch.mcp.json", agent / ".mcp.json")
    git(repo, "-c", "user.email=t@example.com", "-c", "user.name=t", "commit", "-qam", "fetch")
    # An unrelated change on top: the high findings already existed at the base.
    (agent / "workspace" / "NOTES.md").write_text("changed\n")
    report = scan(agent, base="HEAD")
    assert report.findings
    assert all(f.status == FindingStatus.EXISTING for f in report.findings)
    result = runner.invoke(app, ["scan", str(agent), "--base", "HEAD"])
    assert result.exit_code == 0
    assert "already existed" in result.output


def test_bad_ref_is_exit_2(tmp_path, demo_copy):
    repo = _repo(tmp_path, demo_copy)
    result = runner.invoke(app, ["scan", str(repo / "agent"), "--base", "nope"])
    assert result.exit_code == 2


def test_base_without_git_is_exit_2(demo_copy):
    result = runner.invoke(app, ["scan", str(demo_copy), "--base", "HEAD"])
    assert result.exit_code == 2
