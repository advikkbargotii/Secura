"""Each sample config must give exactly the expected findings."""

import pytest
import yaml
from conftest import FIXTURES
from typer.testing import CliRunner

from secura.cli import app
from secura.scan.runner import scan

runner = CliRunner()
CASES = sorted(p.name for p in FIXTURES.iterdir() if (p / "expected.yaml").is_file())


@pytest.mark.parametrize("name", CASES)
def test_fixture(name):
    root = FIXTURES / name
    expected = yaml.safe_load((root / "expected.yaml").read_text())
    result = runner.invoke(app, ["scan", str(root)])
    if expected.get("error"):
        assert result.exit_code == 2, result.output
        return
    report = scan(root)
    got = sorted(
        (f.severity.value, f.agent, sorted(s.tool for s in f.path), f.status.value)
        for f in report.findings
    )
    want = sorted(
        (e["severity"], e["agent"], sorted(e["tools"]), e.get("status", "new"))
        for e in expected["findings"]
    )
    assert got == want
    has_new_high = any(sev == "high" and st == "new" for sev, _, _, st in got)
    assert result.exit_code == (1 if has_new_high else 0), result.output


def test_safe_fixture_has_no_high():
    assert not [f for f in scan(FIXTURES / "safe").findings if f.severity == "high"]


def test_missing_suppression_reason_message():
    result = runner.invoke(app, ["scan", str(FIXTURES / "suppression-no-reason")])
    assert result.exit_code == 2
    assert "reason" in result.output


def test_unknown_agent_server_fails(tmp_path):
    (tmp_path / ".mcp.json").write_text('{"mcpServers": {"a": {"command": "x"}}}')
    (tmp_path / "secura.yml").write_text("agents:\n  bot:\n    servers: [missing]\n")
    assert runner.invoke(app, ["scan", str(tmp_path)]).exit_code == 2


def test_empty_dir_is_clean(tmp_path):
    result = runner.invoke(app, ["scan", str(tmp_path)])
    assert result.exit_code == 0
    assert "No risky agent paths" in result.output


def test_graph_command():
    result = runner.invoke(app, ["graph", str(FIXTURES / "unknown-only")])
    assert result.exit_code == 0
    assert "acme-notify" in result.output and "unknown" in result.output
