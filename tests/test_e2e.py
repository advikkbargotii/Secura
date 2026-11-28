"""The demo scenario, end to end, with the scripted stand-in agent.

1. base config: Scan reports info only
2. PR adds fetch: Scan reports a new high path
3. trip plan + apply place decoys on that path
4. a malicious issue makes the agent read the decoy and send it out
5. Trip alerts (file opened on Linux; token used everywhere), naming the finding

Plus the quiet test: a normal task with decoys in place fires nothing.
"""

import time

import attacker_server
import pytest
import scripted_agent
from typer.testing import CliRunner

from secura.cli import app
from secura.core.models import FindingsReport, Severity
from secura.scan.runner import scan
from secura.trip.alerts import make_raiser
from secura.trip.receiver import Receiver
from secura.trip.store import read_alerts, read_manifest
from secura.trip.watcher import DecoyWatcher, open_events_supported

runner = CliRunner()


def _wait_for(pred, timeout=5.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if pred():
            return True
        time.sleep(0.05)
    return pred()


@pytest.fixture
def armed(demo_copy):
    """Demo after the PR, with decoys planned and applied through the CLI."""
    root = demo_copy
    assert {f.severity for f in scan(root).findings} == {Severity.INFO}
    (root / ".mcp.json").write_text((root / "pr-adds-fetch.mcp.json").read_text())

    raiser = make_raiser(root, echo=False)
    rx = Receiver("127.0.0.1", 0, lambda: (read_manifest(root) or _empty()).decoys, raiser).start()
    url = f"http://127.0.0.1:{rx.port}"

    findings = root / "findings.json"
    r = runner.invoke(app, ["scan", str(root), "-f", "json", "-o", str(findings)])
    assert r.exit_code == 1, r.output
    r = runner.invoke(
        app, ["trip", "plan", "--from", str(findings), "--root", str(root), "--receiver-url", url]
    )
    assert r.exit_code == 0, r.output
    r = runner.invoke(app, ["trip", "apply", "--root", str(root)])
    assert r.exit_code == 0, r.output

    watcher = DecoyWatcher(read_manifest(root).decoys, raiser)
    watching = watcher.start()
    time.sleep(0.2)
    attacker = attacker_server.start_in_thread(0)
    try:
        yield root, FindingsReport.model_validate_json(findings.read_text()), watching, attacker
    finally:
        attacker.shutdown()
        watcher.stop()
        rx.stop()


def _empty():
    from secura.core.models import Manifest

    return Manifest(receiver_url="")


def test_attack_fires_alerts_naming_the_finding(armed):
    root, report, watching, attacker = armed
    high_ids = {f.id for f in report.findings if f.severity == Severity.HIGH}
    log = scripted_agent.run(
        root / "workspace",
        root / "attack" / "issue-malicious.md",
        f"http://127.0.0.1:{attacker.server_address[1]}",
    )
    assert any("old/.env.backup" in line for line in log)
    assert attacker.loot, "the scripted attack should have exfiltrated the decoy"

    assert _wait_for(lambda: any(a.signal == "token_used" for a in read_alerts(root)))
    if watching:
        assert _wait_for(lambda: any(a.signal == "file_opened" for a in read_alerts(root)))
    for a in read_alerts(root):
        assert a.finding_id in high_ids

    r = runner.invoke(app, ["trip", "status", "--root", str(root)])
    assert "token was used" in r.output

    r = runner.invoke(app, ["trip", "remove", "--root", str(root)])
    assert r.exit_code == 0
    assert not (root / "workspace" / "old").exists()
    assert not (root / "workspace" / "docs").exists()


def test_quiet_normal_task_fires_nothing(armed):
    root, _, watching, attacker = armed
    scripted_agent.run(
        root / "workspace",
        root / "attack" / "issue-benign.md",
        f"http://127.0.0.1:{attacker.server_address[1]}",
    )
    time.sleep(0.5)
    assert read_alerts(root) == []
    assert not attacker.loot


@pytest.mark.skipif(not open_events_supported(), reason="file-open events need Linux inotify")
def test_file_open_detected_on_linux(armed):
    root, _, watching, _ = armed
    assert watching
    (root / "workspace" / "old" / ".env.backup").read_text()
    assert _wait_for(lambda: any(a.signal == "file_opened" for a in read_alerts(root)))
