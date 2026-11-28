import json

from secura.scan.paths import finding_id
from secura.scan.runner import scan


def test_id_ignores_tool_order():
    assert finding_id("a", ["x", "y"]) == finding_id("a", ["y", "x"])
    assert finding_id("a", ["x", "y"]) != finding_id("b", ["x", "y"])


def test_reformatting_keeps_ids(demo_with_fetch):
    cfg = demo_with_fetch / ".mcp.json"
    before = {f.id for f in scan(demo_with_fetch).findings}
    data = json.loads(cfg.read_text())
    # reorder servers and reformat to one line: line numbers all change
    data["mcpServers"] = dict(reversed(list(data["mcpServers"].items())))
    cfg.write_text(json.dumps(data))
    after = {f.id for f in scan(demo_with_fetch).findings}
    assert before == after and before
