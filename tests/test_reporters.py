import json

from secura.scan.reporters import COMMENT_MARKER, render_json, render_markdown, render_sarif
from secura.scan.runner import scan


def test_sarif_shape(demo_with_fetch):
    doc = json.loads(render_sarif(scan(demo_with_fetch), uri_prefix="examples/x/"))
    assert doc["version"] == "2.1.0"
    results = doc["runs"][0]["results"]
    assert results and all(r["level"] == "error" for r in results)
    loc = results[0]["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"].startswith("examples/x/.mcp.json")
    assert loc["region"]["startLine"] > 0


def test_json_round_trips(demo_with_fetch):
    from secura.core.models import FindingsReport

    r = scan(demo_with_fetch)
    assert FindingsReport.model_validate_json(render_json(r)) == r


def test_markdown_comment(demo_with_fetch):
    md = render_markdown(scan(demo_with_fetch))
    assert md.startswith(COMMENT_MARKER)
    assert "What to change" in md and ".mcp.json:" in md
