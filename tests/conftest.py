import json
import shutil
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
FIXTURES = Path(__file__).resolve().parent / "fixtures"
DEMO = REPO / "examples" / "vulnerable-agent"

sys.path.insert(0, str(DEMO / "attack"))


@pytest.fixture
def demo_copy(tmp_path: Path) -> Path:
    """A throwaway copy of the demo agent, without any leftover state."""
    dest = tmp_path / "vulnerable-agent"
    shutil.copytree(DEMO, dest, ignore=shutil.ignore_patterns(".secura", "__pycache__"))
    # Always start from the pre-PR state (no fetch), even while a demo PR has
    # changed the live .mcp.json, so tests don't depend on that file's state.
    cfg = json.loads((dest / "pr-adds-fetch.mcp.json").read_text())
    cfg["mcpServers"].pop("fetch")
    (dest / ".mcp.json").write_text(json.dumps(cfg, indent=2) + "\n")
    return dest


@pytest.fixture
def demo_with_fetch(demo_copy: Path) -> Path:
    """The demo after the PR that adds the fetch tool."""
    shutil.copy(demo_copy / "pr-adds-fetch.mcp.json", demo_copy / ".mcp.json")
    return demo_copy
