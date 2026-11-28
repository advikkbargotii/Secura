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
    return dest


@pytest.fixture
def demo_with_fetch(demo_copy: Path) -> Path:
    """The demo after the PR that adds the fetch tool."""
    shutil.copy(demo_copy / "pr-adds-fetch.mcp.json", demo_copy / ".mcp.json")
    return demo_copy
