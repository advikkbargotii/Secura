import pytest

from secura.core.errors import SecuraError
from secura.core.parsers.mcp_json import extract_package, parse_mcp_json


@pytest.mark.parametrize(
    "command,args,url,package,rest",
    [
        (
            "npx",
            ["-y", "@modelcontextprotocol/server-filesystem", "/a", "/b"],
            "",
            "@modelcontextprotocol/server-filesystem",
            ["/a", "/b"],
        ),
        ("npx", ["@playwright/mcp@latest"], "", "@playwright/mcp", []),
        ("uvx", ["mcp-server-fetch==2025.1.1"], "", "mcp-server-fetch", []),
        ("uv", ["tool", "run", "mcp-server-git"], "", "mcp-server-git", []),
        (
            "docker",
            ["run", "-i", "--rm", "-e", "TOKEN", "ghcr.io/github/github-mcp-server:v1", "stdio"],
            "",
            "ghcr.io/github/github-mcp-server",
            ["stdio"],
        ),
        ("/usr/local/bin/npx", ["-y", "tavily-mcp"], "", "tavily-mcp", []),
        ("", [], "https://mcp.notion.com/mcp", "https://mcp.notion.com/mcp", []),
        ("node", ["./server.js", "--port", "1"], "", "./server.js", ["--port", "1"]),
        ("my-binary", ["serve"], "", "my-binary", ["serve"]),
    ],
)
def test_extract_package(command, args, url, package, rest):
    assert extract_package(command, args, url) == (package, rest)


def test_parse_reads_lines_and_secrets(tmp_path):
    p = tmp_path / ".mcp.json"
    p.write_text(
        '{\n  "mcpServers": {\n    "gh": {\n      "command": "npx",\n'
        '      "args": ["@modelcontextprotocol/server-github"],\n'
        '      "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": "x", "LOG_LEVEL": "debug"}\n    }\n  }\n}\n'
    )
    cfg = parse_mcp_json(p, tmp_path)
    (tool,) = cfg.tools
    assert tool.source.line == 3
    assert tool.env_secrets == ["GITHUB_PERSONAL_ACCESS_TOKEN"]
    # raw env values must never be serialized
    assert "env" not in tool.model_dump()


@pytest.mark.parametrize(
    "body",
    [
        "{not json",
        "[]",
        '{"other": {}}',
        '{"mcpServers": []}',
        '{"mcpServers": {"x": {}}}',
        '{"mcpServers": {"x": {"command": "npx", "args": "oops"}}}',
    ],
)
def test_malformed_configs_raise(tmp_path, body):
    p = tmp_path / ".mcp.json"
    p.write_text(body)
    with pytest.raises(SecuraError):
        parse_mcp_json(p, tmp_path)
