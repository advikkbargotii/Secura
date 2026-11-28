"""Builds the AgentGraph: configs -> labeled tools -> agents -> edges.

Core assumption: anything one tool returns enters the model's context, and any
other tool can then act on it. So every tool in an agent is linked to every
other tool in that agent, even with no explicit link. This over-reports by
design, because a prompt injection can bridge any two tools.
"""

from __future__ import annotations

from itertools import permutations
from pathlib import Path

from .config import SecuraConfig, load_config
from .errors import SecuraError
from .labeler import Registry, default_registry, label_tool
from .models import Agent, AgentGraph, Edge, Tool
from .parsers import find_configs, parse_mcp_json


def _agent_name_for(rel_path: str) -> str:
    return {".mcp.json": "mcp", ".cursor/mcp.json": "cursor"}.get(rel_path, rel_path)


def build_graph(
    root: Path,
    config: SecuraConfig | None = None,
    registry: Registry | None = None,
) -> AgentGraph:
    root = root.resolve()
    if not root.is_dir():
        raise SecuraError(f"{root}: not a directory")
    config = config if config is not None else load_config(root)
    registry = registry or default_registry()

    parsed = [parse_mcp_json(p, root) for p in find_configs(root)]
    for pc in parsed:
        for t in pc.tools:
            label_tool(t, registry, config)

    agents: list[Agent] = []
    if config.agents:
        by_name: dict[str, Tool] = {}
        for pc in parsed:
            for t in pc.tools:
                by_name.setdefault(t.name, t)
        for agent_name, spec in config.agents.items():
            tools = []
            for server in spec.servers:
                if server not in by_name:
                    raise SecuraError(
                        f"{config.source_file}: agent '{agent_name}' uses server '{server}', "
                        "which no MCP config defines"
                    )
                tools.append(by_name[server])
            agents.append(Agent(name=agent_name, tools=tools, source_file=config.source_file or ""))
    else:
        # No agents defined: each config file is one agent.
        for pc in parsed:
            agents.append(
                Agent(name=_agent_name_for(pc.rel_path), tools=pc.tools, source_file=pc.rel_path)
            )

    edges = [
        Edge(agent=a.name, source=s.name, target=t.name)
        for a in agents
        for s, t in permutations(a.tools, 2)
    ]
    return AgentGraph(agents=agents, edges=edges)
