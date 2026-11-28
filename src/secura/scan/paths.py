"""Path finder: checks each agent for untrusted input, sensitive data and an
outbound channel, and assigns severity.

- high:   one agent has all three, from known tools
- review: a full path can only be formed by counting an `unknown` tool
- info:   two of the three are present, so one more tool would complete a path
"""

from __future__ import annotations

import hashlib

from ..core.config import SecuraConfig
from ..core.models import (
    ROLE_DESCRIPTIONS,
    ROLES,
    Agent,
    AgentGraph,
    Capability,
    Finding,
    FindingStatus,
    PathStep,
    Severity,
    SourceRef,
    Tool,
)


def finding_id(agent: str, tools: list[str]) -> str:
    """Stable ID: a hash of the agent name and the tools on the path, never of
    line numbers, so reformatting a config doesn't make an old finding look new."""
    key = agent + "\x00" + "\x00".join(sorted(tools))
    return hashlib.sha256(key.encode()).hexdigest()[:6]


def _step(tool: Tool, roles: set[Capability]) -> PathStep:
    return PathStep(
        tool=tool.name,
        roles=[r for r in ROLES if r in roles],
        package=tool.package,
        capabilities=list(tool.capabilities),
        scope_paths=list(tool.scope_paths),
    )


def _evidence(tools: list[Tool]) -> list[SourceRef]:
    return [t.source for t in tools if t.source is not None]


def _ordered(tools: list[Tool], fill: dict[str, set[Capability]]) -> list[Tool]:
    """Order a path as source -> sensitive -> sink, for readable output."""

    def key(t: Tool) -> tuple[int, str]:
        roles = fill[t.name]
        first = min((ROLES.index(r) for r in roles), default=len(ROLES))
        return (first, t.name)

    return sorted(tools, key=key)


def _assign_roles(tools: list[Tool], wildcard: set[str]) -> dict[str, set[Capability]]:
    """Which roles each tool on a path is credited with. Unknown tools (wildcards)
    only fill roles the known tools leave open."""
    fill = {t.name: (set() if t.name in wildcard else t.roles()) for t in tools}
    covered = set().union(*fill.values()) if fill else set()
    for t in tools:
        if t.name in wildcard:
            fill[t.name] = set(ROLES) - covered
    return fill


def _high_paths(agent: Agent) -> list[tuple[list[Tool], dict[str, set[Capability]]]]:
    """Every distinct (source, sensitive, sink) combination of known tools.

    One tool may fill several slots (e.g. fetch is both a source and a sink).
    Combinations that use the same set of tools are reported once.
    """
    known = sorted((t for t in agent.tools if not t.is_unknown), key=lambda t: t.name)
    by_role = {r: [t for t in known if r in t.roles()] for r in ROLES}
    seen: set[frozenset[str]] = set()
    out: list[tuple[list[Tool], dict[str, set[Capability]]]] = []
    for src in by_role[ROLES[0]]:
        for sens in by_role[ROLES[1]]:
            for sink in by_role[ROLES[2]]:
                names = frozenset((src.name, sens.name, sink.name))
                if names in seen:
                    continue
                seen.add(names)
                fill: dict[str, set[Capability]] = {}
                tools: dict[str, Tool] = {}
                for role, t in zip(ROLES, (src, sens, sink), strict=True):
                    fill.setdefault(t.name, set()).add(role)
                    tools[t.name] = t
                out.append((list(tools.values()), fill))
    return out


def _cover(tools: list[Tool], roles: set[Capability]) -> list[Tool]:
    """A small deterministic set of tools covering ``roles``."""
    chosen: list[Tool] = []
    left = set(roles)
    for r in ROLES:
        if r not in left:
            continue
        for t in sorted(tools, key=lambda t: (-len(t.roles() & left), t.name)):
            if r in t.roles():
                chosen.append(t)
                left -= t.roles()
                break
    return chosen


def _describe(path: list[Tool], fill: dict[str, set[Capability]]) -> str:
    parts = []
    for t in path:
        roles = ", ".join(ROLE_DESCRIPTIONS[r] for r in ROLES if r in fill[t.name])
        parts.append(f"{t.name} ({roles})")
    return " -> ".join(parts)


def _remediation(path: list[Tool], fill: dict[str, set[Capability]]) -> str:
    sinks = [t.name for t in path if Capability.SENDS_EXTERNAL in fill[t.name]]
    sources = [t.name for t in path if Capability.READS_UNTRUSTED in fill[t.name]]
    hints = []
    if sinks:
        hints.append(
            f"remove or restrict the outbound tool ({', '.join(sinks)}), e.g. an allowlist "
            "of domains"
        )
    if sources:
        hints.append(
            f"give untrusted input ({', '.join(sources)}) to a separate agent with no "
            "sensitive access"
        )
    hints.append("or, if the risk is accepted, suppress this finding in secura.yml with a reason")
    return "; ".join(hints) + "."


def find_paths(graph: AgentGraph, config: SecuraConfig | None = None) -> list[Finding]:
    config = config or SecuraConfig()
    findings: list[Finding] = []
    for agent in graph.agents:
        findings.extend(_agent_findings(agent))

    suppressed = {s.finding: s.reason for s in config.suppress}
    for f in findings:
        if f.id in suppressed:
            f.status = FindingStatus.SUPPRESSED
            f.suppression_reason = suppressed[f.id]
    sev_order = {Severity.HIGH: 0, Severity.REVIEW: 1, Severity.INFO: 2}
    findings.sort(key=lambda f: (sev_order[f.severity], f.agent, f.id))
    return findings


def _agent_findings(agent: Agent) -> list[Finding]:
    out: list[Finding] = []
    for path, fill in _high_paths(agent):
        path = _ordered(path, fill)
        out.append(
            Finding(
                id=finding_id(agent.name, [t.name for t in path]),
                severity=Severity.HIGH,
                agent=agent.name,
                path=[_step(t, fill[t.name]) for t in path],
                evidence=_evidence(path),
                title="Untrusted input can reach sensitive data and leave the system",
                message=(
                    f"Agent '{agent.name}' combines untrusted input, sensitive data and an "
                    f"outbound channel: {_describe(path, fill)}. A prompt injection in the "
                    "untrusted input can make the agent read the sensitive data and send it out."
                ),
                remediation=_remediation(path, fill),
            )
        )
    if out:
        return out

    known = [t for t in agent.tools if not t.is_unknown]
    unknown = sorted((t for t in agent.tools if t.is_unknown), key=lambda t: t.name)
    covered: set[Capability] = set().union(*(t.roles() for t in known)) if known else set()

    if unknown and covered != set(ROLES):
        for u in unknown:
            path = _cover(known, covered) + [u]
            fill = _assign_roles(path, {u.name})
            path = _ordered(path, fill)
            missing = [r for r in ROLES if r not in covered]
            out.append(
                Finding(
                    id=finding_id(agent.name, [t.name for t in path]),
                    severity=Severity.REVIEW,
                    agent=agent.name,
                    path=[_step(t, fill[t.name]) for t in path],
                    evidence=_evidence(path),
                    missing_roles=missing,
                    title="A full path exists if an unrecognized tool is risky",
                    message=(
                        f"Agent '{agent.name}' uses '{u.name}' ({u.package or u.command}), which "
                        "Secura doesn't recognize. If it provides "
                        + " and ".join(ROLE_DESCRIPTIONS[r] for r in missing)
                        + f", it completes a path: {_describe(path, fill)}."
                    ),
                    remediation=(
                        f"Label '{u.name}' in secura.yml under `labels:` with its real "
                        "capabilities (an empty list if it has none)."
                    ),
                )
            )
        return out

    present = [r for r in ROLES if r in covered]
    if len(present) == 2:
        path = _cover(known, covered)
        fill = _assign_roles(path, set())
        path = _ordered(path, fill)
        missing = [r for r in ROLES if r not in covered]
        out.append(
            Finding(
                id=finding_id(agent.name, [t.name for t in path]),
                severity=Severity.INFO,
                agent=agent.name,
                path=[_step(t, fill[t.name]) for t in path],
                evidence=_evidence(path),
                missing_roles=missing,
                title="One more tool would complete a risky path",
                message=(
                    f"Agent '{agent.name}' has {ROLE_DESCRIPTIONS[present[0]]} and "
                    f"{ROLE_DESCRIPTIONS[present[1]]} ({_describe(path, fill)}). Adding any tool "
                    f"with {ROLE_DESCRIPTIONS[missing[0]]} would complete a path."
                ),
                remediation="No change needed now. Be careful about what tool is added next.",
            )
        )
    return out
