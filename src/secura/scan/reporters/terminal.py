from __future__ import annotations

from ...core.models import (
    ROLE_DESCRIPTIONS,
    AgentGraph,
    Finding,
    FindingsReport,
    FindingStatus,
    Severity,
)

_ICON = {Severity.HIGH: "HIGH  ", Severity.REVIEW: "REVIEW", Severity.INFO: "INFO  "}


def _finding_block(f: Finding) -> list[str]:
    status = "" if f.status == FindingStatus.NEW else f" [{f.status.value}]"
    lines = [f"{_ICON[f.severity]} {f.id}  agent '{f.agent}'{status}", f"  {f.title}"]
    for step in f.path:
        roles = ", ".join(ROLE_DESCRIPTIONS[r] for r in step.roles) or "-"
        lines.append(f"    - {step.tool:<16} {roles}")
    for ev in f.evidence:
        lines.append(f"    at {ev.file}:{ev.line}  {ev.text}")
    if f.status == FindingStatus.SUPPRESSED:
        lines.append(f"  suppressed: {f.suppression_reason}")
    else:
        lines.append(f"  fix: {f.remediation}")
    return lines


def render_terminal(report: FindingsReport) -> str:
    out: list[str] = []
    shown = [f for f in report.findings if f.status != FindingStatus.EXISTING]
    hidden = len(report.findings) - len(shown)
    if not report.findings:
        out.append("No risky agent paths found.")
    for f in shown:
        out.extend(_finding_block(f))
        out.append("")
    counts = {s: 0 for s in Severity}
    for f in shown:
        if f.status != FindingStatus.SUPPRESSED:
            counts[f.severity] += 1
    summary = ", ".join(f"{counts[s]} {s.value}" for s in Severity)
    scope = f"new since {report.base}" if report.base else "total"
    out.append(f"Secura Scan: {summary} ({scope})")
    if hidden:
        out.append(f"{hidden} finding(s) already existed at {report.base} and are not shown.")
    return "\n".join(out) + "\n"


def render_graph(graph: AgentGraph) -> str:
    out: list[str] = []
    if not graph.agents:
        out.append("No agent configs found (.mcp.json, .cursor/mcp.json).")
    for a in graph.agents:
        out.append(f"agent {a.name}  ({a.source_file})")
        for t in a.tools:
            caps = ", ".join(c.value for c in t.capabilities) or "(none)"
            out.append(f"  tool {t.name}")
            out.append(f"    package:  {t.package}")
            out.append(f"    labels:   {caps}   [{t.label_source}]")
            if t.scope_paths:
                out.append(f"    scope:    {', '.join(t.scope_paths)}")
            if t.env_secrets:
                out.append(f"    secrets:  {', '.join(t.env_secrets)}")
            if t.source:
                out.append(f"    defined:  {t.source.file}:{t.source.line}")
        n = sum(1 for e in graph.edges if e.agent == a.name)
        out.append(f"  edges: {n} (every tool shares the model's context)")
    return "\n".join(out) + "\n"
