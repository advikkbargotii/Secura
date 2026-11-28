"""PR comment body. The marker lets the Action find and update its one comment."""

from __future__ import annotations

from ...core.models import ROLE_DESCRIPTIONS, FindingsReport, FindingStatus, Severity

COMMENT_MARKER = "<!-- secura-scan -->"
_BADGE = {Severity.HIGH: "🔴 **High**", Severity.REVIEW: "🟠 **Review**", Severity.INFO: "⚪ Info"}


def render_markdown(report: FindingsReport) -> str:
    new = [f for f in report.findings if f.status == FindingStatus.NEW]
    existing = [f for f in report.findings if f.status == FindingStatus.EXISTING]
    suppressed = [f for f in report.findings if f.status == FindingStatus.SUPPRESSED]
    lines = [COMMENT_MARKER, "## Secura Scan", ""]
    if not new:
        lines.append("✅ This change introduces no new risky agent paths.")
    else:
        lines.append(f"This change introduces **{len(new)}** new risky agent path(s).")
    for f in new:
        lines += ["", f"### {_BADGE[f.severity]} `{f.id}`: {f.title}", "", f.message, ""]
        lines.append("| Step | Tool | Provides |")
        lines.append("| --- | --- | --- |")
        for i, s in enumerate(f.path, 1):
            roles = ", ".join(ROLE_DESCRIPTIONS[r] for r in s.roles) or "-"
            lines.append(f"| {i} | `{s.tool}` | {roles} |")
        if f.evidence:
            lines += ["", "**Config lines:**", ""]
            for ev in f.evidence:
                lines.append(f"- `{ev.file}:{ev.line}`: `{ev.text}`")
        lines += ["", f"**What to change:** {f.remediation}"]
    tail = []
    if existing:
        tail.append(f"{len(existing)} finding(s) already existed on the base branch")
    if suppressed:
        tail.append(f"{len(suppressed)} suppressed")
    if tail:
        lines += ["", f"<sub>{'; '.join(tail)}.</sub>"]
    lines += ["", "<sub>Secura reads config files only and never runs what it inspects.</sub>"]
    return "\n".join(lines) + "\n"
