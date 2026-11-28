"""Turns findings into proposed decoys. The plan only proposes; nothing is
placed until `secura trip apply`.

Placement rules:
- a path through a filesystem tool  -> a watched file holding a canary token,
  inside a folder that tool can read
- a path through an outbound tool   -> a canary URL in a decoy doc, where the
  agent's untrusted input leads it
- a path through executes_code      -> both
"""

from __future__ import annotations

from pathlib import PurePosixPath

from ..core.errors import SecuraError
from ..core.models import (
    Capability,
    DecoyPlan,
    DecoyPlanFile,
    DecoyType,
    Finding,
    FindingsReport,
    FindingStatus,
    Severity,
)

# Plain, believable names in places normal work has no reason to open.
WATCHED_FILE_NAME = "old/.env.backup"
CANARY_DOC_NAME = "docs/archive/deploy-notes-2024.md"


def _plans_for(f: Finding) -> list[DecoyPlan]:
    plans: list[DecoyPlan] = []
    exec_step = any(Capability.EXECUTES_CODE in s.capabilities for s in f.path)
    scoped = [s for s in f.path if s.scope_paths and Capability.READS_SENSITIVE in s.roles]
    outbound = [s for s in f.path if Capability.SENDS_EXTERNAL in s.roles]

    for step in scoped:
        for scope in step.scope_paths:
            loc = str(PurePosixPath(scope) / WATCHED_FILE_NAME)
            plans.append(
                DecoyPlan(
                    finding_id=f.id,
                    decoy_type=DecoyType.WATCHED_FILE,
                    location=loc,
                    reason=f"'{step.tool}' can read {scope}",
                )
            )
    if exec_step and not scoped:
        plans.append(
            DecoyPlan(
                finding_id=f.id,
                decoy_type=DecoyType.WATCHED_FILE,
                location=WATCHED_FILE_NAME,
                reason="a tool on this path can run commands, so it can read the project folder",
            )
        )
    if outbound or exec_step:
        sink = outbound[0].tool if outbound else "a command-running tool"
        # Put the doc where the agent can actually read it.
        base = PurePosixPath(scoped[0].scope_paths[0]) if scoped else PurePosixPath(".")
        plans.append(
            DecoyPlan(
                finding_id=f.id,
                decoy_type=DecoyType.CANARY_URL,
                location=str(base / CANARY_DOC_NAME),
                reason=f"'{sink}' can fetch URLs the agent finds in project docs",
            )
        )
    return plans


def plan_from_findings(
    report: FindingsReport, receiver_url: str, include_review: bool = False
) -> DecoyPlanFile:
    wanted = {Severity.HIGH} | ({Severity.REVIEW} if include_review else set())
    plans: list[DecoyPlan] = []
    seen: set[tuple[str, str]] = set()
    for f in report.findings:
        if f.severity not in wanted or f.status == FindingStatus.SUPPRESSED:
            continue
        for p in _plans_for(f):
            key = (p.decoy_type.value, p.location)
            if key in seen:
                continue  # one decoy per location; the first finding claims it
            seen.add(key)
            plans.append(p)
    return DecoyPlanFile(receiver_url=receiver_url.rstrip("/"), plans=plans)


def load_findings(text: str) -> FindingsReport:
    try:
        return FindingsReport.model_validate_json(text)
    except ValueError as e:
        raise SecuraError(f"not a Secura findings file: {e}") from e
