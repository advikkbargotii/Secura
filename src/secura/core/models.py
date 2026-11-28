"""Shared records. Everything hangs off one AgentGraph, and each later record
points back to what produced it, so an Alert can be traced to its Decoy, its
Finding and the config line behind it."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum

from pydantic import BaseModel, Field


class Capability(StrEnum):
    READS_UNTRUSTED = "reads_untrusted"
    READS_SENSITIVE = "reads_sensitive"
    SENDS_EXTERNAL = "sends_external"
    EXECUTES_CODE = "executes_code"
    UNKNOWN = "unknown"


# The three ingredients of a hijackable agent ("lethal trifecta").
ROLES: tuple[Capability, ...] = (
    Capability.READS_UNTRUSTED,
    Capability.READS_SENSITIVE,
    Capability.SENDS_EXTERNAL,
)

ROLE_DESCRIPTIONS = {
    Capability.READS_UNTRUSTED: "untrusted input",
    Capability.READS_SENSITIVE: "sensitive data",
    Capability.SENDS_EXTERNAL: "an outbound channel",
}


class Severity(StrEnum):
    HIGH = "high"
    REVIEW = "review"
    INFO = "info"


class SourceRef(BaseModel):
    """A pointer to the config line that produced something."""

    file: str
    line: int = 1
    text: str = ""


class Tool(BaseModel):
    """One MCP server (or tool) an agent can use."""

    name: str
    package: str = ""
    command: str = ""
    args: list[str] = Field(default_factory=list)
    url: str = ""
    capabilities: list[Capability] = Field(default_factory=list)
    env_secrets: list[str] = Field(default_factory=list)
    label_source: str = ""
    scope_paths: list[str] = Field(default_factory=list)
    source: SourceRef | None = None
    # Raw env values and positional args. Used by the labeler, never written out,
    # because env values are often real secrets.
    env: dict[str, str] = Field(default_factory=dict, exclude=True, repr=False)
    positional: list[str] = Field(default_factory=list, exclude=True, repr=False)

    @property
    def is_unknown(self) -> bool:
        return Capability.UNKNOWN in self.capabilities

    def roles(self) -> set[Capability]:
        """The trifecta roles this tool fills, with executes_code expanded."""
        caps = set(self.capabilities)
        if Capability.EXECUTES_CODE in caps:
            return set(ROLES)
        return caps & set(ROLES)


class Agent(BaseModel):
    name: str
    tools: list[Tool] = Field(default_factory=list)
    source_file: str = ""


class Edge(BaseModel):
    agent: str
    source: str
    target: str
    reason: str = "shared_context"


class AgentGraph(BaseModel):
    agents: list[Agent] = Field(default_factory=list)
    edges: list[Edge] = Field(default_factory=list)


class PathStep(BaseModel):
    tool: str
    roles: list[Capability]
    package: str = ""
    capabilities: list[Capability] = Field(default_factory=list)
    scope_paths: list[str] = Field(default_factory=list)


class FindingStatus(StrEnum):
    NEW = "new"
    EXISTING = "existing"
    SUPPRESSED = "suppressed"


class Finding(BaseModel):
    id: str
    severity: Severity
    agent: str
    path: list[PathStep]
    evidence: list[SourceRef] = Field(default_factory=list)
    status: FindingStatus = FindingStatus.NEW
    title: str = ""
    message: str = ""
    remediation: str = ""
    missing_roles: list[Capability] = Field(default_factory=list)
    suppression_reason: str | None = None


class FindingsReport(BaseModel):
    """The findings file: the only thing Scan hands to Trip."""

    secura_version: str
    root: str
    base: str | None = None
    findings: list[Finding] = Field(default_factory=list)


class DecoyType(StrEnum):
    WATCHED_FILE = "watched_file"
    CANARY_URL = "canary_url"


class DecoyPlan(BaseModel):
    finding_id: str
    decoy_type: DecoyType
    location: str
    reason: str = ""


class DecoyPlanFile(BaseModel):
    receiver_url: str
    plans: list[DecoyPlan] = Field(default_factory=list)


def utcnow() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


class Decoy(BaseModel):
    id: str
    finding_id: str
    type: DecoyType
    location: str
    token: str
    canary_url: str
    created_at: str = Field(default_factory=utcnow)
    size: int = 0
    mtime_ns: int = 0
    created_dirs: list[str] = Field(default_factory=list)


class Manifest(BaseModel):
    receiver_url: str
    decoys: list[Decoy] = Field(default_factory=list)


class Alert(BaseModel):
    decoy_id: str
    finding_id: str
    signal: str
    timestamp: str = Field(default_factory=utcnow)
    context: dict = Field(default_factory=dict)
