"""Loader for `secura.yml`, the user's own agents, label overrides and suppressions."""

from __future__ import annotations

from pathlib import Path

import yaml
from pydantic import BaseModel, Field, ValidationError, field_validator

from .errors import SecuraError
from .models import Capability

CONFIG_NAMES = ("secura.yml", "secura.yaml")


class AgentSpec(BaseModel):
    servers: list[str]


class LabelOverride(BaseModel):
    capabilities: list[Capability]


class Suppression(BaseModel):
    finding: str
    reason: str

    @field_validator("reason")
    @classmethod
    def reason_not_blank(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("every suppression needs a non-empty reason")
        return v


class IgnoreRule(BaseModel):
    """A known harmless caller for Trip's receiver, matched by substring."""

    user_agent: str | None = None
    source_ip: str | None = None
    reason: str = ""


class TripSettings(BaseModel):
    receiver_url: str | None = None
    webhook_url: str | None = None
    ignore: list[IgnoreRule] = Field(default_factory=list)


class SecuraConfig(BaseModel):
    agents: dict[str, AgentSpec] = Field(default_factory=dict)
    labels: dict[str, LabelOverride] = Field(default_factory=dict)
    suppress: list[Suppression] = Field(default_factory=list)
    trip: TripSettings = Field(default_factory=TripSettings)
    source_file: str | None = None


def load_config(root: Path) -> SecuraConfig:
    for name in CONFIG_NAMES:
        p = root / name
        if p.is_file():
            return parse_config(p, name)
    return SecuraConfig()


def parse_config(path: Path, rel: str) -> SecuraConfig:
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as e:
        raise SecuraError(f"{rel}: malformed YAML ({e})") from e
    if not isinstance(raw, dict):
        raise SecuraError(f"{rel}: expected a mapping at the top level")
    # Give a clear message for the most common mistake before pydantic does.
    for i, s in enumerate(raw.get("suppress") or []):
        if isinstance(s, dict) and not str(s.get("reason") or "").strip():
            raise SecuraError(
                f"{rel}: suppression #{i + 1} (finding {s.get('finding')!r}) has no reason; "
                "every suppression must say why"
            )
    try:
        cfg = SecuraConfig.model_validate(raw)
    except ValidationError as e:
        raise SecuraError(f"{rel}: invalid config\n{e}") from e
    cfg.source_file = rel
    return cfg
