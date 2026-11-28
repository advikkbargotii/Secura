"""Assigns capabilities to each Tool from the label registry and secura.yml."""

from __future__ import annotations

from fnmatch import fnmatchcase
from functools import lru_cache
from importlib import resources
from pathlib import Path

import yaml
from pydantic import BaseModel, Field

from .config import SecuraConfig
from .models import Capability, Tool


class RestrictWhen(BaseModel):
    args_any: list[str] = Field(default_factory=list)
    env: dict[str, list[str]] = Field(default_factory=dict)


class Restriction(BaseModel):
    when: RestrictWhen
    capabilities: list[Capability]


class RegistryEntry(BaseModel):
    id: str
    description: str = ""
    match: list[str]
    capabilities: list[Capability]
    restrict: list[Restriction] = Field(default_factory=list)
    scope: str | None = None

    def matches(self, package: str) -> bool:
        return any(package == m or fnmatchcase(package, m) for m in self.match)


class Registry(BaseModel):
    servers: list[RegistryEntry]

    def lookup(self, package: str) -> RegistryEntry | None:
        for entry in self.servers:
            if entry.matches(package):
                return entry
        return None


@lru_cache(maxsize=1)
def default_registry() -> Registry:
    text = resources.files("secura.labels").joinpath("registry.yaml").read_text("utf-8")
    return Registry.model_validate(yaml.safe_load(text))


def load_registry(path: Path | None = None) -> Registry:
    if path is None:
        return default_registry()
    return Registry.model_validate(yaml.safe_load(path.read_text("utf-8")))


def _restriction_applies(r: Restriction, tool: Tool) -> bool:
    if any(a in tool.args for a in r.when.args_any):
        return True
    return any(tool.env.get(k) in vals for k, vals in r.when.env.items())


def label_tool(tool: Tool, registry: Registry, config: SecuraConfig) -> Tool:
    override = config.labels.get(tool.name) or config.labels.get(tool.package)
    entry = registry.lookup(tool.package)
    if entry and entry.scope == "positional":
        tool.scope_paths = list(tool.positional)
    if override is not None:
        tool.capabilities = sorted(set(override.capabilities))
        tool.label_source = (
            f"secura.yml:labels.{tool.name if tool.name in config.labels else tool.package}"
        )
        return tool
    if entry is None:
        tool.capabilities = [Capability.UNKNOWN]
        tool.label_source = "unknown"
        return tool
    caps = list(entry.capabilities)
    source = f"registry:{entry.id}"
    for r in entry.restrict:
        if _restriction_applies(r, tool):
            caps = list(r.capabilities)
            source += " (restricted by read-only setting)"
            break
    tool.capabilities = sorted(set(caps))
    tool.label_source = source
    return tool
