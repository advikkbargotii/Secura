"""Parsers turn each supported config format into Tool records.

Each format lives in its own small module so a format change breaks one parser only."""

from .mcp_json import CONFIG_LOCATIONS, ParsedConfig, find_configs, parse_mcp_json

__all__ = ["CONFIG_LOCATIONS", "ParsedConfig", "find_configs", "parse_mcp_json"]
