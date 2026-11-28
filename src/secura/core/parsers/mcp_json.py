"""Parser for `.mcp.json` (Claude Code and others) and Cursor's `.cursor/mcp.json`.

Both use the same shape::

    {"mcpServers": {"<name>": {"command": "npx", "args": [...], "env": {...}}}}

or, for remote servers, ``{"url": "https://..."}``. Scan only reads these files;
it never launches what they describe.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from ..errors import SecuraError
from ..models import SourceRef, Tool

# Search order: .mcp.json first, then Cursor's config.
CONFIG_LOCATIONS: tuple[str, ...] = (".mcp.json", ".cursor/mcp.json")

_SECRET_HINT = re.compile(r"(TOKEN|KEY|SECRET|PASSWORD|PASSWD|PAT|CREDENTIAL|AUTH)", re.I)
_DOCKER_VALUE_FLAGS = {
    "-e",
    "--env",
    "-v",
    "--volume",
    "--name",
    "-p",
    "--publish",
    "--network",
    "--mount",
    "-w",
    "--workdir",
    "--env-file",
    "-u",
    "--user",
    "--entrypoint",
    "-l",
    "--label",
    "--platform",
    "--add-host",
    "--cpus",
    "-m",
    "--memory",
}


@dataclass
class ParsedConfig:
    path: Path
    rel_path: str
    tools: list[Tool] = field(default_factory=list)


def find_configs(root: Path) -> list[Path]:
    """Return the agent config files under ``root`` in search order."""
    found = []
    for loc in CONFIG_LOCATIONS:
        p = root / loc
        if p.is_file():
            found.append(p)
    return found


def _strip_version(pkg: str, sep: str) -> str:
    # "@scope/name@1.2.3" -> "@scope/name"; "name@1.2" -> "name"; "name==1.0" -> "name"
    if sep == "@":
        head, at, _ = pkg.rpartition("@")
        if at and head and head != "":
            return head
        return pkg
    return re.split(r"[=<>~!]=?", pkg, maxsplit=1)[0]


def _first_positional(args: list[str], value_flags: set[str] | None = None) -> int | None:
    value_flags = value_flags or set()
    i = 0
    while i < len(args):
        a = args[i]
        if a in value_flags:
            i += 2
            continue
        if a.startswith("-"):
            i += 1
            continue
        return i
    return None


def extract_package(command: str, args: list[str], url: str) -> tuple[str, list[str]]:
    """Work out which package a server runs, plus the positional args after it.

    Returns ``(package, rest)``. ``rest`` is used later, e.g. to learn which
    folders a filesystem server can read.
    """
    if url:
        return url, []
    cmd = Path(command).name.lower() if command else ""
    if cmd in {"npx", "bunx", "pnpx"} or (cmd in {"pnpm", "yarn"} and args[:1] == ["dlx"]):
        a = args[1:] if cmd in {"pnpm", "yarn"} else args
        idx = _first_positional(a, {"-p", "--package"})
        if idx is None:
            return command, []
        return _strip_version(a[idx], "@"), a[idx + 1 :]
    if cmd in {"uvx", "pipx"} or (cmd == "uv" and args[:2] == ["tool", "run"]):
        a = args
        if cmd == "pipx" and a[:1] == ["run"]:
            a = a[1:]
        if cmd == "uv":
            a = a[2:]
        idx = _first_positional(a, {"--from", "--with", "--python"})
        if idx is None:
            return command, []
        return _strip_version(a[idx], "="), a[idx + 1 :]
    if cmd in {"docker", "podman"}:
        a = args[1:] if args[:1] == ["run"] else args
        idx = _first_positional(a, _DOCKER_VALUE_FLAGS)
        if idx is None:
            return command, []
        image = a[idx]
        image = image.split("@", 1)[0]
        if ":" in image.rsplit("/", 1)[-1]:
            image = image.rsplit(":", 1)[0]
        return image, a[idx + 1 :]
    if cmd in {"node", "python", "python3", "deno", "bun"}:
        idx = _first_positional(args)
        if idx is None:
            return command, []
        return args[idx], args[idx + 1 :]
    positional = [a for a in args if not a.startswith("-")]
    return command, positional


def _find_line(lines: list[str], name: str) -> tuple[int, str]:
    pat = re.compile(r'"' + re.escape(name) + r'"\s*:')
    for i, line in enumerate(lines, start=1):
        if pat.search(line):
            return i, line.strip()
    return 1, ""


def parse_mcp_json(path: Path, root: Path) -> ParsedConfig:
    rel = path.relative_to(root).as_posix() if path.is_relative_to(root) else str(path)
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as e:
        raise SecuraError(f"{rel}: cannot read file ({e})") from e
    try:
        data = json.loads(text)
    except json.JSONDecodeError as e:
        raise SecuraError(f"{rel}:{e.lineno}: malformed JSON ({e.msg})") from e
    if not isinstance(data, dict):
        raise SecuraError(f"{rel}: expected a JSON object at the top level")
    servers = data.get("mcpServers", data.get("servers"))
    if servers is None:
        raise SecuraError(f"{rel}: no 'mcpServers' key found")
    if not isinstance(servers, dict):
        raise SecuraError(f"{rel}: 'mcpServers' must be an object")

    lines = text.splitlines()
    parsed = ParsedConfig(path=path, rel_path=rel)
    for name, spec in servers.items():
        if not isinstance(spec, dict):
            raise SecuraError(f"{rel}: server '{name}' must be an object")
        command = spec.get("command", "") or ""
        args = spec.get("args", []) or []
        url = spec.get("url", "") or spec.get("serverUrl", "") or ""
        env = spec.get("env", {}) or {}
        if not isinstance(command, str) or not isinstance(url, str):
            raise SecuraError(f"{rel}: server '{name}' has a non-string command or url")
        if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
            raise SecuraError(f"{rel}: server '{name}' args must be a list of strings")
        if not isinstance(env, dict):
            raise SecuraError(f"{rel}: server '{name}' env must be an object")
        if not command and not url:
            raise SecuraError(f"{rel}: server '{name}' has neither 'command' nor 'url'")
        package, rest = extract_package(command, args, url)
        line, line_text = _find_line(lines, name)
        tool = Tool(
            name=name,
            package=package,
            command=command,
            args=list(args),
            url=url,
            env_secrets=sorted(k for k in env if _SECRET_HINT.search(k)),
            source=SourceRef(file=rel, line=line, text=line_text),
            env={str(k): str(v) for k, v in env.items()},
            positional=list(rest),
        )
        parsed.tools.append(tool)
    return parsed
