from secura.core.config import LabelOverride, SecuraConfig
from secura.core.labeler import default_registry, label_tool
from secura.core.models import Capability, Tool

REG = default_registry()


def _tool(package, args=None, env=None, name="t"):
    return Tool(name=name, package=package, args=args or [], env=env or {})


def test_github_full_and_read_only():
    full = label_tool(_tool("ghcr.io/github/github-mcp-server"), REG, SecuraConfig())
    assert set(full.capabilities) == {Capability.READS_UNTRUSTED, Capability.SENDS_EXTERNAL}
    ro = label_tool(
        _tool("ghcr.io/github/github-mcp-server", args=["--read-only"]), REG, SecuraConfig()
    )
    assert ro.capabilities == [Capability.READS_UNTRUSTED]
    ro_env = label_tool(
        _tool("ghcr.io/github/github-mcp-server", env={"GITHUB_READ_ONLY": "1"}),
        REG,
        SecuraConfig(),
    )
    assert ro_env.capabilities == [Capability.READS_UNTRUSTED]


def test_unknown_is_never_safe():
    t = label_tool(_tool("some-random-server"), REG, SecuraConfig())
    assert t.capabilities == [Capability.UNKNOWN]
    assert t.is_unknown


def test_glob_match():
    t = label_tool(_tool("https://mcp.linear.app/sse"), REG, SecuraConfig())
    assert Capability.SENDS_EXTERNAL in t.capabilities


def test_override_by_server_name():
    cfg = SecuraConfig(labels={"billing": LabelOverride(capabilities=[Capability.READS_SENSITIVE])})
    t = label_tool(_tool("whatever", name="billing"), REG, cfg)
    assert t.capabilities == [Capability.READS_SENSITIVE]
    assert t.label_source.startswith("secura.yml")


def test_executes_code_fills_every_role():
    t = label_tool(_tool("@wonderwhy-er/desktop-commander"), REG, SecuraConfig())
    assert len(t.roles()) == 3


def test_registry_entries_are_valid():
    ids = [e.id for e in REG.servers]
    assert len(ids) == len(set(ids))
