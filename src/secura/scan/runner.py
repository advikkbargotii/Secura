"""Glue: load -> normalize -> label -> build -> find -> (diff)."""

from __future__ import annotations

from pathlib import Path

from .. import __version__
from ..core.config import load_config
from ..core.graph import build_graph
from ..core.models import FindingsReport
from .diff import mark_new, scan_at_ref
from .paths import find_paths


def scan_dir(root: Path) -> FindingsReport:
    root = root.resolve()
    config = load_config(root)
    graph = build_graph(root, config=config)
    findings = find_paths(graph, config)
    return FindingsReport(secura_version=__version__, root=str(root), findings=findings)


def scan(root: Path, base: str | None = None) -> FindingsReport:
    report = scan_dir(root)
    if base:
        base_report = scan_at_ref(root, base, scan_dir)
        mark_new(report, base_report)
        report.base = base
    return report
