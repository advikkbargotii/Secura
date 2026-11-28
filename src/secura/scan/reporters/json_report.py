from __future__ import annotations

from ...core.models import FindingsReport


def render_json(report: FindingsReport) -> str:
    return report.model_dump_json(indent=2) + "\n"
