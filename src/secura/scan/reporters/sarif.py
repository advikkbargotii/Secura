"""SARIF 2.1.0 output for GitHub code scanning."""

from __future__ import annotations

import json

from ... import __version__
from ...core.models import FindingsReport, FindingStatus, Severity

_RULES = {
    Severity.HIGH: ("SECURA001", "agent-risky-path", "error"),
    Severity.REVIEW: ("SECURA002", "agent-path-through-unknown-tool", "warning"),
    Severity.INFO: ("SECURA003", "agent-path-one-tool-away", "note"),
}


def render_sarif(report: FindingsReport, uri_prefix: str = "") -> str:
    """``uri_prefix`` makes file paths relative to the repo root when scanning a subfolder."""
    rules = [
        {
            "id": rid,
            "name": name,
            "shortDescription": {"text": name.replace("-", " ")},
            "defaultConfiguration": {"level": level},
            "helpUri": "https://github.com/advikkbargotii/Secura#severity",
        }
        for rid, name, level in _RULES.values()
    ]
    results = []
    for f in report.findings:
        if f.status == FindingStatus.SUPPRESSED:
            continue
        rid, _, level = _RULES[f.severity]
        ev = f.evidence[0] if f.evidence else None
        result = {
            "ruleId": rid,
            "level": level,
            "message": {"text": f"{f.message} Fix: {f.remediation}"},
            "partialFingerprints": {"securaFindingId": f.id},
            "properties": {"secura_id": f.id, "agent": f.agent, "status": f.status.value},
        }
        if ev:
            result["locations"] = [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": uri_prefix + ev.file},
                        "region": {"startLine": ev.line},
                    }
                }
            ]
        results.append(result)
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Secura Scan",
                        "version": __version__,
                        "informationUri": "https://github.com/advikkbargotii/Secura",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(doc, indent=2) + "\n"
