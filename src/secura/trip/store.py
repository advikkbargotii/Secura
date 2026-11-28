"""On-disk state in `.secura/`: the plan, the decoy manifest and the alert log."""

from __future__ import annotations

import json
import threading
from pathlib import Path

from ..core.errors import SecuraError
from ..core.models import Alert, DecoyPlanFile, Manifest

STATE_DIR = ".secura"
PLAN_FILE = "plan.json"
MANIFEST_FILE = "decoys.json"
ALERT_LOG = "alerts.jsonl"
DEFAULT_RECEIVER = "http://127.0.0.1:8787"

_log_lock = threading.Lock()


def state_dir(root: Path) -> Path:
    return root / STATE_DIR


def write_plan(root: Path, plan: DecoyPlanFile, path: Path | None = None) -> Path:
    path = path or state_dir(root) / PLAN_FILE
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(plan.model_dump_json(indent=2) + "\n", encoding="utf-8")
    return path


def read_plan(root: Path, path: Path | None = None) -> DecoyPlanFile:
    path = path or state_dir(root) / PLAN_FILE
    if not path.is_file():
        raise SecuraError(f"no plan at {path}; run `secura trip plan --from findings.json` first")
    return DecoyPlanFile.model_validate_json(path.read_text("utf-8"))


def read_manifest(root: Path) -> Manifest | None:
    path = state_dir(root) / MANIFEST_FILE
    if not path.is_file():
        return None
    return Manifest.model_validate_json(path.read_text("utf-8"))


def write_manifest(root: Path, manifest: Manifest) -> None:
    path = state_dir(root) / MANIFEST_FILE
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(manifest.model_dump_json(indent=2) + "\n", encoding="utf-8")


def append_alert(root: Path, alert: Alert) -> None:
    path = state_dir(root) / ALERT_LOG
    path.parent.mkdir(parents=True, exist_ok=True)
    with _log_lock, path.open("a", encoding="utf-8") as fh:
        fh.write(alert.model_dump_json() + "\n")


def read_alerts(root: Path) -> list[Alert]:
    path = state_dir(root) / ALERT_LOG
    if not path.is_file():
        return []
    alerts = []
    for line in path.read_text("utf-8").splitlines():
        line = line.strip()
        if line:
            try:
                alerts.append(Alert.model_validate(json.loads(line)))
            except (ValueError, TypeError):
                continue
    return alerts
