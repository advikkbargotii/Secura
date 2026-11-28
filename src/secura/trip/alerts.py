"""Raising an alert: append to the JSONL log, print, and optionally post to a webhook."""

from __future__ import annotations

import json
import sys
import urllib.request
from collections.abc import Callable
from pathlib import Path

from ..core.models import Alert, Decoy
from .store import append_alert

SIGNAL_TEXT = {
    "file_opened": "decoy file was opened",
    "token_used": "decoy token was used",
    "url_fetched": "canary URL was fetched",
}


def alert_text(alert: Alert, decoy: Decoy | None = None) -> str:
    where = f" ({decoy.location})" if decoy else ""
    return (
        f"Secura Trip ALERT: {SIGNAL_TEXT.get(alert.signal, alert.signal)}{where}. "
        f"decoy={alert.decoy_id} finding={alert.finding_id} at {alert.timestamp}"
    )


def post_webhook(url: str, text: str, alert: Alert) -> None:
    # "content" is what Discord reads, "text" is what Slack reads.
    body = json.dumps({"content": text, "text": text, "secura_alert": alert.model_dump()}).encode()
    req = urllib.request.Request(
        url, data=body, headers={"Content-Type": "application/json", "User-Agent": "secura-trip"}
    )
    try:
        urllib.request.urlopen(req, timeout=5).close()
    except Exception as e:  # never let a webhook failure hide the local alert
        print(f"secura: webhook post failed: {e}", file=sys.stderr)


def make_raiser(
    root: Path, webhook_url: str | None = None, echo: bool = True
) -> Callable[[Alert, Decoy | None], None]:
    def raise_alert(alert: Alert, decoy: Decoy | None = None) -> None:
        append_alert(root, alert)
        text = alert_text(alert, decoy)
        if echo:
            print(text, flush=True)
        if webhook_url:
            post_webhook(webhook_url, text, alert)

    return raise_alert
