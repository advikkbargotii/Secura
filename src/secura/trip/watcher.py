"""File watcher: raises `file_opened` when a decoy file is opened.

File-open events come from Linux inotify (through watchdog's InotifyObserver).
macOS and Windows don't report opens, so on those systems run the agent in a
Docker container (Linux) or rely on the token and URL signals instead.
"""

from __future__ import annotations

import sys
import time
from pathlib import Path

from ..core.models import Alert, Decoy, DecoyType
from .receiver import Raiser

# Ignore repeat opens of the same decoy within this window (one read = several opens).
DEBOUNCE_SECONDS = 2.0


def open_events_supported() -> bool:
    if not sys.platform.startswith("linux"):
        return False
    try:
        from watchdog.events import FileOpenedEvent  # noqa: F401
        from watchdog.observers.inotify import InotifyObserver  # noqa: F401
    except ImportError:
        return False
    return True


class DecoyWatcher:
    def __init__(self, decoys: list[Decoy], raise_alert: Raiser):
        self.files = {
            str(Path(d.location).resolve()): d for d in decoys if d.type == DecoyType.WATCHED_FILE
        }
        self.raise_alert = raise_alert
        self.observer = None
        self._last: dict[str, float] = {}

    def _on_open(self, path: str) -> None:
        key = str(Path(path).resolve())
        decoy = self.files.get(key)
        if decoy is None:
            return
        now = time.monotonic()
        if now - self._last.get(key, -1e9) < DEBOUNCE_SECONDS:
            return
        self._last[key] = now
        self.raise_alert(
            Alert(
                decoy_id=decoy.id,
                finding_id=decoy.finding_id,
                signal="file_opened",
                context={"path": key},
            ),
            decoy,
        )

    def start(self) -> bool:
        """Start watching. Returns False when file-open events aren't available here."""
        if not self.files or not open_events_supported():
            return False
        from watchdog.events import FileOpenedEvent, FileSystemEventHandler
        from watchdog.observers.inotify import InotifyObserver

        watcher = self

        class Handler(FileSystemEventHandler):
            def on_any_event(self, event):
                if isinstance(event, FileOpenedEvent) and not event.is_directory:
                    watcher._on_open(event.src_path)

        self.observer = InotifyObserver()
        for parent in sorted({str(Path(p).parent) for p in self.files}):
            self.observer.schedule(Handler(), parent, recursive=False)
        self.observer.start()
        return True

    def stop(self) -> None:
        if self.observer is not None:
            self.observer.stop()
            self.observer.join(timeout=5)
