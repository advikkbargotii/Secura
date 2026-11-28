"""PR diffing: scan the base ref too and keep only what the PR newly introduces.

The base version of each config is read with `git show <ref>:<path>` into a
temp folder, so the working tree is never touched.
"""

from __future__ import annotations

import subprocess
import tempfile
from collections.abc import Callable
from pathlib import Path

from ..core.config import CONFIG_NAMES
from ..core.errors import SecuraError
from ..core.models import FindingsReport, FindingStatus
from ..core.parsers import CONFIG_LOCATIONS


def _git(cwd: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True)


def scan_at_ref(root: Path, ref: str, scan_dir: Callable[[Path], FindingsReport]) -> FindingsReport:
    root = root.resolve()
    top = _git(root, "rev-parse", "--show-toplevel")
    if top.returncode != 0:
        raise SecuraError(f"--base needs a git repository: {top.stderr.strip()}")
    toplevel = Path(top.stdout.strip()).resolve()
    if _git(root, "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}").returncode != 0:
        raise SecuraError(f"--base: git ref '{ref}' not found (is it fetched?)")
    prefix = root.relative_to(toplevel).as_posix()
    prefix = "" if prefix == "." else prefix + "/"

    with tempfile.TemporaryDirectory(prefix="secura-base-") as tmp:
        tmp_root = Path(tmp)
        for rel in (*CONFIG_LOCATIONS, *CONFIG_NAMES):
            shown = _git(toplevel, "show", f"{ref}:{prefix}{rel}")
            if shown.returncode != 0:
                continue  # file didn't exist at base
            dest = tmp_root / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(shown.stdout, encoding="utf-8")
        try:
            return scan_dir(tmp_root)
        except SecuraError as e:
            raise SecuraError(f"scanning base ref '{ref}' failed: {e}") from e


def mark_new(head: FindingsReport, base: FindingsReport) -> None:
    base_ids = {f.id for f in base.findings}
    for f in head.findings:
        if f.status == FindingStatus.SUPPRESSED:
            continue
        f.status = FindingStatus.EXISTING if f.id in base_ids else FindingStatus.NEW
