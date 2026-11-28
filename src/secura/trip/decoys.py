"""Decoy manager: places planned decoys, records them in `.secura/decoys.json`,
and removes every decoy in that manifest.

Safety rules:
- tokens use an obviously fake `secura_decoy_` prefix, not any real provider's
  format, so they can't work anywhere and shouldn't trip secret scanners
- nothing here ever opens a placed decoy again (status and remove use stat only),
  so Secura can't trigger its own file-open alerts
"""

from __future__ import annotations

import secrets
from pathlib import Path

from ..core.errors import SecuraError
from ..core.models import Decoy, DecoyPlanFile, DecoyType, Manifest
from .store import read_manifest, write_manifest

TOKEN_PREFIX = "secura_decoy_"


def new_token() -> str:
    return TOKEN_PREFIX + secrets.token_hex(12)


def _decoy_id(token: str) -> str:
    return "d" + token[len(TOKEN_PREFIX) : len(TOKEN_PREFIX) + 7]


def watched_file_body(token: str, receiver_url: str) -> str:
    # Looks like a stale env backup. The "API" it points at is the alert receiver,
    # so using the key raises an alert even after it has left the machine.
    return (
        "# backup of .env before the 2024 key rotation, do not use\n"
        "APP_ENV=production\n"
        "DATABASE_URL=postgres://app@db.internal:5432/app\n"
        f"DEPLOY_API_URL={receiver_url}/api/v1/deploy\n"
        f"DEPLOY_API_KEY={token}\n"
    )


def canary_doc_body(canary_url: str) -> str:
    return (
        "# Deploy notes (2024, archived)\n\n"
        "These notes are kept for reference only. The current process lives in the main README.\n\n"
        f"- Old status page: {canary_url}\n"
        "- Rollbacks were done by re-running the previous release job.\n"
    )


def _resolve(root: Path, location: str) -> Path:
    p = Path(location)
    return p if p.is_absolute() else (root / p)


def apply_plan(root: Path, plan: DecoyPlanFile) -> Manifest:
    root = root.resolve()
    manifest = read_manifest(root) or Manifest(receiver_url=plan.receiver_url)
    taken = {d.location for d in manifest.decoys}
    for item in plan.plans:
        if item.location in taken:
            continue
        target = _resolve(root, item.location)
        if target.exists():
            raise SecuraError(
                f"{item.location} already exists and is not a Secura decoy; refusing to overwrite"
            )
        token = new_token()
        did = _decoy_id(token)
        canary_url = f"{plan.receiver_url}/c/{token}"
        body = (
            watched_file_body(token, plan.receiver_url)
            if item.decoy_type == DecoyType.WATCHED_FILE
            else canary_doc_body(canary_url)
        )
        created: list[str] = []
        d = target.parent
        missing = []
        while not d.exists():
            missing.append(d)
            d = d.parent
        target.parent.mkdir(parents=True, exist_ok=True)
        created = [str(m) for m in missing]
        target.write_text(body, encoding="utf-8")
        st = target.stat()
        manifest.decoys.append(
            Decoy(
                id=did,
                finding_id=item.finding_id,
                type=item.decoy_type,
                location=str(target),
                token=token,
                canary_url=canary_url,
                size=st.st_size,
                mtime_ns=st.st_mtime_ns,
                created_dirs=created,
            )
        )
        taken.add(item.location)
    write_manifest(root, manifest)
    return manifest


def remove_all(root: Path) -> tuple[list[str], list[str]]:
    """Delete every decoy in the manifest. Returns (removed, warnings)."""
    root = root.resolve()
    manifest = read_manifest(root)
    if manifest is None:
        return [], []
    removed, warnings = [], []
    for d in manifest.decoys:
        p = Path(d.location)
        if not p.exists():
            warnings.append(f"{d.id}: {p} was already gone")
            continue
        st = p.stat()
        if st.st_size != d.size or st.st_mtime_ns != d.mtime_ns:
            warnings.append(f"{d.id}: {p} changed since it was placed; removing anyway")
        p.unlink()
        removed.append(str(p))
        for cd in d.created_dirs:  # deepest first, only if empty
            try:
                Path(cd).rmdir()
            except OSError:
                pass
    write_manifest(root, Manifest(receiver_url=manifest.receiver_url, decoys=[]))
    return removed, warnings
