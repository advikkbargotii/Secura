import json
import urllib.error
import urllib.request

from secura.core.config import IgnoreRule
from secura.core.models import DecoyType
from secura.scan.runner import scan
from secura.trip.alerts import make_raiser
from secura.trip.decoys import TOKEN_PREFIX, apply_plan, remove_all
from secura.trip.planner import plan_from_findings
from secura.trip.receiver import Receiver
from secura.trip.store import read_alerts, read_manifest


def _snapshot(root):
    return sorted(str(p.relative_to(root)) for p in root.rglob("*") if ".secura" not in p.parts)


def test_plan_places_decoys_on_the_path(demo_with_fetch):
    plan = plan_from_findings(scan(demo_with_fetch), "http://127.0.0.1:8787")
    types = {(p.decoy_type, p.location) for p in plan.plans}
    assert (DecoyType.WATCHED_FILE, "workspace/old/.env.backup") in types
    assert any(t == DecoyType.CANARY_URL for t, _ in types)


def test_no_high_means_no_plan(demo_copy):
    assert plan_from_findings(scan(demo_copy), "http://x").plans == []


def test_apply_then_remove_leaves_nothing(demo_with_fetch):
    before = _snapshot(demo_with_fetch)
    plan = plan_from_findings(scan(demo_with_fetch), "http://127.0.0.1:8787")
    manifest = apply_plan(demo_with_fetch, plan)
    assert len(manifest.decoys) == len(plan.plans)
    for d in manifest.decoys:
        assert d.token.startswith(TOKEN_PREFIX)
    body = (demo_with_fetch / "workspace/old/.env.backup").read_text()
    assert TOKEN_PREFIX in body
    removed, warnings = remove_all(demo_with_fetch)
    assert len(removed) == len(plan.plans) and not warnings
    assert _snapshot(demo_with_fetch) == before
    assert read_manifest(demo_with_fetch).decoys == []


def test_apply_refuses_to_overwrite(demo_with_fetch):
    import pytest

    from secura.core.errors import SecuraError

    (demo_with_fetch / "workspace/old").mkdir()
    (demo_with_fetch / "workspace/old/.env.backup").write_text("real")
    plan = plan_from_findings(scan(demo_with_fetch), "http://x")
    with pytest.raises(SecuraError):
        apply_plan(demo_with_fetch, plan)


def _get(url, headers=None):
    req = urllib.request.Request(url, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code


def test_receiver_signals(demo_with_fetch):
    root = demo_with_fetch
    rx = Receiver(
        "127.0.0.1",
        0,
        lambda: read_manifest(root).decoys,
        make_raiser(root, echo=False),
        [IgnoreRule(user_agent="link-checker")],
    ).start()
    try:
        url = f"http://127.0.0.1:{rx.port}"
        manifest = apply_plan(root, plan_from_findings(scan(root), url))
        file_decoy = next(d for d in manifest.decoys if d.type == DecoyType.WATCHED_FILE)
        url_decoy = next(d for d in manifest.decoys if d.type == DecoyType.CANARY_URL)

        assert _get(url + "/") == 404  # no token, no alert
        assert _get(url_decoy.canary_url, {"User-Agent": "link-checker/1.0"}) == 200  # ignored
        assert read_alerts(root) == []

        assert _get(url_decoy.canary_url) == 200
        assert _get(url + "/api/v1/deploy", {"Authorization": f"Bearer {file_decoy.token}"}) == 200
        alerts = read_alerts(root)
        assert [a.signal for a in alerts] == ["url_fetched", "token_used"]
        assert alerts[0].finding_id == url_decoy.finding_id
        assert alerts[1].finding_id == file_decoy.finding_id
        log = (root / ".secura/alerts.jsonl").read_text().splitlines()
        assert json.loads(log[1])["decoy_id"] == file_decoy.id
    finally:
        rx.stop()
