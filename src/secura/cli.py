"""The `secura` command line.

Exit codes for `secura scan`: 0 = no new high findings, 1 = at least one,
2 = Secura itself failed. A failed scan must never look like a clean one.
"""

from __future__ import annotations

import signal
import subprocess
import sys
import threading
from enum import StrEnum
from pathlib import Path

import typer

from . import __version__
from .core.config import load_config
from .core.errors import SecuraError
from .core.graph import build_graph
from .core.models import FindingStatus, Severity

app = typer.Typer(
    help="Secura: find how an AI agent could be hijacked, then plant decoys that reveal it.",
    no_args_is_help=True,
    add_completion=False,
)
trip_app = typer.Typer(
    help="Secura Trip: decoys along risky paths, and alerts when they're touched.",
    no_args_is_help=True,
)
app.add_typer(trip_app, name="trip")


class Format(StrEnum):
    terminal = "terminal"
    json = "json"
    sarif = "sarif"
    markdown = "markdown"


def _fail(msg: str) -> typer.Exit:
    typer.secho(f"secura: error: {msg}", err=True, fg=typer.colors.RED)
    return typer.Exit(code=2)


def _repo_prefix(root: Path) -> str:
    try:
        top = subprocess.run(
            ["git", "rev-parse", "--show-toplevel"], cwd=root, capture_output=True, text=True
        )
    except OSError:
        return ""
    if top.returncode != 0:
        return ""
    rel = root.resolve().relative_to(Path(top.stdout.strip()).resolve()).as_posix()
    return "" if rel == "." else rel + "/"


def _version(value: bool) -> None:
    if value:
        typer.echo(f"secura {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: bool = typer.Option(
        False, "--version", callback=_version, is_eager=True, help="Show the version and exit."
    ),
) -> None:
    pass


@app.command()
def scan(
    path: Path = typer.Argument(Path("."), help="Repo or folder to scan."),
    format: Format = typer.Option(Format.terminal, "--format", "-f", help="Output format."),
    output: Path | None = typer.Option(None, "--output", "-o", help="Write the report here."),
    base: str | None = typer.Option(
        None, "--base", help="Only report findings new since this git ref."
    ),
) -> None:
    """Find risky agent paths in MCP configs. Reads files only; never runs servers."""
    from .scan.reporters import render_json, render_markdown, render_sarif, render_terminal
    from .scan.runner import scan as run_scan

    try:
        report = run_scan(path, base=base)
        if format == Format.json:
            text = render_json(report)
        elif format == Format.sarif:
            text = render_sarif(report, uri_prefix=_repo_prefix(path))
        elif format == Format.markdown:
            text = render_markdown(report)
        else:
            text = render_terminal(report)
    except SecuraError as e:
        raise _fail(str(e)) from None
    except Exception as e:  # any crash is exit 2, never a silent pass
        raise _fail(f"unexpected failure: {e!r}") from None

    if output:
        output.write_text(text, encoding="utf-8")
        if format != Format.terminal:
            typer.echo(render_terminal(report), nl=False)
            typer.echo(f"Wrote {format.value} report to {output}")
    else:
        typer.echo(text, nl=False)

    new_high = [
        f for f in report.findings if f.severity == Severity.HIGH and f.status == FindingStatus.NEW
    ]
    raise typer.Exit(code=1 if new_high else 0)


@app.command()
def graph(
    path: Path = typer.Argument(Path("."), help="Repo or folder to read."),
    json_out: bool = typer.Option(False, "--json", help="Print the graph as JSON."),
) -> None:
    """Print the agent graph: agents, tools and labels. Mainly for debugging labels."""
    from .scan.reporters import render_graph

    try:
        g = build_graph(path)
    except SecuraError as e:
        raise _fail(str(e)) from None
    typer.echo(g.model_dump_json(indent=2) if json_out else render_graph(g), nl=json_out)


# ---------------------------------------------------------------- trip


def _root_opt() -> Path:
    return typer.Option(
        Path("."), "--root", help="The agent's project folder (where .secura/ lives)."
    )


@trip_app.command("plan")
def trip_plan(
    from_: Path = typer.Option(..., "--from", help="Findings file from `secura scan -f json`."),
    root: Path = _root_opt(),
    receiver_url: str | None = typer.Option(
        None, "--receiver-url", help="Where decoy tokens and URLs report to."
    ),
    include_review: bool = typer.Option(
        False, "--include-review", help="Also plan decoys for review findings."
    ),
    out: Path | None = typer.Option(None, "--out", help="Plan file (default .secura/plan.json)."),
) -> None:
    """Propose decoys for each finding and write a plan file. Places nothing."""
    from .trip.planner import load_findings, plan_from_findings
    from .trip.store import DEFAULT_RECEIVER, write_plan

    try:
        report = load_findings(from_.read_text("utf-8"))
        cfg = load_config(root)
        url = receiver_url or cfg.trip.receiver_url or DEFAULT_RECEIVER
        plan = plan_from_findings(report, url, include_review=include_review)
        written = write_plan(root, plan, out)
    except (SecuraError, OSError) as e:
        raise _fail(str(e)) from None
    if not plan.plans:
        typer.echo("No high findings to protect, so no decoys were planned.")
    for p in plan.plans:
        typer.echo(
            f"  {p.decoy_type.value:<13} {p.location:<40} finding {p.finding_id}  ({p.reason})"
        )
    typer.echo(f"Wrote plan to {written}. Review it, then run `secura trip apply`.")


@trip_app.command("apply")
def trip_apply(
    root: Path = _root_opt(),
    plan_file: Path | None = typer.Option(
        None, "--plan", help="Plan file (default .secura/plan.json)."
    ),
) -> None:
    """Place the planned decoys and record them in .secura/decoys.json."""
    from .trip.decoys import apply_plan
    from .trip.store import read_plan

    try:
        manifest = apply_plan(root, read_plan(root, plan_file))
    except (SecuraError, OSError) as e:
        raise _fail(str(e)) from None
    for d in manifest.decoys:
        typer.echo(f"  {d.id}  {d.type.value:<13} {d.location}  (finding {d.finding_id})")
    typer.echo(
        f"{len(manifest.decoys)} decoy(s) in place. Start `secura trip watch` to get alerts."
    )


@trip_app.command("watch")
def trip_watch(
    root: Path = _root_opt(),
    host: str = typer.Option("127.0.0.1", "--host", help="Receiver bind address."),
    port: int = typer.Option(8787, "--port", help="Receiver port."),
    webhook: str | None = typer.Option(
        None,
        "--webhook",
        envvar="SECURA_WEBHOOK_URL",
        help="Discord/Slack webhook to post alerts to.",
    ),
) -> None:
    """Run the file watcher and the alert receiver until stopped."""
    from .trip.alerts import make_raiser
    from .trip.receiver import Receiver
    from .trip.store import read_manifest
    from .trip.watcher import DecoyWatcher

    root = root.resolve()
    try:
        manifest = read_manifest(root)
        cfg = load_config(root)
    except SecuraError as e:
        raise _fail(str(e)) from None
    if manifest is None or not manifest.decoys:
        raise _fail("no decoys placed; run `secura trip plan` and `secura trip apply` first")

    raiser = make_raiser(root, webhook or cfg.trip.webhook_url)
    receiver = Receiver(host, port, lambda: manifest.decoys, raiser, cfg.trip.ignore).start()
    watcher = DecoyWatcher(manifest.decoys, raiser)
    watching = watcher.start()
    typer.echo(f"Receiver listening on http://{host}:{receiver.port}")
    if watching:
        typer.echo(f"Watching {len(watcher.files)} decoy file(s) for opens (inotify).")
    elif watcher.files:
        typer.secho(
            "File-open detection needs Linux (inotify). Token and URL alerts still work; "
            "run the agent in Docker for file-open alerts.",
            fg=typer.colors.YELLOW,
            err=True,
        )
    typer.echo("Press Ctrl+C to stop.")

    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    try:
        while not stop.wait(0.5):
            pass
    except KeyboardInterrupt:
        pass
    finally:
        watcher.stop()
        receiver.stop()


@trip_app.command("status")
def trip_status(root: Path = _root_opt()) -> None:
    """List decoys and any alerts."""
    from .trip.alerts import alert_text
    from .trip.store import read_alerts, read_manifest

    try:
        manifest = read_manifest(root)
    except (SecuraError, ValueError) as e:
        raise _fail(str(e)) from None
    decoys = manifest.decoys if manifest else []
    typer.echo(f"Decoys ({len(decoys)}):")
    for d in decoys:
        present = "placed" if Path(d.location).exists() else "MISSING"
        typer.echo(
            f"  {d.id}  {d.type.value:<13} {present:<8} {d.location}  finding {d.finding_id}"
        )
    alerts = read_alerts(root)
    typer.echo(f"Alerts ({len(alerts)}):")
    by_id = {d.id: d for d in decoys}
    for a in alerts:
        typer.echo("  " + alert_text(a, by_id.get(a.decoy_id)))
    if not alerts:
        typer.echo("  none. A silent Trip doesn't mean the agent is safe: it only sees decoys.")


@trip_app.command("remove")
def trip_remove(root: Path = _root_opt()) -> None:
    """Remove every decoy listed in the manifest."""
    from .trip.decoys import remove_all

    try:
        removed, warnings = remove_all(root)
    except (SecuraError, OSError) as e:
        raise _fail(str(e)) from None
    for w in warnings:
        typer.secho(f"  warning: {w}", fg=typer.colors.YELLOW, err=True)
    for r in removed:
        typer.echo(f"  removed {r}")
    typer.echo(f"Removed {len(removed)} decoy(s).")


def run() -> None:  # pragma: no cover
    sys.exit(app())


if __name__ == "__main__":  # pragma: no cover
    app()
