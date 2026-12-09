"""Command-line interface."""

from __future__ import annotations

import json
import os
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any

import typer
from rich.console import Console
from rich.table import Table

from . import __version__
from .checker import SEVERITY_RANK, build_trails, check_folder, rules_table
from .demo import build_demo, tamper_copy
from .export import LEDGER_FILE, export_pack, file_problems, read_manifest
from .ledger import Ledger, LedgerError, VerifyResult, parse_time, utc_now, verify_file
from .policy import default_policy_text, load_policy
from .report import counts_line, render_markdown, summary_lines, write_html
from .retention import apply_purge, plan_purge

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="Tamper-evident, retention-aware records of AI-assisted decisions.",
)
console = Console(highlight=False)
err = Console(stderr=True, highlight=False)

SEV_STYLE = {"critical": "bold red", "high": "red", "medium": "yellow", "low": "cyan"}
FAIL_CHOICES = ("critical", "high", "medium", "low", "never")


def _fail(message: str, code: int = 2) -> None:
    err.print(f"[red]error:[/red] {message}")
    raise typer.Exit(code)


def _as_of(value: str | None) -> datetime:
    return parse_time(value) if value else utc_now()


def _ledger_folder(path: Path) -> Path:
    if path.is_file() and path.name == LEDGER_FILE:
        return path.parent
    if not (path / LEDGER_FILE).exists():
        _fail(f"{path} has no {LEDGER_FILE}")
    return path


def _verify_args(folder: Path, expect_head: str | None) -> dict[str, Any]:
    manifest = read_manifest(folder)
    if manifest is None:
        return {"expect_head": expect_head}
    return {
        "anchor": manifest["anchor_prev"],
        "first_seq": int(manifest["first_seq"]),
        "expect_head": expect_head or manifest["segment_head"],
        "erasures_may_be_outside": True,
    }


@app.callback(invoke_without_command=True)
def _main(version: bool = typer.Option(False, "--version", help="Show the version and exit.")) -> None:
    if version:
        console.print(f"decision-ledger {__version__}")
        raise typer.Exit()


@app.command()
def demo(
    folder: Path = typer.Argument(..., help="New folder for the demo ledger."),
    seed: int = typer.Option(7, help="Random seed. The same seed writes the same ledger."),
    tampered: Path | None = typer.Option(None, help="Also write a copy with one decision edited, to this folder."),
) -> None:
    """Run the synthetic loan-triage service and record its decisions in a new ledger."""
    try:
        ledger = build_demo(folder, seed)
        seq, head = ledger.head()
        trails = build_trails(ledger.entries())
        console.print(f"Wrote {seq} entries for {len(trails)} synthetic loan decisions to {ledger.path}")
        console.print(f"Head: {seq} {head}")
        if tampered:
            change = tamper_copy(folder, tampered)
            console.print(f"Wrote a tampered copy to {tampered} ({change})")
    except LedgerError as exc:
        _fail(str(exc))


@app.command()
def record(
    folder: Path = typer.Argument(..., help="Ledger folder (created if missing)."),
    kind: str = typer.Argument(..., help="decision, review or outcome."),
    data: str = typer.Option(..., "--json", help="The fields as a JSON object."),
    decision_id: str | None = typer.Option(None, "--id", help="Decision id. Required for review and outcome."),
    at: str | None = typer.Option(None, help="When it happened (ISO 8601). Default: now."),
) -> None:
    """Record one decision, review or outcome."""
    try:
        fields = json.loads(data)
    except json.JSONDecodeError as exc:
        _fail(f"--json is not valid JSON: {exc}")
    if not isinstance(fields, dict):
        _fail("--json must be a JSON object")
    if kind in ("review", "outcome") and not decision_id:
        _fail(f"a {kind} needs --id")
    try:
        entry = Ledger(folder).append_event({**fields, "kind": kind, "decision_id": decision_id, "at": at})
    except LedgerError as exc:
        _fail(str(exc))
    console.print(f"{entry.kind} {entry.decision_id} recorded as entry {entry.seq} {entry.hash}")


@app.command(name="import")
def import_events(
    folder: Path = typer.Argument(..., help="Ledger folder (created if missing)."),
    events: Path = typer.Argument(..., help="JSON Lines file, one event per line with kind, decision_id and at."),
) -> None:
    """Append events from a JSON Lines file, in file order. Stops at the first bad line."""
    ledger = Ledger(folder)
    count = 0
    try:
        with events.open(encoding="utf-8") as handle:
            for number, line in enumerate(handle, start=1):
                if not line.strip():
                    continue
                try:
                    event = json.loads(line)
                    if not isinstance(event, dict):
                        raise LedgerError("not a JSON object")
                    ledger.append_event(event)
                except (json.JSONDecodeError, LedgerError) as exc:
                    _fail(f"{events} line {number}: {exc}. {count} events before it were recorded.")
                count += 1
    except FileNotFoundError:
        _fail(f"{events} not found")
    seq, head = ledger.head()
    console.print(f"Recorded {count} events. Head: {seq} {head}")


def _plural(n: int, word: str) -> str:
    return f"{n} {word}" + ("" if n == 1 else "s")


def _print_verify(result: VerifyResult, label: str) -> None:
    if result.ok:
        console.print(
            f"[green]OK[/green] {label}: {result.entries} entries, {result.decisions} decisions, "
            f"{result.erased} payloads erased under retention"
        )
    else:
        console.print(
            f"[bold red]FAILED[/bold red] {label}: {_plural(len(result.problems), 'problem')} in {result.entries} entries"
        )
        for p in result.problems:
            where = f"entry {p.seq}" if p.seq is not None else "file"
            if p.decision_id:
                where += f", {p.decision_id}"
            console.print(f"  [red]{p.code}[/red] {where}, line {p.line}: {p.message}")
    for note in result.notes:
        console.print(f"  note: {note}")
    console.print(f"Head: {result.head_seq} {result.head}")


@app.command()
def verify(
    folder: Path = typer.Argument(..., help="Ledger folder or exported pack."),
    expect_head: str | None = typer.Option(None, help="Hash you saved earlier with `head`; catches removed entries."),
) -> None:
    """Check every hash, link and payload digest. Exit 1 if anything was changed."""
    folder = _ledger_folder(folder)
    if expect_head:
        expect_head = expect_head.split()[-1]  # accept `head` output ("SEQ HASH") as well as a bare hash
    try:
        args = _verify_args(folder, expect_head)
        manifest = read_manifest(folder)
    except LedgerError as exc:
        _fail(str(exc))
    result = verify_file(folder / LEDGER_FILE, **args)
    _print_verify(result, str(folder))
    problems = file_problems(folder, manifest) if manifest else []
    for problem in problems:
        console.print(f"  [red]manifest[/red] {problem}")
    if manifest and not problems:
        console.print(f"Export manifest: entries {manifest['first_seq']} to {manifest['last_seq']}, files match")
    if not result.ok or problems:
        raise typer.Exit(1)


@app.command()
def head(folder: Path = typer.Argument(..., help="Ledger folder.")) -> None:
    """Print the latest entry's number and hash. Save it somewhere else to detect truncation later."""
    folder = _ledger_folder(folder)
    try:
        seq, value = Ledger(folder).head()
    except LedgerError as exc:
        _fail(str(exc))
    console.print(f"{seq} {value}")


@app.command(name="check")
def check_cmd(
    folder: Path = typer.Argument(..., help="Ledger folder or exported pack."),
    policy: Path | None = typer.Option(None, help="Policy YAML. Default: the folder's policy.yaml, else built-in."),
    as_of: str | None = typer.Option(None, help="Judge ages and deadlines as of this date. Default: now."),
    html: Path | None = typer.Option(None, help="Write a single-file HTML report."),
    md: Path | None = typer.Option(None, help="Write a Markdown report."),
    fail_on: str = typer.Option(
        "high", help="Exit 1 if any finding is at or above: critical, high, medium, low, never."
    ),
    brief: bool = typer.Option(False, "--brief", help="Skip the rules table."),
    show_all: bool = typer.Option(False, "--all", help="List every finding. By default the terminal shows 3 per rule."),
) -> None:
    """Check each decision's record against the policy: fields, reviews, outcomes, retention."""
    if fail_on not in FAIL_CHOICES:
        _fail(f"--fail-on must be one of {', '.join(FAIL_CHOICES)}")
    folder = _ledger_folder(folder)
    try:
        pol = load_policy(policy, folder)
        result = check_folder(folder, pol, _as_of(as_of), **_verify_args(folder, None))
    except LedgerError as exc:
        _fail(str(exc))

    for key, value in summary_lines(result):
        console.print(f"[bold]{key + ':':<20}[/bold] {value}")
    console.print()
    found = Counter(f.rule for f in result.findings)
    table = Table(title="Rules", title_justify="left", show_edge=False, pad_edge=False)
    for col in ("Rule", "Severity", "Checks", "Article", "Found"):
        table.add_column(col, justify="right" if col == "Found" else "left")
    for rid, sev, what, art in rules_table(pol):
        n = found.get(rid, 0)
        table.add_row(rid, f"[{SEV_STYLE[sev]}]{sev}[/]", what, art, f"[bold]{n}[/bold]" if n else "0")
    if not brief:
        console.print(table)
        console.print()
    shown: Counter = Counter()
    for f in result.findings:
        shown[f.rule] += 1
        if show_all or shown[f.rule] <= 3:
            console.print(
                f"[{SEV_STYLE[f.severity]}]{f.severity:<8}[/] {f.rule} {f.decision_id or '-':<13} {f.message}"
            )
        elif shown[f.rule] == 4:
            console.print(f"         {f.rule} ... and {found[f.rule] - 3} more like this")
    console.print()
    console.print(f"[bold]{counts_line(result)}[/bold] in {len(result.trails)} decisions")
    if html:
        write_html(result, html)
        console.print(f"Wrote {html}")
    if md:
        md.write_text(render_markdown(result), encoding="utf-8")
        console.print(f"Wrote {md}")
    if result.fails(fail_on):
        raise typer.Exit(1)


@app.command()
def show(
    folder: Path = typer.Argument(..., help="Ledger folder."),
    decision_id: str = typer.Argument(..., help="Decision id."),
) -> None:
    """Show one decision's full trail: what the AI decided, who reviewed it, and the outcome."""
    folder = _ledger_folder(folder)
    try:
        trails = build_trails(Ledger(folder).entries())
    except LedgerError as exc:
        _fail(str(exc))
    trail = next((t for t in trails if t.id == decision_id), None)
    if trail is None:
        _fail(f"no decision {decision_id}")
    for entry in [trail.decision, *trail.reviews, *trail.outcomes]:
        console.print(f"[bold]{entry.kind:<8}[/bold] entry {entry.seq}  {entry.at}  {entry.hash[:16]}")
        if entry.erased:
            console.print("  (payload erased under retention)")
            continue
        for key, value in (entry.payload or {}).items():
            text = json.dumps(value, ensure_ascii=False) if isinstance(value, dict | list) else str(value)
            console.print(f"  {key}: {text}")
    if trail.erasure:
        console.print(f"Erased by entry {trail.erasure.seq} on {trail.erasure.at}")


@app.command()
def purge(
    folder: Path = typer.Argument(..., help="Ledger folder."),
    policy: Path | None = typer.Option(None, help="Policy YAML. Default: the folder's policy.yaml, else built-in."),
    as_of: str | None = typer.Option(None, help="Judge ages as of this date. Default: now."),
    dry_run: bool = typer.Option(False, "--dry-run", help="List what would be erased; change nothing."),
) -> None:
    """Erase payloads of decisions past their retention limit. Headers stay, so the chain still verifies."""
    folder = _ledger_folder(folder)
    try:
        pol = load_policy(policy, folder)
        when = _as_of(as_of)
        ledger = Ledger(folder)
        before = verify_file(ledger.path)
        if not before.ok:
            _fail("the ledger does not verify; fix that before erasing anything (run verify)")
        items = plan_purge(ledger, pol, when)
        if not items:
            console.print("Nothing is past its retention limit.")
            return
        for item in items:
            console.print(
                f"  {item.decision_id}  {item.decided_at[:10]}  {item.age_days} days old "
                f"(limit {item.max_days})  entries {', '.join(map(str, item.seqs))}"
            )
        if dry_run:
            console.print(f"Would erase {sum(len(i.seqs) for i in items)} entries for {len(items)} decisions.")
            return
        erased = apply_purge(ledger, pol, when, items)
        after = verify_file(ledger.path)
    except LedgerError as exc:
        _fail(str(exc))
    console.print(f"Erased the payloads of {erased} entries for {len(items)} decisions.")
    console.print(f"Chain after erasure: {'verifies' if after.ok else 'FAILS'}. Head: {after.head_seq} {after.head}")


@app.command(name="export")
def export_cmd(
    folder: Path = typer.Argument(..., help="Ledger folder."),
    out: Path = typer.Argument(..., help="New folder for the export pack."),
    start: str | None = typer.Option(None, "--from", help="First date to include (ISO 8601)."),
    end: str | None = typer.Option(None, "--to", help="Last date to include. A plain date includes that whole day."),
    policy: Path | None = typer.Option(None, help="Policy YAML for the pack's report."),
) -> None:
    """Write a date range as a pack an auditor can verify: ledger slice, CSV, report and manifest."""
    folder = _ledger_folder(folder)
    try:
        pol = load_policy(policy, folder)
        start_t = parse_time(start) if start else None
        end_t = parse_time(end) if end else None
        if end and end_t is not None and len(end.strip()) == 10:
            end_t = end_t.replace(hour=23, minute=59, second=59)
        result, check_result = export_pack(
            Ledger(folder).entries(), out, pol, start=start_t, end=end_t, as_of=utc_now()
        )
    except LedgerError as exc:
        _fail(str(exc))
    console.print(
        f"Exported entries {result.first_seq} to {result.last_seq} ({result.entries} entries, "
        f"{result.decisions} decisions) to {out}"
    )
    console.print(f"  {LEDGER_FILE}, decisions.csv, report.html, manifest.json")
    console.print(f"Report: {counts_line(check_result)}")
    console.print(f"Verify it with: decision-ledger verify {out}")


@app.command()
def serve(
    folder: Path = typer.Argument(..., help="Ledger folder (created if missing)."),
    host: str = typer.Option("127.0.0.1", help="Address to listen on."),
    port: int = typer.Option(8765, help="Port."),
) -> None:
    """Run the HTTP sidecar. Set DECISION_LEDGER_TOKEN to require a bearer token."""
    from .sidecar import make_server

    token = os.environ.get("DECISION_LEDGER_TOKEN") or None
    server = make_server(Ledger(folder), host, port, token)
    console.print(
        f"decision-ledger sidecar on http://{host}:{server.server_port} writing to {folder}"
        f"{' (bearer token required)' if token else ''}"
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


@app.command(name="policy")
def policy_cmd() -> None:
    """Print the built-in policy, to copy into your ledger folder as policy.yaml and edit."""
    typer.echo(default_policy_text(), nl=False)


@app.command()
def rules(policy: Path | None = typer.Option(None, help="Policy YAML. Default: built-in.")) -> None:
    """List the rules the checker runs, with the article each one supports."""
    try:
        pol = load_policy(policy)
    except LedgerError as exc:
        _fail(str(exc))
    table = Table(show_edge=False, pad_edge=False)
    for col in ("Rule", "Severity", "Checks", "Article"):
        table.add_column(col)
    for rid, sev, what, art in sorted(rules_table(pol), key=lambda r: (r[0], SEVERITY_RANK[r[1]])):
        table.add_row(rid, f"[{SEV_STYLE[sev]}]{sev}[/]", what, art)
    console.print(table)


def main() -> None:
    app()
