"""Record real CLI output into docs/demo.svg.

Run from the project root:  python scripts/make_demo.py

It verifies the bundled ledger and the tampered copy, then checks the ledger
against its policy as of 1 December 2026.
"""

from __future__ import annotations

import io
import os
import shlex
from pathlib import Path

from rich.console import Console
from typer.testing import CliRunner

from decision_ledger import cli

ROOT = Path(__file__).resolve().parents[1]
COMMANDS = [
    "decision-ledger verify examples/tampered",
    "decision-ledger check examples/loan-triage --as-of 2026-12-01 --brief",
]


def run(console: Console, command: str) -> None:
    console.print(f"[bold green]$[/bold green] [bold]{command}[/bold]")
    result = CliRunner().invoke(cli.app, shlex.split(command)[1:])
    if result.exception and not isinstance(result.exception, SystemExit):
        raise result.exception
    console.print()


def main() -> None:
    console = Console(record=True, width=100, file=io.StringIO(), force_terminal=True, highlight=False)
    cli.console = console
    cli.err = console
    os.chdir(ROOT)
    for command in COMMANDS:
        run(console, command)
    (ROOT / "docs").mkdir(exist_ok=True)
    console.save_svg(str(ROOT / "docs" / "demo.svg"), title="decision-ledger")
    print("wrote docs/demo.svg")


if __name__ == "__main__":
    main()
