from __future__ import annotations

import itertools
from pathlib import Path

import pytest

from decision_ledger import Ledger

PROJECT = Path(__file__).resolve().parents[1]
EXAMPLES = PROJECT / "examples"


@pytest.fixture
def ledger(tmp_path: Path) -> Ledger:
    counter = itertools.count()
    return Ledger(tmp_path / "ledger", salt_source=lambda: f"{next(counter):032x}")


def decision(ledger: Ledger, decision_id: str, at: str = "2026-03-01T10:00:00Z", **overrides):
    payload = {
        "system": "loan-triage",
        "input_ref": f"application/{decision_id}",
        "model": {"name": "triage-score", "version": "1.4.0"},
        "prompt_version": "note-v1",
        "output": "approve",
        "confidence": 0.93,
        "explanation": "Income covers the amount.",
    }
    payload.update(overrides)
    return ledger.record_decision({k: v for k, v in payload.items() if v is not None}, decision_id=decision_id, at=at)


@pytest.fixture(autouse=True)
def wide_console(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep CLI output on one line per message, whatever the terminal width."""
    from rich.console import Console

    from decision_ledger import cli

    monkeypatch.setattr(cli, "console", Console(width=200, highlight=False))
    monkeypatch.setattr(cli, "err", Console(width=200, highlight=False, stderr=True))
