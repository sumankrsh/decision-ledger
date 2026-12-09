"""Export a date range of the ledger as a pack an auditor can verify on their own."""

from __future__ import annotations

import csv
import hashlib
import json
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from . import __version__
from .checker import CheckResult, build_trails, check
from .ledger import GENESIS, LEDGER_FILE, Entry, LedgerError, iso, verify_file
from .policy import Policy, get_path
from .report import write_html

MANIFEST = "manifest.json"
DECISIONS_CSV = "decisions.csv"
REPORT = "report.html"
CSV_COLUMNS = [
    "decision_id",
    "decided_at",
    "system",
    "input_ref",
    "model",
    "model_version",
    "prompt_version",
    "output",
    "confidence",
    "reviewer",
    "review_action",
    "review_reason",
    "outcome",
    "outcome_at",
    "erased",
    "decision_seq",
    "decision_hash",
]


@dataclass
class ExportResult:
    folder: Path
    entries: int
    decisions: int
    first_seq: int
    last_seq: int
    head: str


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _row(trail: Any) -> dict[str, Any]:
    p = trail.decision.payload or {}
    review = trail.last_review
    r = (review.payload or {}) if review else {}
    outcome = next((o for o in reversed(trail.outcomes) if o.payload is not None), None)
    return {
        "decision_id": trail.id,
        "decided_at": trail.decision.at,
        "system": p.get("system", ""),
        "input_ref": p.get("input_ref", ""),
        "model": get_path(p, "model.name") or "",
        "model_version": get_path(p, "model.version") or "",
        "prompt_version": p.get("prompt_version", ""),
        "output": p.get("output", ""),
        "confidence": p.get("confidence", ""),
        "reviewer": r.get("reviewer", ""),
        "review_action": r.get("action", ""),
        "review_reason": r.get("reason", ""),
        "outcome": outcome.payload.get("outcome", "") if outcome else "",
        "outcome_at": outcome.at if outcome else "",
        "erased": "yes" if trail.erased else "",
        "decision_seq": trail.decision.seq,
        "decision_hash": trail.decision.hash,
    }


def export_pack(
    entries: list[Entry],
    out: Path,
    policy: Policy,
    *,
    start: datetime | None,
    end: datetime | None,
    as_of: datetime,
) -> tuple[ExportResult, CheckResult]:
    """Write the contiguous run of entries recorded in [start, end] with a manifest and a report."""
    if not entries:
        raise LedgerError("the ledger is empty")
    selected = [
        i for i, e in enumerate(entries) if (start is None or e.time >= start) and (end is None or e.time <= end)
    ]
    if not selected:
        raise LedgerError("no entries were recorded in that range")
    first, last = selected[0], selected[-1]
    segment = entries[first : last + 1]
    anchor = entries[first - 1].hash if first > 0 else GENESIS
    if out.exists() and any(out.iterdir()):
        raise LedgerError(f"{out} is not empty")
    out.mkdir(parents=True, exist_ok=True)

    with (out / LEDGER_FILE).open("w", encoding="utf-8") as handle:
        for entry in segment:
            handle.write(entry.to_line() + "\n")

    trails = build_trails(segment)
    with (out / DECISIONS_CSV).open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=CSV_COLUMNS)
        writer.writeheader()
        for trail in trails:
            writer.writerow(_row(trail))

    verify = verify_file(out / LEDGER_FILE, anchor=anchor, first_seq=segment[0].seq, erasures_may_be_outside=True)
    # Judge the slice as of its last entry, so decisions whose outcome falls after
    # the range are not reported as open.
    result = check(segment, verify, policy, segment[-1].time)
    write_html(result, out / REPORT, title=f"Decision ledger export, entries {segment[0].seq} to {segment[-1].seq}")

    manifest = {
        "format": "decision-ledger-export",
        "tool_version": __version__,
        "exported_at": iso(as_of),
        "range": {"from": iso(start) if start else None, "to": iso(end) if end else None},
        "first_seq": segment[0].seq,
        "last_seq": segment[-1].seq,
        "anchor_prev": anchor,
        "segment_head": segment[-1].hash,
        "ledger_head": entries[-1].hash,
        "ledger_last_seq": entries[-1].seq,
        "entries": len(segment),
        "decisions": len(trails),
        "policy": policy.name,
        "files": {name: _sha256(out / name) for name in (LEDGER_FILE, DECISIONS_CSV, REPORT)},
    }
    (out / MANIFEST).write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return (
        ExportResult(out, len(segment), len(trails), segment[0].seq, segment[-1].seq, segment[-1].hash),
        result,
    )


def read_manifest(folder: Path) -> dict[str, Any] | None:
    path = folder / MANIFEST
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise LedgerError(f"{path} is not valid JSON") from exc
    if data.get("format") != "decision-ledger-export":
        raise LedgerError(f"{path} is not a decision-ledger export manifest")
    return data


def file_problems(folder: Path, manifest: dict[str, Any]) -> list[str]:
    problems = []
    for name, digest in (manifest.get("files") or {}).items():
        path = folder / name
        if not path.exists():
            problems.append(f"{name} is listed in the manifest but missing")
        elif _sha256(path) != digest:
            problems.append(f"{name} does not match the digest in the manifest")
    return problems
